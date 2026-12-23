//! Offline Windows activity stores. No live API calls or database recovery in place.
use crate::stores::read;
use anyhow::{ensure, Result};
use rusqlite::{params, Connection, Transaction};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

fn log(input: &Path, data: &[u8]) -> Result<Vec<u8>> {
    if !data.starts_with(b"SQLite format 3\0") {
        return Ok(Vec::new());
    }
    let mut name = input.as_os_str().to_owned();
    name.push("-wal");
    let path = PathBuf::from(name);
    match path.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
        Ok(m) if m.is_file() && !m.is_symlink() && m.len() == 0 => Ok(Vec::new()),
        Ok(_) => read(&path, 128),
    }
}

fn save(
    output: &Path,
    problems: &[String],
    write: impl FnOnce(&Transaction) -> Result<usize>,
) -> Result<usize> {
    fs::File::create_new(output)?;
    let mut db = Connection::open(output)?;
    let tx = db.transaction()?;
    tx.execute_batch("CREATE TABLE activity_problems(problem TEXT NOT NULL)")?;
    for problem in problems {
        tx.execute("INSERT INTO activity_problems VALUES(?)", [problem])?;
    }
    let rows = write(&tx)?;
    ensure!(
        rows > 0 || problems.is_empty(),
        "No readable records. {} decoding warnings",
        problems.len()
    );
    tx.commit()?;
    if !problems.is_empty() {
        eprintln!(
            "{} decoding warning(s). {} See activity_problems for details.",
            problems.len(),
            if problems.iter().any(|p| p.starts_with("dirty shutdown")) {
                "Unclean shutdown. Changes still in the ESE logs may be missing."
            } else {
                "Some records may be incomplete."
            }
        );
    }
    Ok(rows)
}

pub fn index(input: &Path, output: &Path) -> Result<usize> {
    let data = read(input, 512)?;
    let idx = search::read_with_log(&data, &log(input, &data)?)?;
    let source = input.to_string_lossy();
    save(output, &idx.problems, |tx| {
        tx.execute_batch("CREATE TABLE search_items(source_path TEXT,source_table TEXT,work_id INTEGER,path TEXT,folder TEXT,file_name TEXT,url TEXT,item_type TEXT,kind TEXT,size INTEGER,owner TEXT,computer TEXT,title TEXT,created_utc TEXT,modified_utc TEXT,accessed_utc TEXT,gathered_utc TEXT);
        CREATE TABLE search_gathered(source_path TEXT,scope INTEGER,document_id INTEGER,file_name TEXT,folder TEXT,path TEXT,modified_utc TEXT,indexed INTEGER);")?;
        let mut item =
            tx.prepare("INSERT INTO search_items VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
        for i in &idx.items {
            item.execute(params![
                source,
                idx.table,
                i.work_id,
                i.path,
                i.folder,
                i.file_name,
                i.url,
                i.item_type,
                i.kind.join(", "),
                i.size,
                i.owner,
                i.computer,
                i.title,
                i.created.and_then(|v| v.to_iso8601()),
                i.modified.and_then(|v| v.to_iso8601()),
                i.accessed.and_then(|v| v.to_iso8601()),
                i.gather_time.and_then(|v| v.to_iso8601())
            ])?;
        }
        let mut gathered = tx.prepare("INSERT INTO search_gathered VALUES(?,?,?,?,?,?,?,?)")?;
        for i in &idx.gathered {
            gathered.execute(params![
                source,
                i.scope,
                i.document_id,
                i.file_name,
                i.folder,
                i.path(),
                i.modified.and_then(|v| v.to_iso8601()),
                i.indexed
            ])?;
        }
        Ok(idx.items.len() + idx.gathered.len())
    })
}

pub fn timeline(input: &Path, output: &Path) -> Result<usize> {
    let data = read(input, 256)?;
    let history = wintimeline::read(&data, &log(input, &data)?)?;
    let source = input.to_string_lossy();
    save(output, &history.problems, |tx| {
        tx.execute_batch("CREATE TABLE timeline_activity(source_path TEXT,source_table TEXT,source_row INTEGER,activity_id TEXT,activity_type INTEGER,status INTEGER,app TEXT,app_name TEXT,start_utc TEXT,end_utc TEXT,modified_utc TEXT,expires_utc TEXT,device_id TEXT,local_only INTEGER,duration_seconds INTEGER,file_path TEXT,display_text TEXT,description TEXT,content_uri TEXT,clipboard_id TEXT,clipboard_items TEXT)")?;
        let mut insert = tx.prepare(
            "INSERT INTO timeline_activity VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )?;
        let mut count = 0;
        for (table, rows) in [
            ("Activity", &history.activities),
            ("ActivityOperation", &history.operations),
        ] {
            for a in rows {
                let kind = a.activity_type.map(|v| v.value());
                if matches!(kind, Some(11 | 12)) {
                    continue;
                }
                let clip = matches!(kind, Some(10 | 16)) || !a.clipboard.is_empty();
                // Only decoded text formats are retained. Don't mirror clipboard data
                // into ordinary searchable titles, paths or summaries.
                let items = clip.then(|| {
                    json!(a
                        .clipboard
                        .iter()
                        .map(|c| json!({
                            "format": c.format,"bytes":c.content.len(),
                            "sha256":format!("{:x}",Sha256::digest(&c.content)),
                            "text":c.is_text().then(||c.text())
                        }))
                        .collect::<Vec<_>>())
                    .to_string()
                });
                let p = &a.payload;
                insert.execute(params![
                    source,
                    table,
                    a.rowid,
                    a.id,
                    kind,
                    a.status.map(|v| v.value()),
                    a.app(),
                    p.app_display_name,
                    a.start.and_then(|v| v.to_iso8601()),
                    a.end.and_then(|v| v.to_iso8601()),
                    a.last_modified.and_then(|v| v.to_iso8601()),
                    a.expiration.and_then(|v| v.to_iso8601()),
                    a.platform_device_id,
                    a.is_local_only,
                    a.duration().map(|v| v.as_secs()),
                    (!clip).then(|| a.file_path()).flatten(),
                    (!clip).then_some(&p.display_text),
                    (!clip).then_some(&p.description),
                    (!clip).then_some(&p.content_uri),
                    p.clipboard_data_id,
                    items
                ])?;
                count += 1;
            }
        }
        Ok(count)
    })
}

pub fn pca(input: &Path, output: &Path) -> Result<usize> {
    let data = read(input, 32)?;
    let name = input
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let source = input.to_string_lossy();
    let schema="CREATE TABLE pca_records(source_path TEXT,line INTEGER,kind TEXT,time_utc TEXT,program TEXT,run_status TEXT,description TEXT,vendor TEXT,version TEXT,program_id TEXT,exit_code TEXT)";
    if name == "pcaapplaunchdic.txt" {
        let parsed = winlogs::pca::launches(&data);
        return save(output, &parsed.problems, |tx| {
            tx.execute_batch(schema)?;
            let mut insert=tx.prepare("INSERT INTO pca_records VALUES(?,?,'pca_launch',?,?,NULL,NULL,NULL,NULL,NULL,NULL)")?;
            for e in &parsed.entries {
                insert.execute(params![source, e.line, e.last_run.to_iso8601(), e.program])?;
            }
            Ok(parsed.entries.len())
        });
    }
    ensure!(
        matches!(name.as_str(), "pcageneraldb0.txt" | "pcageneraldb1.txt"),
        "Expected a PCA launch dictionary or general database"
    );
    let parsed = winlogs::pca::general(&data);
    save(output, &parsed.problems, |tx| {
        tx.execute_batch(schema)?;
        let mut insert =
            tx.prepare("INSERT INTO pca_records VALUES(?,?,'pca_general',?,?,?,?,?,?,?,?)")?;
        for e in &parsed.entries {
            insert.execute(params![
                source,
                e.line,
                e.time.to_iso8601(),
                e.program,
                e.run_status,
                e.description,
                e.vendor,
                e.version,
                e.program_id,
                e.exit_code
            ])?;
        }
        Ok(parsed.entries.len())
    })
}

pub fn wer(input: &Path, output: &Path) -> Result<usize> {
    let parsed = winlogs::wer::report(&read(input, 16)?);
    ensure!(
        parsed
            .entries
            .iter()
            .any(|r| r.event_type.as_ref().is_some_and(|v| !v.is_empty())),
        "Missing WER EventType"
    );
    save(output, &parsed.problems, |tx| {
        tx.execute_batch("CREATE TABLE wer_reports(source_path TEXT,report_id TEXT,event_type TEXT,friendly_name TEXT,time_utc TEXT,upload_utc TEXT,app_name TEXT,app_path TEXT,signature TEXT,dynamic_signature TEXT,modules TEXT)")?;
        for r in &parsed.entries {
            tx.execute(
                "INSERT INTO wer_reports VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                params![
                    input.to_string_lossy(),
                    r.report_id,
                    r.event_type,
                    r.friendly_event_name,
                    r.time.and_then(|v| v.to_iso8601()),
                    r.upload_time.and_then(|v| v.to_iso8601()),
                    r.app_name.as_ref().or(r.ns_app_name.as_ref()),
                    r.app_path,
                    json!(r.signature).to_string(),
                    json!(r.dynamic_signature).to_string(),
                    json!(r.loaded_modules).to_string()
                ],
            )?;
        }
        Ok(parsed.entries.len())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clipboard_from_committed_wal_and_no_protected_rows() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("ActivitiesCache.db");
        let db = Connection::open(&file).unwrap();
        db.execute_batch(r#"CREATE TABLE Activity(Id BLOB,AppId TEXT,ActivityType INTEGER,ActivityStatus INTEGER,StartTime INTEGER,EndTime INTEGER,Payload TEXT,ClipboardPayload TEXT,PlatformDeviceId TEXT);
        PRAGMA journal_mode=WAL;
        INSERT INTO Activity VALUES(zeroblob(16),'[{"platform":"windows_win32","application":"Review.exe"}]',10,1,1700000000,NULL,'{"displayText":"Hello"}','[{"formatName":"Text","content":"SGVsbG8="}]','Training');
        INSERT INTO Activity(ActivityType) VALUES(11),(12);"#).unwrap();
        let out = root.path().join("out.db");
        let before = fs::read(&file).unwrap();
        assert_eq!(timeline(&file, &out).unwrap(), 1);
        assert_eq!(before, fs::read(&file).unwrap());
        assert!(timeline(&file, &out).is_err());
        let row:String=Connection::open(out).unwrap().query_row("SELECT json_extract(clipboard_items,'$[0].text') FROM timeline_activity WHERE display_text IS NULL AND file_path IS NULL",[],|r|r.get(0)).unwrap();
        assert_eq!(row, "Hello");
    }
    #[test]
    fn sqlite_search_index_keeps_work_id() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("Windows.db");
        let out = root.path().join("out.db");
        Connection::open(&file).unwrap().execute_batch(r"CREATE TABLE SystemIndex_1_PropertyStore_Metadata(ColumnId INTEGER PRIMARY KEY,Name TEXT,VariantType INTEGER);
        CREATE TABLE SystemIndex_1_PropertyStore(WorkId INTEGER,ColumnId INTEGER,Value BLOB,PRIMARY KEY(WorkId,ColumnId)) WITHOUT ROWID;
        INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES(1,'System.ItemPathDisplay',31),(2,'System.FileName',31);
        INSERT INTO SystemIndex_1_PropertyStore VALUES(7,1,'C:\Training\Notes.txt'),(7,2,'Notes.txt');").unwrap();
        assert_eq!(index(&file, &out).unwrap(), 1);
        let name: String = Connection::open(out)
            .unwrap()
            .query_row(
                "SELECT file_name FROM search_items WHERE work_id=7",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(name, "Notes.txt");
    }
    #[test]
    fn pca_and_wer_preserve_provenance() {
        let root = tempfile::tempdir().unwrap();
        for (i,(name,data,query)) in [
            ("PcaAppLaunchDic.txt","C:\\Review.exe|2024-04-03 10:15:30.123\nbroken\n","SELECT program FROM pca_records WHERE line=1 AND kind='pca_launch' AND EXISTS(SELECT 1 FROM activity_problems)"),
            ("PcaGeneralDb1.txt","2024-04-03 10:15:30.123|2|C:\\Review.exe|Review|Example|1.0|00061|Abnormal exit","SELECT program FROM pca_records WHERE kind='pca_general' AND vendor='Example'"),
            ("Report.wer","Version=1\nEventType=APPCRASH\nAppPath=C:\\Review.exe\nLoadedModule[0]=Example.dll","SELECT app_path FROM wer_reports WHERE json_extract(modules,'$[0]')='Example.dll'")
        ].into_iter().enumerate(){
            let path=root.path().join(name);
            let out=root.path().join(format!("{i}.db"));
            fs::write(&path,data).unwrap();
            assert_eq!(if i==2{wer(&path,&out)}else{pca(&path,&out)}.unwrap(),1);
            let app:String=Connection::open(out).unwrap().query_row(query,[],|r|r.get(0)).unwrap();
            assert_eq!(app,r"C:\Review.exe");
        }
    }
}
