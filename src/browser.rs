//! Offline browser activity. SQLite may create or update shared memory even
//! for a read-only connection, so only let it open a disposable snapshot.
pub(crate) mod context;
pub(crate) mod recovery;
use crate::{time, windows::profile};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OpenFlags};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

fn sidecar(file: &Path, suffix: &str) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}
fn copy(source: &Path, dest: &Path) -> Result<()> {
    let meta = source.symlink_metadata()?;
    ensure!(
        meta.is_file() && !meta.is_symlink(),
        "Expected an ordinary database file"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            meta.file_attributes() & 0x400 == 0,
            "Linked database files are unsupported"
        );
    }
    let bytes = io::copy(&mut fs::File::open(source)?, &mut fs::File::create(dest)?)?;
    ensure!(bytes == meta.len(), "Input size changed during the copy");
    Ok(())
}

pub(crate) fn snapshot(input: &Path, dir: &Path) -> Result<Connection> {
    let path = dir.join("history.db");
    copy(input, &path)?;
    let mut header = [0; 16];
    fs::File::open(&path)?.read_exact(&mut header)?;
    ensure!(
        &header == b"SQLite format 3\0",
        "Expected a browser SQLite database"
    );
    for suffix in ["-wal", "-journal"] {
        let src = sidecar(input, suffix);
        match src.symlink_metadata() {
            Ok(_) => copy(&src, &sidecar(&path, suffix))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    Ok(db)
}

pub(crate) fn has(db: &Connection, table: &str) -> Result<bool> {
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_list WHERE schema='main' AND type='table' AND name=?1)",[table],|r|r.get(0))?)
}
fn time_utc(value: Option<i64>, chromium: bool) -> Option<String> {
    let mut micros = value.filter(|v| *v > 0)?;
    if chromium {
        micros = micros.checked_sub(11_644_473_600_000_000)?;
    }
    time::forensic(chrono::DateTime::from_timestamp_micros(micros))
}
fn family(path: &Path) -> &'static str {
    let p = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if p.contains("\\microsoft\\edge\\user data\\")
        || p.contains("\\application support\\microsoft edge\\")
    {
        "Edge"
    } else if p.contains("\\google\\chrome\\user data\\")
        || p.contains("\\application support\\google\\chrome\\")
    {
        "Chrome"
    } else if p.contains("\\bravesoftware\\brave-browser\\user data\\")
        || p.contains("\\application support\\bravesoftware\\brave-browser\\")
    {
        "Brave"
    } else {
        "Chromium"
    }
}

pub(crate) fn columns(db: &Connection, table: &str) -> Result<std::collections::HashSet<String>> {
    let mut q = db.prepare("SELECT lower(name) FROM pragma_table_info(?1)")?;
    let names = q.query_map([table], |r| r.get(0))?;
    Ok(names.collect::<rusqlite::Result<_>>()?)
}
fn visits(db: &Connection, tx: &Connection, input: &Path, chromium: bool) -> Result<usize> {
    let sql = if chromium {
        let cols = columns(db, "visits")?;
        let origin = if cols.contains("originator_cache_guid") {
            "nullif(v.originator_cache_guid,'')"
        } else {
            "NULL"
        };
        let duration = if cols.contains("visit_duration") {
            "v.visit_duration"
        } else {
            "NULL"
        };
        let (src, join) = if has(db, "visit_source")? {
            ("s.source", "LEFT JOIN visit_source s ON s.id=v.id")
        } else {
            ("NULL", "")
        };
        format!(
            "SELECT v.id, v.visit_time, u.url, u.title, v.from_visit, v.transition,{duration},{src},{origin}
         FROM visits v LEFT JOIN urls u ON u.id=v.url {join}"
        )
    } else {
        "SELECT v.id, v.visit_date, u.url, u.title, v.from_visit, v.visit_type,NULL,NULL,NULL
         FROM moz_historyvisits v LEFT JOIN moz_places u ON u.id=v.place_id"
            .to_owned()
    };
    let engine = if chromium { family(input) } else { "Firefox" };
    let user = profile(input);
    let path = input.to_string_lossy();
    let mut read = db.prepare(&sql)?;
    let mut rows = read.query([])?;
    let mut write =
        tx.prepare("INSERT OR REPLACE INTO browser_visits VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
    let mut count = 0;
    while let Some(r) = rows.next()? {
        let raw: Option<i64> = r.get(1)?;
        count += write.execute(params![
            path,
            engine,
            user,
            r.get::<_, i64>(0)?,
            raw,
            time_utc(raw, chromium),
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<i64>>(5)?,
            r.get::<_, Option<i64>>(6)?,
            r.get::<_, Option<i64>>(7)?,
            r.get::<_, Option<String>>(8)?
        ])?;
    }
    Ok(count)
}

fn downloads(db: &Connection, tx: &Connection, input: &Path) -> Result<usize> {
    let columns = columns(db, "downloads")?;
    let col = |key: &str| {
        if columns.contains(key) {
            format!("d.{key}")
        } else {
            "NULL".to_string()
        }
    };
    let target = if columns.contains("target_path") {
        "target_path"
    } else {
        "full_path"
    };
    let legacy = target == "full_path";
    let convert = |v: Option<i64>| {
        if legacy && v.is_some_and(|v| v.abs_diff(0) < 100_000_000_000) {
            time_utc(v.and_then(|t| t.checked_mul(1_000_000)), false)
        } else {
            time_utc(v, true)
        }
    };
    // Aggregate by download before joining so redirects never multiply records.
    let (prefix, join, chain) = if has(db, "downloads_url_chains")? {
        ("WITH chains AS (SELECT id,json_group_array(url ORDER BY chain_index) AS urls FROM downloads_url_chains GROUP BY id)",
         "LEFT JOIN chains c ON c.id=d.id","c.urls")
    } else {
        ("", "", "NULL")
    };
    let extras = [
        "opened",
        "referrer",
        "tab_url",
        "mime_type",
        "interrupt_reason",
        "guid",
    ]
    .map(col)
    .join(",");
    let mut read = db.prepare(&format!(
        "{prefix} SELECT d.id,d.start_time,{},{},d.received_bytes,d.total_bytes,d.state,
       coalesce(json_extract({chain},'$[#-1]'),{}),{chain},{extras} FROM downloads d {join}",
        col("end_time"),
        col(target),
        col("url")
    ))?;
    let mut rows = read.query([])?;
    let mut write = tx.prepare(
        "INSERT OR REPLACE INTO browser_downloads VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,NULL,NULL,?,?,?,?,?,?,?)",
    )?;
    let path = input.to_string_lossy();
    let engine = family(input);
    let user = profile(input);
    let mut count = 0;
    while let Some(r) = rows.next()? {
        let start: Option<i64> = r.get(1)?;
        let end: Option<i64> = r.get(2)?;
        count += write.execute(params![
            path,
            engine,
            user,
            r.get::<_, i64>(0)?,
            start,
            convert(start),
            end,
            convert(end),
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<i64>>(5)?,
            r.get::<_, Option<i64>>(6)?,
            r.get::<_, Option<String>>(7)?,
            r.get::<_, Option<String>>(8)?,
            r.get::<_, Option<i64>>(9)?,
            r.get::<_, Option<String>>(10)?,
            r.get::<_, Option<String>>(11)?,
            r.get::<_, Option<String>>(12)?,
            r.get::<_, Option<i64>>(13)?,
            r.get::<_, Option<String>>(14)?
        ])?;
    }
    Ok(count)
}
// A Firefox annotation belongs to a Places URL. It can be overwritten or
// outlive its visits, so don't pair it to a guessed start time.
fn firefox_downloads(db: &Connection, tx: &Connection, input: &Path) -> Result<usize> {
    let mut read = db.prepare(
        "WITH annotations AS (
        SELECT a.id,a.place_id,a.content,a.dateAdded,n.name FROM moz_annos a
        JOIN moz_anno_attributes n ON n.id=a.anno_attribute_id
        WHERE n.name IN ('downloads/destinationFileURI','downloads/metaData'))
        SELECT d.id,d.dateAdded,d.content,p.url,m.content,m.id FROM annotations d
        LEFT JOIN moz_places p ON p.id=d.place_id
        LEFT JOIN annotations m ON m.place_id=d.place_id AND m.name='downloads/metaData'
        WHERE d.name='downloads/destinationFileURI'",
    )?;
    let mut rows = read.query([])?;
    let mut save=tx.prepare("INSERT INTO browser_downloads(source_path,browser,profile,download_id,raw_end,ended_utc,target_path,total_bytes,state,final_url,annotation_utc,metadata_id,metadata)
         VALUES(?,'Firefox',?,?,?,?,?,?,?,?,?,?,?)")?;
    let path = input.to_string_lossy();
    let user = profile(input);
    let mut count = 0;
    while let Some(row) = rows.next()? {
        let raw: Option<String> = row.get(4)?;
        let meta: serde_json::Value = raw
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        let end = meta["endTime"].as_i64();
        count += save.execute(params![
            path,
            user,
            row.get::<_, i64>(0)?,
            end,
            time_utc(end.and_then(|ms| ms.checked_mul(1000)), false),
            row.get::<_, Option<String>>(2)?,
            meta["fileSize"].as_i64(),
            meta["state"].as_i64(),
            row.get::<_, Option<String>>(3)?,
            time_utc(row.get(1)?, false),
            row.get::<_, Option<i64>>(5)?,
            raw
        ])?;
    }
    Ok(count)
}
fn saved_items(db: &Connection, tx: &Connection, input: &Path, chromium: bool) -> Result<usize> {
    let (engine, kind, sql) = if chromium && has(db, "keyword_search_terms")? {
        (
            family(input),
            "search",
            "SELECT k.rowid,k.url_id,k.term,u.url,NULL,k.keyword_id
            FROM keyword_search_terms k LEFT JOIN urls u ON u.id=k.url_id WHERE k.term IS NOT NULL",
        )
    } else if !chromium && has(db, "moz_bookmarks")? {
        (
            "Firefox",
            "bookmark",
            "SELECT b.id,b.fk,b.title,p.url,b.dateAdded,b.parent
            FROM moz_bookmarks b LEFT JOIN moz_places p ON p.id=b.fk WHERE b.type=1",
        )
    } else {
        return Ok(0);
    };
    let mut read = db.prepare(sql)?;
    let mut rows = read.query([])?;
    let mut save = tx.prepare("INSERT INTO browser_items VALUES(?,?,?,?,?,?,?,?,?,?)")?;
    let path = input.to_string_lossy();
    let user = profile(input);
    let mut count = 0;
    while let Some(row) = rows.next()? {
        count += save.execute(params![
            path,
            engine,
            user,
            kind,
            row.get::<_, i64>(0)?,
            row.get::<_, Option<i64>>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, Option<String>>(3)?,
            time_utc(row.get(4)?, false),
            row.get::<_, Option<i64>>(5)?
        ])?;
    }
    Ok(count)
}
pub fn run(input: &Path, output: &Path) -> Result<usize> {
    ensure!(
        !output.exists(),
        "Choose a new output database for browser history"
    );
    if context::supported(input) {
        return crate::output::staged_output(output, |out| context::read(input, out));
    }
    let tmp = tempfile::tempdir()?;
    let db = snapshot(input, tmp.path()).context("Cannot open browser snapshot")?;
    crate::output::staged_output(output, |out| {
        context::capture(out, input)?;
        let n = read(&db, out, input, false)?;
        Ok(n + recovery::recover(input, &db, out)?)
    })
}

pub(crate) fn read(
    db: &Connection,
    tx: &Connection,
    input: &Path,
    temporary: bool,
) -> Result<usize> {
    let chromium = has(db, "visits")? && has(db, "urls")?;
    let firefox = has(db, "moz_historyvisits")? && has(db, "moz_places")?;
    ensure!(
        chromium ^ firefox,
        "Unrecognized or ambiguous browser history schema"
    );
    let schema =         "CREATE TABLE browser_visits(source_path TEXT,browser TEXT,profile TEXT,
        visit_id INTEGER,raw_time INTEGER,visited_utc TEXT,url TEXT,title TEXT,from_visit INTEGER,
        transition INTEGER,duration_us INTEGER,visit_source INTEGER,originator_guid TEXT,PRIMARY KEY(source_path,visit_id));
        CREATE TABLE browser_downloads(source_path TEXT,browser TEXT,profile TEXT,
        download_id INTEGER,raw_start INTEGER,started_utc TEXT,raw_end INTEGER,ended_utc TEXT,
        target_path TEXT,received_bytes INTEGER,total_bytes INTEGER,state INTEGER,final_url TEXT,
        annotation_utc TEXT,metadata_id INTEGER,metadata TEXT,url_chain TEXT,opened INTEGER,referrer TEXT,tab_url TEXT,mime_type TEXT,interrupt_reason INTEGER,guid TEXT,
        PRIMARY KEY(source_path,download_id));
        CREATE TABLE browser_items(source_path TEXT,browser TEXT,profile TEXT,kind TEXT,
        item_id INTEGER,url_id INTEGER,label TEXT,url TEXT,added_utc TEXT,keyword_or_parent_id INTEGER);";
    if temporary {
        tx.execute_batch(&schema.replace("CREATE TABLE", "CREATE TEMP TABLE"))?;
    } else {
        tx.execute_batch(schema)?;
    }
    let mut count = visits(db, tx, input, chromium)?;
    if chromium && has(db, "downloads")? {
        count += downloads(db, tx, input).context("Could not read Chromium download records")?;
    }
    if firefox && has(db, "moz_annos")? && has(db, "moz_anno_attributes")? {
        count += firefox_downloads(db, tx, input)?;
    }
    count += saved_items(db, tx, input, chromium)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn firefox_annotations_keep_destination_and_distinguish_time_units() {
        let tmp = tempfile::tempdir().unwrap();
        let input = tmp.path().join("places.sqlite");
        let out = tmp.path().join("firefox.db");
        Connection::open(&input).unwrap().execute_batch(r#"CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
            CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,visit_date INTEGER,place_id INTEGER,from_visit INTEGER,visit_type INTEGER);
            CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY,fk INTEGER,title TEXT,type INTEGER,dateAdded INTEGER,parent INTEGER);
            CREATE TABLE moz_annos(id INTEGER PRIMARY KEY,place_id INTEGER,anno_attribute_id INTEGER,content TEXT,dateAdded INTEGER);
            CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY,name TEXT);
            INSERT INTO moz_places VALUES(1,'https://example.test/report','Example');
            INSERT INTO moz_bookmarks VALUES(10,1,'Reference',1,2000000,0),(20,NULL,'Folder',2,99,0);
            INSERT INTO moz_anno_attributes VALUES(1,'downloads/destinationFileURI'),(2,'downloads/metaData');
            INSERT INTO moz_annos VALUES(2,1,1,'file:///C:/Training/demo.pdf',1000000),(3,1,2,'{"endTime":3123,"fileSize":19,"state":1}',1),
            (4,2,1,'file:///C:/Example.zip',NULL),(5,2,2,'malformed',1);"#).unwrap();
        assert_eq!(run(&input, &out).unwrap(), 3);
        let db = Connection::open(out).unwrap();
        let n = |sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(n("SELECT count(*) FROM browser_downloads WHERE started_utc IS NULL AND ended_utc='1970-01-01 00:00:03.123000 UTC' AND annotation_utc='1970-01-01 00:00:01.000000 UTC' AND total_bytes=19"),1);
        assert_eq!(n("SELECT count(*) FROM browser_downloads WHERE state IS NULL AND metadata='malformed'"),1);
        assert_eq!(n("SELECT count(*) FROM browser_items WHERE kind='bookmark' AND label='Reference' AND url_id=1"),1);
    }
    #[test]
    fn reads_committed_wal_visits_and_downloads_without_touching_the_source() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("History");
        let out = dir.path().join("out.db");
        let db = Connection::open(&file).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
        CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
        CREATE TABLE visits(id INTEGER PRIMARY KEY,visit_time INTEGER,url INTEGER,from_visit INTEGER,transition INTEGER);
        CREATE TABLE downloads(id INTEGER PRIMARY KEY,start_time INTEGER,end_time INTEGER,target_path TEXT,received_bytes INTEGER,total_bytes INTEGER,state INTEGER);
        CREATE TABLE downloads_url_chains(id INTEGER,chain_index INTEGER,url TEXT);
        INSERT INTO urls VALUES(1,'https://example.test/','Example');
        INSERT INTO visits VALUES(1,11644473600123456,1,0,1),(2,0,1,1,2);
        INSERT INTO downloads VALUES(9,11644473600000000,0,'report.zip',10,20,0);
        INSERT INTO downloads_url_chains VALUES(9,2,'last'),(9,1,'first')").unwrap();
        db.execute_batch(
            "CREATE TABLE keyword_search_terms(keyword_id INTEGER,url_id INTEGER,term TEXT);
            INSERT INTO keyword_search_terms VALUES(2,1,'example search');",
        )
        .unwrap();
        let snapshot = || ["", "-wal", "-shm"].map(|s| fs::read(sidecar(&file, s)).unwrap());
        let before = snapshot();
        assert_eq!(run(&file, &out).unwrap(), 4);
        assert_eq!(before, snapshot());
        let parsed = Connection::open(out).unwrap();
        let q = |sql| {
            parsed
                .query_row(sql, [], |r| r.get::<_, String>(0))
                .unwrap()
        };
        assert_eq!(
            q("SELECT visited_utc FROM browser_visits WHERE visit_id=1"),
            "1970-01-01 00:00:00.123456 UTC"
        );
        assert_eq!(
            q("SELECT final_url FROM browser_downloads WHERE ended_utc IS NULL"),
            "last"
        );
        assert_eq!(
            q("SELECT label FROM browser_items WHERE added_utc IS NULL AND url_id=1"),
            "example search"
        );
        assert_eq!(
            q("SELECT url FROM browser_visits WHERE visited_utc IS NULL"),
            "https://example.test/"
        );
    }
    #[test]
    fn firefox_uses_unix_microseconds_and_rejects_unrelated_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("places.sqlite");
        let out = dir.path().join("out.db");
        let db = Connection::open(&file).unwrap();
        db.execute_batch("CREATE TABLE unrelated(a)").unwrap();
        assert!(run(&file, &out).is_err());
        assert!(!out.exists());
        db.execute_batch("CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
         CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,visit_date INTEGER,place_id INTEGER,from_visit INTEGER,visit_type INTEGER);
         INSERT INTO moz_places VALUES(1,'https://example.test/',NULL); INSERT INTO moz_historyvisits VALUES(9,123456,1,NULL,1)").unwrap();
        assert_eq!(run(&file, &out).unwrap(), 1);
        let parsed = Connection::open(out).unwrap();
        assert_eq!(
            parsed
                .query_row("SELECT visited_utc FROM browser_visits", [], |r| r
                    .get::<_, String>(0))
                .unwrap(),
            "1970-01-01 00:00:00.123456 UTC"
        );
    }
}
