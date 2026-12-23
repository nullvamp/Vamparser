//! Multi-file WMI repositories and extracted NTFS transaction logs.
//! Both readers work in memory. Only the explicitly named files are inputs.
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::{fs, io::Read, path::Path};

pub(crate) fn read(path: &Path, mib: u64) -> Result<Vec<u8>> {
    let m = path
        .symlink_metadata()
        .with_context(|| format!("Missing input {}", path.display()))?;
    ensure!(m.is_file() && !m.is_symlink(), "Expected an ordinary file");
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            m.file_attributes() & 0x400 == 0,
            "Linked files are unsupported"
        );
    }
    let limit = mib * 1024 * 1024;
    ensure!(
        m.len() > 0 && m.len() <= limit,
        "Expected a nonempty file up to {mib} MiB at {}",
        path.display()
    );
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == m.len(), "Input changed while reading");
    Ok(bytes)
}

fn action(i: &wmi::Instance) -> Option<String> {
    [
        "CommandLineTemplate",
        "ExecutablePath",
        "ScriptText",
        "ScriptFileName",
        "Text",
        "InsertionStringTemplates",
        "Message",
    ]
    .iter()
    .find_map(|key| i.get(key))
    .map(ToString::to_string)
}

pub fn subscriptions(input: &Path, output: &Path) -> Result<usize> {
    ensure!(!output.exists(), "Choose a new output database for WMI");
    ensure!(
        input
            .file_name()
            .is_some_and(|s| s.eq_ignore_ascii_case("OBJECTS.DATA")),
        "Select the repository's OBJECTS.DATA file"
    );
    let objects = read(input, 512)?;
    let index = read(&input.with_file_name("INDEX.BTR"), 128)?;
    let mut maps = Vec::new();
    for i in 1..=3 {
        let map = input.with_file_name(format!("MAPPING{i}.MAP"));
        match map.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            _ => maps.push(read(&map, 32)?),
        }
    }
    ensure!(!maps.is_empty(),"Keep at least one MAPPING1.MAP, MAPPING2.MAP or MAPPING3.MAP beside OBJECTS.DATA and INDEX.BTR");
    let refs = maps.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let repo = wmi::Repository::open(&objects, &index, &refs)?;
    ensure!(
        !repo.classes("__SystemClass").is_empty() || !repo.classes("root").is_empty(),
        "WMI index or mapping does not resolve the repository's classes"
    );
    let subs = wmi::subscriptions(&repo);
    let mut db = Connection::open(output)?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE wmi_subscriptions(
        source_path TEXT,mapping_version INTEGER,kind TEXT,namespace TEXT,class_name TEXT,name TEXT,
        filter_ref TEXT,consumer_ref TEXT,consumer_class TEXT,query TEXT,action TEXT,
        instance_time_1_utc TEXT,instance_time_2_utc TEXT,properties TEXT);
        CREATE TABLE wmi_problems(message TEXT)",
    )?;
    let path = input.to_string_lossy();
    let mut count = 0;
    {
        let mut insert =
            tx.prepare("INSERT INTO wmi_subscriptions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
        for (kind, instances) in [("filter", &subs.filters), ("consumer", &subs.consumers)] {
            for item in instances {
                let props = item
                    .properties
                    .iter()
                    .filter_map(|(k, v)| Some((k.clone(), Value::String(v.as_ref()?.to_string()))))
                    .collect::<serde_json::Map<_, _>>();
                let times = item.times.map(|v| v.and_then(|t| t.to_iso8601()));
                count += insert.execute(params![
                    path,
                    repo.version(),
                    kind,
                    item.namespace,
                    item.class,
                    item.text("Name"),
                    None::<String>,
                    None::<String>,
                    (kind == "consumer").then_some(&item.class),
                    item.text("Query"),
                    action(item),
                    times[0],
                    times[1],
                    Value::Object(props).to_string()
                ])?;
            }
        }
        for b in &subs.bindings {
            let times = b.times.map(|v| v.and_then(|t| t.to_iso8601()));
            count += insert.execute(params![
                path,
                repo.version(),
                "binding",
                b.namespace,
                "__FilterToConsumerBinding",
                None::<String>,
                b.filter,
                b.consumer,
                b.consumer_class,
                b.query,
                b.action,
                times[0],
                times[1],
                None::<String>
            ])?;
        }
    }
    let problems = repo.problems.len() + subs.problems.len();
    if problems > 0 {
        eprintln!(
            "WMI reader reported {problems} issues. Check wmi_problems for incomplete records."
        );
        for p in repo.problems.iter().chain(&subs.problems) {
            tx.execute("INSERT INTO wmi_problems VALUES(?)", [p])?;
        }
    }
    tx.commit()?;
    Ok(count)
}

fn filenames(items: &[ntfslog::FileName]) -> Option<String> {
    if items.is_empty() {
        return None;
    }
    Some(Value::Array(items.iter().map(|n| json!({
        "name":n.name, "escaped":n.name_escaped, "namespace":format!("{:?}",n.namespace),
        "file":n.file.map(|f|f.to_string()),"parent":n.parent.to_string(),"size":n.size,
        "created":n.created.to_iso8601(),"modified":n.modified.to_iso8601(),
        "changed":n.changed.to_iso8601(),"accessed":n.accessed.to_iso8601()
    })).collect()).to_string())
}
fn times(t: Option<&ntfslog::StandardTimes>) -> Option<String> {
    let t = t?;
    Some(json!({"created":t.created.and_then(|x|x.to_iso8601()),"modified":t.modified.and_then(|x|x.to_iso8601()),
        "changed":t.changed.and_then(|x|x.to_iso8601()),"accessed":t.accessed.and_then(|x|x.to_iso8601())}).to_string())
}
pub fn transactions(input: &Path, output: &Path) -> Result<usize> {
    ensure!(
        !output.exists(),
        "Choose a new output database for the NTFS log"
    );
    let data = read(input, 256)?;
    let log = ntfslog::parse(&data);
    drop(data);
    let restart=log.restart().context("No readable NTFS restart page. Check that the extracted $LogFile is initialized and complete")?;
    let mut db = Connection::open(output)?;
    let tx = db.transaction()?;
    tx.execute_batch("CREATE TABLE ntfs_log_records(source_path TEXT,lsn TEXT PRIMARY KEY,previous_lsn TEXT,undo_next_lsn TEXT,
        file_offset INTEGER,transaction_id INTEGER,record_type TEXT,redo TEXT,undo TEXT,redo_code INTEGER,undo_code INTEGER,
        target_attribute INTEGER,target_vcn INTEGER,mft_record INTEGER,offset_in_target INTEGER,
        file_names TEXT,redo_names TEXT,undo_names TEXT,redo_times TEXT,undo_times TEXT,
        cluster_size INTEGER,cluster_size_source TEXT,log_version TEXT);
        CREATE TABLE ntfs_log_problems(file_offset INTEGER,problem TEXT)")?;
    let version = format!("{}.{}", restart.version.major, restart.version.minor);
    let origin = format!("{:?}", log.cluster_size_source);
    let path = input.to_string_lossy();
    {
        let mut q = tx.prepare(
            "INSERT INTO ntfs_log_records VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )?;
        for r in &log.records {
            let u = r.update();
            let kind = match &r.body {
                ntfslog::Body::Update(_) => "Update",
                ntfslog::Body::Checkpoint(_) => "Checkpoint",
                _ => "Other",
            };
            let names = u
                .map(|x| {
                    x.redo_names
                        .iter()
                        .chain(&x.undo_names)
                        .map(|n| n.name.as_str())
                        .collect::<Vec<_>>()
                        .join(" | ")
                })
                .filter(|s| !s.is_empty());
            q.execute(params![
                path,
                r.lsn.to_string(),
                r.previous_lsn.to_string(),
                r.undo_next_lsn.to_string(),
                r.offset,
                r.transaction_id,
                kind,
                u.map(|v| v.redo.to_string()),
                u.map(|v| v.undo.to_string()),
                u.map(|v| v.redo.code()),
                u.map(|v| v.undo.code()),
                u.map(|v| v.target_attribute),
                u.map(|v| v.target_vcn),
                u.and_then(|v| v.mft_record)
                    .and_then(|m| i64::try_from(m).ok()),
                u.and_then(|v| v.offset_in_target)
                    .and_then(|m| i64::try_from(m).ok()),
                names,
                u.and_then(|v| filenames(&v.redo_names)),
                u.and_then(|v| filenames(&v.undo_names)),
                times(u.and_then(|v| v.redo_times.as_ref())),
                times(u.and_then(|v| v.undo_times.as_ref())),
                log.cluster_size,
                origin,
                version
            ])?;
        }
    }
    if !log.problems.is_empty() {
        eprintln!("NTFS log reader reported {} issues. Check ntfs_log_problems for affected byte offsets.",log.problems.len());
        for p in &log.problems {
            tx.execute(
                "INSERT INTO ntfs_log_problems VALUES(?,?)",
                params![p.offset, format!("{:?}", p.kind)],
            )?;
        }
    }
    tx.commit()?;
    Ok(log.records.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incomplete_stores_do_not_create_results() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("OBJECTS.DATA");
        let out = dir.path().join("test.db");
        fs::write(&file, [0; 8192]).unwrap();
        assert!(subscriptions(&file, &out).is_err());
        fs::write(dir.path().join("INDEX.BTR"), [0; 8192]).unwrap();
        assert!(subscriptions(&file, &out).is_err());
        fs::write(dir.path().join("MAPPING1.MAP"), [0; 128]).unwrap();
        assert!(subscriptions(&file, &out).is_err());
        fs::write(&file, b"RSTR").unwrap();
        assert!(transactions(&file, &out).is_err());
        assert!(!out.exists());
    }
}
