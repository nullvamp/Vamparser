use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use rusqlite::Connection;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::Command,
};

fn archived() -> Vec<u8> {
    let mut data = vec![];
    GzDecoder::new(&include_bytes!("fixtures/journal/compact-lz4.journal.gz")[..])
        .read_to_end(&mut data)
        .unwrap();
    data
}
fn word(data: &[u8], at: usize) -> usize {
    u64::from_le_bytes(data[at..at + 8].try_into().unwrap()) as usize
}
fn count(db: &Connection, sql: &str) -> usize {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn recover(data: &[u8], expected: usize) {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("archive.journal~");
    let db = tmp.path().join("out.db");
    fs::write(&file, data).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg("linux-journal")
        .arg(&file)
        .arg("-o")
        .arg(&db)
        .output()
        .unwrap();
    assert_eq!(fs::read(file).unwrap(), data);
    let warning = String::from_utf8_lossy(&result.stderr);
    assert!(
        result.status.success() && warning.contains("Recovered"),
        "{warning}"
    );
    let con = Connection::open(db).unwrap();
    assert_eq!(count(&con, "SELECT count(*) FROM linux_journal"), expected);
    assert_eq!(
        count(
            &con,
            "SELECT recovered FROM journal_recovery WHERE expected='24'"
        ),
        expected
    );
    let mut stmt = con
        .prepare("SELECT seqnum,source_offset FROM linux_journal WHERE recovered=1")
        .unwrap();
    let mut rows = stmt.query([]).unwrap();
    let mut checked = 0;
    while let Some(row) = rows.next().unwrap() {
        let offset: usize = row.get(1).unwrap();
        assert_eq!(data[offset], 3);
        assert_eq!(
            word(data, offset + 16).to_string(),
            row.get::<_, String>(0).unwrap()
        );
        checked += 1;
    }
    assert_eq!(checked, expected);
}

#[test]
fn recover_truncated_index_and_middle_record() {
    let mut data = archived();
    let mut at = word(&data, 88);
    let mut entries = vec![];
    while at <= word(&data, 136) {
        if data[at] == 3 {
            entries.push(at)
        }
        at += word(&data, at + 8).next_multiple_of(8);
    }
    assert_eq!(entries.len(), 24);
    recover(&data[..entries[12] + 20], 12);
    let index = word(&data, 176);
    data[index + 8..index + 16].fill(255);
    recover(&data, 24);
    data[entries[11] + 64..entries[11] + 68].fill(255);
    recover(&data, 23);
}

fn run(file: &Path, rotation: &Path, db: &Path) -> bool {
    Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg("linux-audit")
        .arg(file)
        .arg("--rotation")
        .arg(rotation)
        .arg("-o")
        .arg(db)
        .output()
        .unwrap()
        .status
        .success()
}

#[test]
fn joins_only_matching_keys_across_rotations() {
    let dir = tempfile::tempdir().unwrap();
    let current = dir.path().join("audit.log");
    let old = dir.path().join("audit.log.1.gz");
    let db = dir.path().join("out.db");
    let mut gzip = GzEncoder::new(vec![], Compression::fast());
    gzip.write_all(b"node=lab type=SYSCALL msg=audit(1700000001.012:5): success=yes uid=1001 exe=\"/tmp/test\"\nnode=lab type=SYSCALL msg=audit(1700000001.012:6): success=no exe=\"/tmp/failed\"\n").unwrap();
    fs::write(&old, gzip.finish().unwrap()).unwrap();
    fs::write(&current,b"node=other type=EXECVE msg=audit(1700000001.012:5): argc=1\nnode=lab type=EXECVE msg=audit(1700000001.012:5): argc=1\nnode=lab type=EXECVE msg=audit(1700000001.013:5): argc=1\nnode=lab type=EXECVE msg=audit(1700000001.012:6): argc=1\n").unwrap();
    assert!(run(&current, &old, &db));
    let con = Connection::open(db).unwrap();
    assert_eq!(count(&con, "SELECT count(*) FROM linux_audit"), 4);
    assert_eq!(
        count(
            &con,
            "SELECT count(*) FROM linux_audit WHERE spans_files=1 AND kind='audit_exec_failed'"
        ),
        1
    );
    assert_eq!(
        count(
            &con,
            "SELECT count(*) FROM linux_audit WHERE kind='audit_exec_unknown'"
        ),
        2
    );
    assert_eq!(count(&con,"SELECT count(*) FROM linux_audit WHERE kind='audit_exec_success' AND spans_files=1 AND json_extract(records,'$[0].file')='audit.log.1.gz' AND json_extract(records,'$[1].file')='audit.log' AND json_extract(records,'$[1].line')=2"),1);
    let other = dir.path().join("other");
    fs::create_dir(&other).unwrap();
    fs::copy(&old, other.join("audit.log.1.gz")).unwrap();
    assert!(!run(
        &current,
        &other.join("audit.log.1.gz"),
        &other.join("other.db")
    ));
    assert!(!run(&current, &current, &other.join("duplicate.db")));
}
