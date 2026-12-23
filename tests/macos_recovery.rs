use rusqlite::Connection;
use std::{fs, path::Path, process::Command};
fn chunk(tag: u32, body: &[u8]) -> Vec<u8> {
    let mut v = tag.to_le_bytes().to_vec();
    v.extend(17u32.to_le_bytes());
    v.extend((body.len() as u64).to_le_bytes());
    v.extend(body);
    v.resize(v.len().next_multiple_of(8), 0);
    v
}
fn trace(boot: u8, donor: Option<&str>, proc: u64) -> Vec<u8> {
    let mut header = vec![0; 72];
    header[0] = 1;
    header[4] = 1;
    header[16..24].copy_from_slice(&1797753600u64.to_le_bytes());
    header[40..48].copy_from_slice(&[2, 97, 0, 0, 24, 0, 0, 0]);
    header[48..64].fill(boot);
    let mut body = proc.to_le_bytes().to_vec();
    body.extend(9u32.to_le_bytes());
    body.extend([0; 4]);
    let data = if let Some(s) = donor {
        body.extend(1005u64.to_le_bytes());
        body.extend(77u32.to_le_bytes());
        body.extend((s.len() as u16 + 9).to_le_bytes());
        body.extend([0, 0, 2, 1, 34, 4, 0, 0]);
        body.extend((s.len() as u16 + 1).to_le_bytes());
        body.extend(s.as_bytes());
        body.push(0);
        chunk(0x6002, &body)
    } else {
        body.extend([64, 0, 0, 16, 0, 0, 0, 0]);
        body.extend(1000u64.to_le_bytes());
        body.extend([4, 16, 10, 8, 0, 1, 0, 0]);
        body.extend(42u64.to_le_bytes());
        body.extend([5, 0, 0, 0, 0, 0, 24, 0]);
        body.extend([0; 4]);
        body.extend([0xab; 16]);
        body.extend(77u32.to_le_bytes());
        chunk(0x6001, &body)
    };
    let mut pack = b"bv4-".to_vec();
    pack.extend((data.len() as u32).to_le_bytes());
    pack.extend(data);
    pack.extend(b"bv4$");
    [chunk(0x1000, &header), chunk(0x600d, &pack)].concat()
}
fn clock(boot: u8, delta: i64) -> Vec<u8> {
    let mut b = vec![0xb0, 0xbb, 48, 0, 0, 0, 0, 0];
    b.extend([boot; 16]);
    b.extend([1, 0, 0, 0, 1, 0, 0, 0]);
    let start = 1797753600000000000i64;
    b.extend(start.to_le_bytes());
    b.extend([0; 8]);
    b.extend([0x54, 0x73, 0x20, 0]);
    b.extend([0; 12]);
    b.extend((start + delta).to_le_bytes());
    b.extend([0; 8]);
    b
}
fn parse(dir: &Path, name: &str) -> Connection {
    let out = dir.join(format!("{name}.db"));
    let result = Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg("macos-unified")
        .arg(dir.join("Mac.logarchive"))
        .arg("--collection")
        .arg(dir)
        .arg("-o")
        .arg(&out)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{:?}",
        String::from_utf8_lossy(&result.stderr)
    );
    Connection::open(out).unwrap()
}
fn setup(dir: &Path) {
    let ar = dir.join("Mac.logarchive");
    fs::create_dir_all(ar.join("AB")).unwrap();
    fs::create_dir_all(ar.join("Special")).unwrap();
    fs::write(ar.join("Special/a.tracev3"), trace(5, None, 7)).unwrap();
    let mut table = vec![];
    for n in [0x66778899u32, 2, 1, 1, 0x100, 3] {
        table.extend(n.to_le_bytes())
    }
    table.extend(b"%s\0/bin/example\0");
    fs::write(ar.join("AB").join("AB".repeat(15)), table).unwrap();
}
fn count(db: &Connection, cond: &str) -> i64 {
    db.query_row(
        &format!("SELECT count(*) FROM macos_activity WHERE {cond}"),
        [],
        |r| r.get(0),
    )
    .unwrap()
}
#[test]
fn only_consistent_matching_clocks_can_assign_utc() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    setup(root);
    fs::write(root.join("other.timesync"), clock(4, 0)).unwrap();
    fs::create_dir(root.join("Unrelated.logarchive")).unwrap();
    fs::write(
        root.join("Unrelated.logarchive/other.timesync"),
        clock(5, 70),
    )
    .unwrap();
    assert_eq!(
        count(
            &parse(root, "undated"),
            "estimated_utc IS NOT NULL AND time_utc IS NULL AND original_time IS NULL"
        ),
        1
    );
    fs::write(root.join("good.timesync"), clock(5, 0)).unwrap();
    assert_eq!(count(&parse(root,"dated"),"time_utc='2026-12-20 08:00:00.000001 UTC' AND estimated_utc IS NULL AND clock_sources LIKE '%good.timesync'"),1);
    fs::write(root.join("conflict.timesync"), clock(5, 2000)).unwrap();
    assert_eq!(
        count(
            &parse(root, "conflict"),
            "time_utc IS NULL AND estimated_utc IS NULL AND time_basis LIKE 'Conflicting%'"
        ),
        1
    );
}
#[test]
fn oversize_requires_one_answer_matching_boot_and_process() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    setup(root);
    let ar = root.join("Mac.logarchive");
    fs::write(ar.join("wrong.tracev3"), trace(4, Some("other boot"), 7)).unwrap();
    fs::write(ar.join("wrongpid.tracev3"), trace(5, Some("wrong pid"), 8)).unwrap();
    assert_eq!(count(&parse(root, "missing"), "unresolved=1"), 1);
    fs::write(ar.join("good.tracev3"), trace(5, Some("Hello"), 7)).unwrap();
    let db = parse(root, "fixed");
    assert_eq!(count(&db,"unresolved=0 AND message='Hello' AND source_path LIKE '%a.tracev3' AND message_source LIKE '%good.tracev3'"),1);
    assert_eq!(
        db.query_row(
            "SELECT sum(unresolved) FROM macos_activity_files",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    fs::write(ar.join("other.tracev3"), trace(5, Some("another value"), 7)).unwrap();
    assert_eq!(
        count(
            &parse(root, "ambiguous"),
            "unresolved=1 AND message_source IS NULL"
        ),
        1
    );
}
