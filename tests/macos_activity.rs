use flate2::{write::GzEncoder, Compression};
use rusqlite::Connection;
use std::{fs, io::Write, path::Path, process::Command};
fn parse(cmd: &str, input: &Path, out: &Path) -> bool {
    Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg(cmd)
        .arg(input)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap()
        .status
        .success()
}
fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut w = GzEncoder::new(Vec::new(), Compression::fast());
    w.write_all(bytes).unwrap();
    w.finish().unwrap()
}
fn block(v: u8, path: &[u8], id: u64, flags: u32) -> Vec<u8> {
    let mut data = vec![b'0' + v, b'S', b'L', b'D', 0, 0, 0, 0, 0, 0, 0, 0];
    data.extend(path);
    data.push(0);
    data.extend(id.to_le_bytes());
    data.extend(flags.to_le_bytes());
    if v > 1 {
        data.extend(u64::MAX.to_le_bytes())
    }
    if v == 3 {
        data.extend((-3i32).to_le_bytes())
    }
    let n = data.len() as u32;
    data[8..12].copy_from_slice(&n.to_le_bytes());
    data
}
#[test]
fn mixed_versions_gzip_members_and_damaged_tail() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join(".fseventsd");
    fs::create_dir(&dir).unwrap();
    let path = dir.join("000000000000abcd");
    let mut data = gzip(&block(1, b"", 1, 0x02000000));
    data.extend(gzip(&block(2, b"Photo", 2, 0x00800011)));
    data.extend(gzip(&block(3, b"file\xff", u64::MAX, 0x01000008)));
    data.extend([31, 139, 8]);
    fs::write(&path, &data).unwrap();
    fs::write(dir.join("fseventsd-uuid"), "ignored").unwrap();
    fs::write(dir.join("000000000000cdef"), block(3, b"second", 3, 2)).unwrap();
    let out = temp.path().join("fs.db");
    assert!(parse("macos-fsevents", &dir, &out));
    let db = Connection::open(out).unwrap();
    let count = |q| db.query_row(q, [], |r| r.get::<_, usize>(0)).unwrap();
    assert_eq!(
        count("SELECT count(*) FROM macos_activity WHERE time_utc IS NULL"),
        4
    );
    assert_eq!(count("SELECT count(*) FROM macos_activity WHERE event_id='18446744073709551615' AND file_id=event_id AND path_hex='66696c65ff' AND extra_value=-3"),1);
    assert_eq!(count("SELECT count(*) FROM macos_activity WHERE actions='Created, Modified' AND source_locator='member 2, expanded byte 12'"),1);
    assert_eq!(
        count("SELECT count(*) FROM macos_activity_files WHERE warnings>0"),
        1
    );
    assert_eq!(data, fs::read(path).unwrap());
}
#[test]
fn export_records_keep_offsets_and_unknown_times() {
    let temp = tempfile::tempdir().unwrap();
    let good = r#"{"timestamp":"2026-04-05 09:45:01.123456+0300","processImagePath":"/Applications/App","eventMessage":"<private>","processID":22,"eventType":"logEvent","userID":501,"threadID":18446744073709551615}"#;
    let other = r#"{"eventType":"activityCreateEvent","timestamp":"2026-04-05 10:30:00","eventMessage":"no offset"}"#;
    for (i, s) in [
        format!("[\n{good},\n{other},{{"),
        format!("{good}\ninvalid\n{other}\n"),
    ]
    .iter()
    .enumerate()
    {
        let path = temp.path().join("mac.json");
        fs::write(&path, s).unwrap();
        let out = temp.path().join(format!("export{i}.db"));
        assert!(parse("macos-unified", &path, &out));
        let db = Connection::open(out).unwrap();
        let count = |q| db.query_row(q, [], |r| r.get::<_, usize>(0)).unwrap();
        assert_eq!(count("SELECT count(*) FROM macos_activity WHERE time_utc='2026-04-05 06:45:01.123456 UTC' AND message='<private>' AND thread_id='18446744073709551615' AND uid=501"),1);
        assert_eq!(count("SELECT count(*) FROM macos_activity WHERE time_utc IS NULL AND original_time IS NOT NULL"),1);
        assert_eq!(count("SELECT warnings FROM macos_activity_files"), 2);
    }
}
#[test]
fn unrelated_or_damaged_inputs_leave_no_database() {
    let temp = tempfile::tempdir().unwrap();
    for (cmd, name, bytes) in [
        ("macos-unified", "file.tracev3", b"\0\x10\0\0bad".as_slice()),
        ("macos-unified", "other.json", b"[{}]"),
        ("macos-fsevents", "log", b"3SLD0000\xff\xff\xff\xff"),
    ] {
        let file = temp.path().join(name);
        fs::write(&file, bytes).unwrap();
        let out = temp.path().join("empty.db");
        assert!(!parse(cmd, &file, &out));
        assert!(!out.exists());
    }
}
