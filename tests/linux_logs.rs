use rusqlite::Connection;
use std::{fs, io::Read, process::Command};

fn parse(cmd: &str, data: &[u8], ok: bool) -> Connection {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("demo");
    fs::write(&file, data).unwrap();
    fs::write(dir.path().join("unrelated.journal"), b"bogus").unwrap();
    let output = dir.path().join("out.db");
    let result = Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .args(["--json", cmd])
        .arg(&file)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert_eq!(
        result.status.success(),
        ok,
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(file).unwrap(), data);
    if !ok {
        return Connection::open_in_memory().unwrap();
    }
    let db = Connection::open_in_memory().unwrap();
    db.execute("ATTACH ?1 AS src", [output.to_str().unwrap()])
        .unwrap();
    let table = cmd.replace('-', "_");
    db.execute_batch(&format!(
        "CREATE TABLE {table} AS SELECT * FROM src.{table}; DETACH src"
    ))
    .unwrap();
    db
}
fn n(db: &Connection, q: &str) -> i64 {
    db.query_row(q, [], |r| r.get(0)).unwrap()
}

#[test]
fn reads_compact_lz4_and_rejects_incomplete_archives() {
    let mut bytes = vec![];
    flate2::read::GzDecoder::new(&include_bytes!("fixtures/journal/compact-lz4.journal.gz")[..])
        .read_to_end(&mut bytes)
        .unwrap();
    let db = parse("linux-journal", &bytes, true);
    assert_eq!(n(&db, "SELECT count(*) FROM linux_journal"), 24);
    assert_eq!(
        n(&db, "SELECT count(DISTINCT boot_id) FROM linux_journal"),
        2
    );
    assert_eq!(n(&db,"SELECT count(*) FROM linux_journal WHERE entry_no=1 AND time_utc='2023-11-14 22:13:20.000017 UTC' AND host='lab-host'"),1);
    assert_eq!(
        n(
            &db,
            "SELECT count(*) FROM linux_journal WHERE kind='ssh_accepted' AND account='alice'"
        ),
        2
    );
    assert_eq!(
        n(
            &db,
            "SELECT count(*) FROM linux_journal WHERE process='sudo' AND message IS NOT NULL"
        ),
        0
    );
    assert_eq!(
        n(&db, "SELECT max(length(message)) FROM linux_journal"),
        828
    );
    parse("linux-journal", &bytes[..400], false);
    parse("linux-journal", b"not a journal", false);
}

#[test]
fn audit_record_boundaries_and_outcomes() {
    let db=parse("linux-audit",br#"node=h1 type=SYSCALL msg=audit(1700000000.123:8): success=yes auid=4294967295 uid=0 exe=2F746D702F64656D6F
node=h2 type=EXECVE msg=audit(1700000000.123:8): argc=1 a0="PRIVATE"
node=h1 type=EXECVE msg=audit(1700000000.123:8): argc=2 a1="PRIVATE"
node=h1 type=CWD msg=audit(1700000000.123:8): cwd="/home/a user"
node=h1 type=PATH msg=audit(1700000000.123:8): name="/tmp/demo"
node=h1 type=PATH msg=audit(1700000000.123:8): name="/lib/ld.so"
node=h1 type=EXECVE msg=audit(1700000000.124:8): argc=1
node=h1 type=SYSCALL msg=audit(1700000000.124:8): success=no exe="/tmp/demo"
type=USER_AUTH msg=audit(1700000000.124:9): msg='op=PAM acct="1234" addr=192.0.2.1 res=failed'
type=AVC msg=audit(1700000000.124:10): avc:  denied  { write } for pid=123 comm="app"
type=SYSCALL msg=audit(1700000000.124:11): success=yes exe="/tmp/demo"
nonsense
"#,true);
    assert_eq!(n(&db, "SELECT count(*) FROM linux_audit"), 6);
    assert_eq!(n(&db,"SELECT count(*) FROM linux_audit WHERE kind='audit_exec_success' AND executable='/tmp/demo' AND auid IS NULL AND line_start=1 AND line_end=6 AND json_array_length(records)=5 AND cwd='/home/a user' AND time_utc='2023-11-14 22:13:20.123000 UTC'"),1);
    assert_eq!(
        n(
            &db,
            "SELECT count(*) FROM linux_audit WHERE kind='audit_exec_failed'"
        ),
        1
    );
    assert_eq!(
        n(
            &db,
            "SELECT count(*) FROM linux_audit WHERE kind='audit_exec_unknown' AND host='h2'"
        ),
        1
    );
    assert_eq!(
        n(
            &db,
            "SELECT count(*) FROM linux_audit WHERE kind='audit_avc_denied' AND pid=123"
        ),
        1
    );
    assert_eq!(n(&db,"SELECT count(*) FROM linux_audit WHERE account='1234' AND result='failed' AND remote_ip='192.0.2.1'"),1);
    assert_eq!(
        n(
            &db,
            "SELECT count(*) FROM linux_audit WHERE records LIKE '%PRIVATE%'"
        ),
        0
    );
    parse("linux-audit", b"type=SYSCALL msg=audit(bad)", false);
}

#[test]
fn preserve_unknown_numeric_types_and_nested_denials() {
    let db = parse("linux-audit", b"type=UNKNOWN[1334] msg=audit(1700000000.123:12): op=UNLOAD\ntype=USER_AVC msg=audit(1700000000.123:13): pid=81 msg='avc: denied { send_msg }'\n", true);
    assert_eq!(n(&db,"SELECT count(*) FROM linux_audit WHERE record_types='UNKNOWN[1334]' AND kind='audit_record' AND line_start=1"),1);
    assert_eq!(
        n(
            &db,
            "SELECT count(*) FROM linux_audit WHERE kind='audit_avc_denied' AND pid=81"
        ),
        1
    );
}
