use flate2::{write::GzEncoder, Compression};
use rusqlite::Connection;
use std::{fs, io::Write, process::Command};

fn parse(name: &str, bytes: &[u8], cmd: &str) -> (tempfile::TempDir, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(name);
    fs::write(&file, bytes).unwrap();
    let db = dir.path().join("out.db");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_vamparser"))
            .args(["--json", cmd])
            .arg(&file)
            .arg("-o")
            .arg(&db)
            .output()
            .unwrap()
    };
    let out = run();
    assert!(
        out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!run().status.success());
    assert_eq!(fs::read(file).unwrap(), bytes);
    (dir, Connection::open(db).unwrap())
}
fn n(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn accounts_keep_exact_ids_without_passwords() {
    let (dir,db)=parse("passwd",b"root:x:0:0::/root:/bin/bash\nother:PRIVATE:0:7:PRIVATE:/home/other:/bin/sh\nbroken:x:bad:id:::x\n","linux-system");
    assert_eq!(n(&db, "SELECT count(*) FROM linux_system WHERE uid=0"), 2);
    assert!(!fs::read(dir.path().join("out.db"))
        .unwrap()
        .windows(7)
        .any(|b| b == b"PRIVATE"));
    let (_dir, db) = parse(
        "group",
        b"sudo:x:27:alice,bob\nstaff:x:100:\n",
        "linux-system",
    );
    assert_eq!(
        n(
            &db,
            "SELECT json_array_length(members) FROM linux_system WHERE group_name='sudo'"
        ),
        2
    );
    let (_dir, db) = parse(
        "os-release",
        b"PRETTY_NAME=\"Test Linux\"\nID=test\nVERSION_ID='12'\n",
        "linux-system",
    );
    assert_eq!(
        n(
            &db,
            "SELECT count(*) FROM linux_system WHERE distribution='Test Linux' AND version='12'"
        ),
        1
    );
}

#[test]
fn rotated_auth_logs_keep_local_dates_and_distinguish_denials() {
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    gzip.write_all(b"Dec  1 14:23:11 srv sshd[1]: Failed password for invalid user  bob from 192.0.2.32 port 22 ssh2\n\
2026-01-10T10:03:04.123456+03:00 srv sshd-session[5]: Accepted publickey for alice from 2001:db8::1 port 2333 ssh2\n\
Dec 10 02:02:02 srv sudo:    alice : TTY=pts/2 ; PWD=/ ; USER=root ; COMMAND=/bin/echo PRIVATE\n\
Dec 10 02:02:02 srv sudo:    bob : user NOT in sudoers ; TTY=pts/2 ; PWD=/ ; USER=root ; COMMAND=/bin/id\n\
Dec 10 02:02:03 srv sshd[6]: Accepted password for bob from bad-address port 1\n\
Dec 10 02:02:04 srv other[6]: Accepted password for bob from 192.0.2.23 port 42\n").unwrap();
    let data = gzip.finish().unwrap();
    let (dir, db) = parse("auth.log.1.gz", &data, "linux-auth");
    assert_eq!(n(&db, "SELECT count(*) FROM linux_auth"), 4);
    assert_eq!(n(&db,"SELECT count(*) FROM linux_auth WHERE kind='ssh_failed' AND account='bob' AND invalid_user=1 AND time_utc IS NULL AND original_time='Dec  1 14:23:11'"),1);
    assert_eq!(n(&db,"SELECT count(*) FROM linux_auth WHERE kind='ssh_accepted' AND time_utc='2026-01-10 07:03:04.123456 UTC' AND line=2"),1);
    assert_eq!(
        n(
            &db,
            "SELECT count(*) FROM linux_auth WHERE kind='sudo_denied' AND account='bob'"
        ),
        1
    );
    assert_eq!(
        n(
            &db,
            "SELECT count(*) FROM linux_auth WHERE kind='sudo_command' AND program='/bin/echo'"
        ),
        1
    );
    assert!(!fs::read(dir.path().join("out.db"))
        .unwrap()
        .windows(7)
        .any(|b| b == b"PRIVATE"));
}

#[test]
fn journal_json_uses_microseconds_and_ignores_unrelated_messages() {
    let data=br#"{"__REALTIME_TIMESTAMP":"1735689600123456","_HOSTNAME":"box","_COMM":"sshd","MESSAGE":"Accepted password for root from 192.0.2.23 port 2345 ssh2"}
{"__REALTIME_TIMESTAMP":"1735689600123456","_HOSTNAME":"box","_COMM":"other","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted password for root from 192.0.2.2 port 3333"}
{"MESSAGE":"no timestamp"}
invalid
"#;
    let (_dir, db) = parse("journal.jsonl", data, "linux-auth");
    assert_eq!(n(&db, "SELECT count(*) FROM linux_auth"), 1);
    assert_eq!(n(&db,"SELECT count(*) FROM linux_auth WHERE time_utc='2025-01-01 00:00:00.123456 UTC' AND account='root'"),1);
}

#[test]
fn damaged_gzip_and_oversized_lines_fail_without_committing() {
    let dir = tempfile::tempdir().unwrap();
    for (name, bytes) in [
        ("secure.1.gz", vec![0x1f, 0x8b, 8]),
        ("auth.log", vec![b'A'; 1024 * 1024 + 1]),
    ] {
        let file = dir.path().join(name);
        fs::write(&file, bytes).unwrap();
        let db = file.with_extension("db");
        let result = Command::new(env!("CARGO_BIN_EXE_vamparser"))
            .arg("linux-auth")
            .arg(file)
            .arg("-o")
            .arg(&db)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert_eq!(
            n(
                &Connection::open(db).unwrap(),
                "SELECT count(*) FROM sqlite_master WHERE name='linux_auth'"
            ),
            0
        );
    }
}
