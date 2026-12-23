use rusqlite::Connection;
use std::{fs, io::Write, path::Path, process::Command};

fn parse(root: &Path, file: &str, input: impl AsRef<[u8]>) -> Connection {
    let p = root.join(file);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, &input).unwrap();
    let db = tempfile::tempdir_in(root).unwrap();
    let output = db.path().join("parsed.db");
    let result = Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg("macos-access")
        .arg(&p)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(&p).unwrap(), input.as_ref());
    let final_path = root.join(format!(
        "{}.db",
        db.path().file_name().unwrap().to_string_lossy()
    ));
    fs::rename(&output, &final_path).unwrap();
    Connection::open(final_path).unwrap()
}
fn n(db: &Connection, filter: &str) -> i64 {
    db.query_row(
        &format!("SELECT count(*) FROM macos_access WHERE {filter}"),
        [],
        |r| r.get(0),
    )
    .unwrap()
}
#[test]
fn per_user_and_root_history_preserve_multiline_and_local_context() {
    let tmp = tempfile::tempdir().unwrap();
    let db = parse(
        tmp.path(),
        "System/Volumes/Data/Users/sam/.zsh_sessions/ABC-001.historynew",
        ": 1609459200:4;echo \\\n  EXCLUDED_ARGUMENT\n: 1609459210:0;sudo /bin/date\n",
    );
    assert_eq!(
        n(&db, "account='sam' AND session='ABC-001' AND shell='zsh'"),
        2
    );
    assert_eq!(n(&db,"time_utc='2021-01-01 00:00:00.000000 UTC' AND duration_seconds=4 AND source_locator='Lines 1-2' AND command LIKE '%EXCLUDED_ARGUMENT%' AND summary NOT LIKE '%EXCLUDED_ARGUMENT%'"),1);
    assert_eq!(n(&db, "setting='/bin/date' AND program='sudo'"), 1);
    let db = parse(
        tmp.path(),
        "private/var/root/.bash_history",
        "#1609459200\npwd\n#1609459220\necho test\n",
    );
    assert_eq!(
        n(
            &db,
            "account='root' AND shell='bash' AND time_utc IS NOT NULL"
        ),
        2
    );
    let db = parse(
        tmp.path(),
        "Users/sam/.bash_sessions/ABC-001.session",
        "echo Restored session: \"$(/bin/date -r 1609459200)\"\nignored content\n",
    );
    assert_eq!(n(&db,"kind='macos_access_session' AND command IS NULL AND session='ABC-001' AND time_utc IS NOT NULL"),1);
}
#[test]
fn public_key_fingerprints_omit_options_comments_and_hashed_host_names() {
    let tmp = tempfile::tempdir().unwrap();
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    let db = parse(
        tmp.path(),
        "Users/dana/.ssh/authorized_keys",
        format!("from=\"example.org\",restrict {key} PRIVATE_COMMENT\nssh-ed25519 invalid\n"),
    );
    assert_eq!(n(&db,"account='dana' AND setting='from, restrict' AND summary NOT LIKE '%example.org%' AND summary NOT LIKE '%PRIVATE_COMMENT%' AND fingerprint='SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA'"),1);
    assert_eq!(n(&db, "1"), 1);
    let db = parse(
        tmp.path(),
        "Users/dana/.ssh/known_hosts",
        format!("@revoked [test.example]:2022,host.example {key}\n|1|test|opaque {key}\n"),
    );
    assert_eq!(
        n(&db, "peer='Hashed host' AND summary NOT LIKE '%opaque%'"),
        1
    );
    assert_eq!(n(&db, "setting='@revoked'"), 2);
    assert_eq!(n(&db, "port=2022"), 1);
}
#[test]
fn logs_preserve_unknown_dates_and_exclude_unrelated_messages() {
    let tmp = tempfile::tempdir().unwrap();
    let data=b"Dec  1 09:20:10 test sshd[1]: Failed password for invalid user alice from 192.0.2.4 port 4243 ssh2\n2026-01-01T02:00:00+02:00 test screensharingd[1]: Authentication: SUCCEEDED :: User Name: Sam Test :: Viewer Address: 2001:db8::1 :: Type: DH\nDec  1 09:20:14 test other[7]: Accepted publickey for dana from 192.0.2.1 port 1234 ssh2\nDec  1 09:22:00 test sudo[2]: alice : TTY=ttys001 ; PWD=/Users/alice ; USER=root ; COMMAND=/bin/date PRIVATE_ARG\n";
    let mut zip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    zip.write_all(data).unwrap();
    let db = parse(
        tmp.path(),
        "private/var/log/system.log.1.gz",
        zip.finish().unwrap(),
    );
    assert_eq!(n(&db, "1"), 3);
    assert_eq!(n(&db, "time_utc IS NULL AND original_time LIKE 'Dec%'"), 2);
    assert_eq!(n(&db,"kind='macos_access_screen_ok' AND peer='2001:db8::1' AND account='Sam Test' AND time_utc='2026-01-01 00:00:00.000000 UTC'"),1);
    assert_eq!(n(&db, "setting='Invalid user'"), 1);
    assert_eq!(n(&db,"kind='macos_access_sudo' AND terminal='ttys001' AND summary NOT LIKE '%PRIVATE_ARG%' AND command IS NULL"),1);
}
#[test]
fn sudoers_and_sshd_do_not_follow_external_includes() {
    let tmp = tempfile::tempdir().unwrap();
    let db = parse(
        tmp.path(),
        "private/etc/sudoers.d/group",
        "%staff ALL=(root) NOPASSWD: /bin/date, PASSWD: /bin/ls\n@includedir /other/policy\n",
    );
    assert_eq!(n(&db, "account='%staff' AND target_user='root'"), 2);
    assert_eq!(n(&db, "setting='NOPASSWD' AND program='/bin/date'"), 1);
    let db = parse(
        tmp.path(),
        "private/etc/ssh/sshd_config",
        "Include /private/etc/ssh/sshd_config.d/*\nPort 22\nMatch User test\nPermitRootLogin no\n",
    );
    assert_eq!(n(&db, "1"), 3);
    assert_eq!(
        n(
            &db,
            "summary LIKE 'Conditional%' AND setting='permitrootlogin no'"
        ),
        1
    );
}
