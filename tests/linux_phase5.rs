use base64::{engine::general_purpose::STANDARD, Engine};
use rusqlite::Connection;
use std::{fs, io::Write, path::Path, process::Command};
const EXE: &str = env!("CARGO_BIN_EXE_vamparser");
fn write(root: &Path, name: &str, data: impl AsRef<[u8]>) {
    let path = root.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap()
}
fn run(root: &Path, name: &str, cmd: &str, args: &[&str]) -> Connection {
    let out = root.join(format!("{}.db", name.replace('/', "-")));
    let r = Command::new(EXE)
        .arg(cmd)
        .arg(root.join(name))
        .args(args)
        .arg("-o")
        .arg(&out)
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    Connection::open(out).unwrap()
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}
fn row(typ: u8, ts: u32, pid: u32) -> Vec<u8> {
    let mut b = vec![0; 384];
    b[0] = typ;
    b[4..8].copy_from_slice(&pid.to_le_bytes());
    b[8..13].copy_from_slice(b"pts/1");
    b[340..344].copy_from_slice(&ts.to_le_bytes());
    if typ == 7 {
        b[44..48].copy_from_slice(b"mira");
        b[348..352].copy_from_slice(&[192, 0, 2, 3]);
    }
    b
}
#[test]
fn matching_session_boundaries_keep_original_fields() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let t = 1735689600;
    write(
        root,
        "wtmp",
        [
            row(7, t, 33),
            row(8, t + 10, 33),
            row(7, t + 20, 33),
            row(2, t + 23, 1),
            row(8, t + 25, 33),
            row(7, t + 30, 33),
            row(8, t + 31, 52),
        ]
        .concat(),
    );
    let db = run(root, "wtmp", "linux-sessions", &[]);
    assert_eq!(
        count(
            &db,
            "select count(*) from linux_sessions where duration_seconds is not null"
        ),
        1
    );
    assert_eq!(count(&db,"select count(*) from linux_sessions where source_offset=384 and remote_ip='192.0.2.3' and original_ip is null and login_offset=0 and duration_seconds=10 and account='mira' and original_account is null"),1);
}
#[test]
fn big_endian_gzip_and_failure_log() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let mut b = vec![0u8; 400];
    b[1] = 7;
    b[44..48].copy_from_slice(b"demo");
    b[344..352].copy_from_slice(&1735689600u64.to_be_bytes());
    b[352..360].copy_from_slice(&123456u64.to_be_bytes());
    b[360..376].copy_from_slice(
        &"2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    let mut gz = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
    gz.write_all(&b).unwrap();
    write(root, "btmp.1.gz", gz.finish().unwrap());
    let db = run(root, "btmp.1.gz", "linux-sessions", &[]);
    assert_eq!(count(&db,"select count(*) from linux_sessions where kind='login_failed' and remote_ip='2001:db8::2' and byte_order='big' and time_utc='2025-01-01 00:00:00.123456 UTC'"),1);
}
#[test]
fn sparse_lastlog_uses_host_order_only_when_supported() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let mut a = vec![0u8; 292 * 3];
    // Both byte orders give plausible dates for this value.
    a[584..588].copy_from_slice(&1735689500u32.to_le_bytes());
    a[588..592].copy_from_slice(b"tty1");
    write(root, "lastlog", &a);
    write(root, "var/log/lastlog", a);
    let db = run(root, "lastlog", "linux-sessions", &[]);
    assert_eq!(count(&db,"select count(*) from linux_sessions where uid=2 and time_utc is null and byte_order='unresolved'"),1);
    write(
        root,
        "var/log/wtmp",
        [row(7, 1735689600, 15), row(8, 1735689690, 15)].concat(),
    );
    let db = run(
        root,
        "var/log/lastlog",
        "linux-sessions",
        &["--linux-root", root.to_str().unwrap()],
    );
    assert_eq!(
        count(
            &db,
            "select count(*) from linux_sessions where uid=2 and epoch_seconds=1735689500"
        ),
        1
    );
    let mut wide = vec![0u8; 296];
    wide[..8].copy_from_slice(&1735689600u64.to_be_bytes());
    write(root, "lastlog.1", wide);
    let db = run(root, "lastlog.1", "linux-sessions", &[]);
    assert_eq!(count(&db,"select count(*) from linux_sessions where uid=0 and byte_order='big' and epoch_seconds=1735689600"),1);
}
#[test]
fn truncated_or_inconsistent_accounting_leaves_no_output() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    for data in [
        row(7, 1735689600, 1)[..383].to_vec(),
        row(54, 1735689600, 1),
    ] {
        write(root, "utmp", data);
        let r = Command::new(EXE)
            .arg("linux-sessions")
            .arg(root.join("utmp"))
            .arg("-o")
            .arg(root.join("bad.db"))
            .output()
            .unwrap();
        assert!(!r.status.success());
        assert!(!root.join("bad.db").exists());
    }
    write(root, "utmp", row(7, 1735689600, 1));
    let db = run(root, "utmp", "linux-sessions", &[]);
    assert_eq!(
        count(
            &db,
            "select count(*) from linux_sessions where kind='session_snapshot'"
        ),
        1
    );
}
fn stat(pid: u32, ppid: u32, tick: u32) -> String {
    format!(
        "{pid} (test ) name) S {ppid} {} {tick} 0 0\n",
        "0 ".repeat(17)
    )
}
const SOCKET: &str = "0: 0100007F:0016 00000000:0000 0A 0:0 0:0 0 1000 0 944\n";
#[test]
fn shared_descriptors_require_a_unique_endpoint_and_consistent_process() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    for pid in [11, 12, 13] {
        write(
            root,
            &format!("proc/{pid}/status"),
            format!("Name:\tworker\nPid:\t{pid}\nPPid:\t1\nUid:\t1000 1001 1001 1001\n"),
        );
        write(root, &format!("proc/{pid}/fd/3"), "socket:[944]\n");
    }
    write(root, "proc/13/stat", stat(14, 1, 500));
    write(root, "proc/1/stat", stat(1, 0, 5));
    write(root, "proc/12/exe", "/tmp/demo\n");
    write(root, "proc/net/tcp", SOCKET);
    write(root, "proc/11/fd/4", "socket:[0]");
    write(root, "other/proc/net/tcp", SOCKET);
    let db = run(root, "proc", "linux-processes", &["--byte-order", "little"]);
    assert_eq!(count(&db,"select count(*) from linux_processes where parent_name='test ) name' and effective_uid=1001"),2);
    assert_eq!(count(&db,"select count(*) from linux_sockets where inode='944' and src_address='127.0.0.1' and src_port=22"),2);
    assert_eq!(
        count(
            &db,
            "select count(*) from linux_sockets where executable='/tmp/demo'"
        ),
        1
    );
    assert_eq!(
        count(&db, "select count(*) from linux_processes where pid=13"),
        0
    );
}
#[test]
fn reused_pid_and_ambiguous_socket_are_not_linked() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    write(root, "proc/11/stat", stat(11, 1, 50));
    write(root, "proc/1/stat", stat(1, 0, 100));
    write(root, "proc/11/fd/3", "socket:[944]");
    write(root, "proc/net/tcp", SOCKET);
    write(root, "proc/net/udp", SOCKET);
    let db = run(root, "proc", "linux-processes", &[]);
    assert_eq!(
        count(
            &db,
            "select count(*) from linux_processes where parent_name is not null"
        ),
        0
    );
    assert_eq!(count(&db, "select count(*) from linux_sockets"), 0);
}
#[test]
fn key_option_values_comments_and_arguments_stay_out() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let blob = [b"\0\0\0\x0bssh-ed25519\0\0\0\x20".as_slice(), &[1; 32]].concat();
    let key = STANDARD.encode(blob);
    let file = "root/.ssh/authorized_keys";
    write(root,file,format!("command=\"review SECRET, test\",restrict ssh-ed25519 {key} SECRET\nssh-ed25519 invalid\nssh-rsa {key}\n"));
    let db = run(root, file, "linux-access", &[]);
    assert_eq!(count(&db, "select count(*) from linux_access"), 1);
    assert_eq!(count(&db,"select count(*) from linux_access where fingerprint LIKE 'SHA256:%' and account='root' and key_options='command, restrict'"),1);
    let bytes = fs::read(root.join("root-.ssh-authorized_keys.db")).unwrap();
    assert!(!bytes.windows(6).any(|s| s == b"SECRET"));
    assert!(!bytes.windows(key.len()).any(|s| s == key.as_bytes()));
}
#[test]
fn sudo_tags_and_literal_startup_paths() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    write(root,"etc/sudoers","%ops ALL=(ALL:ALL) NOPASSWD: /usr/bin/id, /bin/ls, PASSWD: ALL\nmira ALL=(root) NOPASSWD: ALL, !/bin/id\n# ignored\nDefaults env_reset\n");
    let db = run(root, "etc/sudoers", "linux-access", &[]);
    assert_eq!(count(&db,"select count(*) from linux_access where password_tag='NOPASSWD' and account='%ops' and run_as='ALL:ALL'"),2);
    assert_eq!(
        count(
            &db,
            "select count(*) from linux_access where password_tag='PASSWD' and program='ALL'"
        ),
        1
    );
    write(
        root,
        "home/mira/.bashrc",
        "# /tmp/ignore\nsource /tmp/sample\nexec /opt/review --note secret\n$HOME/demo\n",
    );
    let db = run(root, "home/mira/.bashrc", "linux-access", &[]);
    assert_eq!(
        count(
            &db,
            "select count(*) from linux_access where account='mira'"
        ),
        2
    );
    assert_eq!(count(&db,"select count(*) from linux_access where program='/tmp/sample' and kind='startup_source'"),1);
}

#[test]
fn cleared_slots_are_skipped_and_negative_times_rejected() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    write(
        root,
        "utmp",
        [row(0, 123, 7), row(7, 1735689600, 8)].concat(),
    );
    let db = run(root, "utmp", "linux-sessions", &[]);
    assert_eq!(count(&db, "select count(*) from linux_sessions"), 1);
    let mut broken = vec![0u8; 400];
    broken[0] = 7;
    broken[344..352].fill(255);
    write(root, "wtmp", broken);
    let r = Command::new(EXE)
        .arg("linux-sessions")
        .arg(root.join("wtmp"))
        .arg("-o")
        .arg(root.join("invalid.db"))
        .output()
        .unwrap();
    assert!(!r.status.success());
    assert!(!root.join("invalid.db").exists());
}
