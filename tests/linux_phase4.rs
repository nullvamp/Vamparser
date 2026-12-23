use rusqlite::Connection;
use std::{fs, process::Command};

fn parse(name: &str, cmd: &str, data: &str, ok: bool) -> (tempfile::TempDir, Option<Connection>) {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join(name);
    fs::create_dir_all(input.parent().unwrap()).unwrap();
    fs::write(&input, data).unwrap();
    let output = dir.path().join("case.db");
    let result = Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .args(["--json", cmd])
        .args(if matches!(name, "tcp" | "tcp6" | "udp6") {
            vec!["--byte-order", "little"]
        } else {
            vec![]
        })
        .arg(&input)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert_eq!(
        result.status.success(),
        ok,
        "{name}: {:?}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read_to_string(&input).unwrap(), data);
    assert_eq!(output.exists(), ok);
    (dir, ok.then(|| Connection::open(output).unwrap()))
}

fn check(name: &str, cmd: &str, data: &str, filters: &[(&str, i64)]) {
    let (_dir, db) = parse(name, cmd, data, true);
    let db = db.unwrap();
    let table = cmd.replace('-', "_");
    for (clause, n) in filters {
        assert_eq!(
            db.query_row(
                &format!("SELECT count(*) FROM {table} WHERE {clause}"),
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            *n,
            "{name} {clause}"
        )
    }
}

#[test]
fn compressed_log_retry_does_not_replace_a_completed_database() {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("dpkg.log.2.gz");
    let output = dir.path().join("case.db");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_vamparser"))
            .arg("linux-packages")
            .arg(&input)
            .arg("-o")
            .arg(&output)
            .output()
            .unwrap()
            .status
            .success()
    };
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    gzip.write_all(b"2025-01-02 10:10:22 status installed sample:amd64 1:3.0.9-1\n")
        .unwrap();
    let data = gzip.finish().unwrap();
    fs::write(&input, &data[..data.len() - 5]).unwrap();
    assert!(!run());
    assert!(!output.exists());
    fs::write(&input, data.repeat(2)).unwrap();
    assert!(run());
    let count: i64 = Connection::open(&output)
        .unwrap()
        .query_row("SELECT count(*) FROM linux_packages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
    let original = fs::read(&output).unwrap();
    assert!(!run());
    assert_eq!(fs::read(output).unwrap(), original);
}

#[test]
fn apt_tracks_each_package_and_transaction() {
    check(
        "history.log.1",
        "linux-packages",
        "Start-Date: 2025-02-04  10:11:12\nRequested-By: mia (1000)\nCommandline: PRIVATE\nInstall: demo:amd64 (1.2), libextra:all (1, automatic)\nUpgrade: abc:amd64 (1, 2), invalid (2), incomplete (3, 4\nEnd-Date: 2025-02-04  10:11:19\nStart-Date: 2025-02-04  10:11:20\nRemove: rsyslog:amd64 (1)\nError: PRIVATE\nEnd-Date: 2025-02-04  10:11:25\nStart-Date: 2025-02-04  10:11:30\nRemove: auditd:amd64 (2)\n",
        &[
            ("1",5),("state='ended' AND account='mia' AND time_utc IS NULL",3),("line=4",2),("automatic=1 AND package='libextra'",1),("state='error'",1),("state='incomplete'",1),("old_version='1' AND new_version='2'",1)]);
}

#[test]
fn package_log_syntax_and_clocks() {
    check("dpkg.log","linux-packages","2025-02-04 10:11:12 install curl:amd64 <none> 1.2\n2025-02-04 10:11:13 status installed curl:amd64 1.2\n",
        &[("time_utc IS NULL AND architecture='amd64'",2),("action='install' AND old_version IS NULL AND new_version='1.2'",1),("state='installed'",1)]);
    check(
        "dnf.rpm.log-20250101",
        "linux-packages",
        "2025-01-01T02:03:04+0200 SUBDEBUG Installed: system-tools-1.4-1.fc42.x86_64\n",
        &[(
            "package='system-tools' AND new_version='1.4-1.fc42' AND time_utc LIKE '%00:03:04%'",
            1,
        )],
    );
    check(
        "yum.log",
        "linux-packages",
        "Apr 06 03:19:09 Updated: yum-3.2.29-81.el6.centos.noarch\n",
        &[(
            "package='yum' AND architecture='noarch' AND time_utc IS NULL",
            1,
        )],
    );
    check(
        "pacman.log",
        "linux-packages",
        "[2025-01-02T13:39:57+0700] [ALPM] upgraded demo (1 -> 2)\n",
        &[(
            "old_version='1' AND new_version='2' AND time_utc LIKE '%06:39:57%'",
            1,
        )],
    );
}

#[test]
fn network_keeps_configuration_separate_from_decisions() {
    check(
        "hosts",
        "linux-network",
        "192.0.2.2 alias1 alias2 # note\n::1 local\nbad invalid\n",
        &[("1", 3), ("name='alias2' AND src_address='192.0.2.2'", 1)],
    );
    check(
        "resolv.conf",
        "linux-network",
        "nameserver 2001:db8::1\nsearch lab.test sample.test ; x\noptions ndots:1\n",
        &[
            ("kind='dns_suffix'", 2),
            ("kind='dns_server' AND src_address='2001:db8::1'", 1),
        ],
    );
    check("ufw.log.2","linux-network","Dec 21 08:12:31 lab kernel: [ 1.82] [UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.4 DST=192.0.2.5 PROTO=TCP SPT=12345 DPT=22\n2026-12-21T08:12:31+03:00 lab kernel: [UFW ALLOW] IN= OUT=eth0 SRC=::1 DST=::1 PROTO=UDP DPT=53\nDec 21 08:12:31 lab kernel: [UFW ALLOW] SRC=::1 DST=::2 PROTO=TCP DPT=99999\n",
        &[("1",2),("kind='firewall_block' AND time_utc IS NULL AND dst_port=22 AND interface_in='eth0'",1),("kind='firewall_allow' AND time_utc LIKE '%05:12:31%'",1)]);
}

#[test]
fn sockets_keep_address_family_state_uid_and_inode() {
    check("tcp","linux-network","0: 0100007F:0016 00000000:0000 0A 0:0 0:0 0 1000 0 234\n1: 0100007F:1111 020200C0:01BB 01 0:0 0:0 0 1001 0 88\n2: malformed\n",
        &[("1",2),("kind='tcp_listen' AND src_address='127.0.0.1' AND src_port=22 AND uid=1000 AND inode='234'",1),("kind='tcp_established' AND dst_address='192.0.2.2' AND dst_port=443",1)]);
    check("tcp6","linux-network","0: B80D0120000000000000000034120000:0D3D 00000000000000000000000000000000:0000 0A 0:0 0:0 0 1234 0 234\n",
        &[("kind='tcp_listen' AND src_address='2001:db8::1234' AND src_port=3389",1)]);
    check("udp6","linux-network","0: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 0:0 0:0 0 1000 0 234\n",
        &[("kind='udp_socket' AND src_address='::1' AND src_port=53 AND dst_address='::'",1)]);
}

#[test]
fn desktop_metadata_is_local_and_never_follows_paths() {
    check("home/mia/.local/share/recently-used.xbel","linux-files",r#"<xbel>
<bookmark href="file:///home/mia/A%20B+%23&amp;C" visited="2025-01-02T03:04:05+03:00"><bookmark:application name="Editor" exec="PRIVATE"/><mime:mime-type type="text/plain"/></bookmark>
<bookmark href="file://localhost/tmp/demo" modified="2025-01-02T08:00:00Z"/>
<bookmark href="file://example.org/remote"/><bookmark href="https://example.org/"/><bookmark href="file:///bad%2G"/></xbel>"#,
        &[("1",2),("account='mia' AND line=2 AND application='Editor' AND mime_type='text/plain' AND path='/home/mia/A B+#&C' AND time_utc LIKE '%00:04:05%'",1),("path='/tmp/demo' AND time_utc IS NULL",1)]);
    check(
        "root/.local/share/Trash/info/item.trashinfo",
        "linux-files",
        "[Trash Info]\nPath=docs/my%20file\nDeletionDate=2025-02-04T10:11:12\n",
        &[(
            "path='docs/my file' AND account='root' AND time_utc IS NULL AND line=2",
            1,
        )],
    );
    for s in [
        "<!DOCTYPE xbel><xbel/>",
        "<xbel><bookmark href=\"file:///etc/demo\"/>",
    ] {
        parse("recently-used.xbel", "linux-files", s, false);
    }
    parse(
        "empty.trashinfo",
        "linux-files",
        "[Trash Info]\nPath=%00\nDeletionDate=unknown\n",
        false,
    );
}

#[test]
fn audit_requires_success_and_ignores_parent_paths() {
    check(
        "audit.log",
        "linux-audit",
        r#"type=SYSCALL msg=audit(1735689600.001:2): success=yes exe="/bin/demo"
type=PATH msg=audit(1735689600.001:2): name="/tmp/" nametype=PARENT
type=PATH msg=audit(1735689600.001:2): name="/tmp/demo" nametype=CREATE
type=SYSCALL msg=audit(1735689601.001:3): success=no
type=PATH msg=audit(1735689601.001:3): name="/tmp/demo" nametype=DELETE
type=SYSCALL msg=audit(1735689602.001:4): success=yes
type=PATH msg=audit(1735689602.001:4): name="/tmp/demo" nametype=DELETE
type=PATH msg=audit(1735689602.001:4): name="/tmp/moved" nametype=CREATE
"#,
        &[
            ("kind='audit_path_create' AND path='/tmp/demo'", 1),
            ("kind='audit_syscall' AND result='failed'", 1),
            (
                "kind='audit_path_change' AND records LIKE '%/tmp/moved%'",
                1,
            ),
        ],
    );
}
