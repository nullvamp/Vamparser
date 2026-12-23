use rusqlite::Connection;
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
const EXE: &str = env!("CARGO_BIN_EXE_vamparser");

fn write(root: &Path, relative: &str, content: impl AsRef<[u8]>) {
    let p = root.join(relative);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}
fn inspect(root: &Path) -> Value {
    let result = Command::new(EXE)
        .arg("linux-context")
        .arg(root)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{:?}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}
fn parse(root: &Path, command: &str, relative: &str, ctx: &Value) -> Connection {
    let input = root.join(relative);
    let out = input.with_file_name(format!(
        "{}-result.db",
        input.file_name().unwrap().to_str().unwrap()
    ));
    let mut child = Command::new(EXE)
        .arg("--context-stdin")
        .arg(command)
        .arg(input)
        .arg("-o")
        .arg(&out)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(ctx).unwrap())
        .unwrap();
    assert!(child.wait().unwrap().success());
    Connection::open(out).unwrap()
}
fn ssh(root: &Path, count: u32) {
    let mut local = String::new();
    let mut journal = String::new();
    for i in 0..count {
        let message = format!(
            "Accepted publickey for sam from 192.0.2.4 port {} ssh2",
            4200 + i
        );
        local += &format!("Jan  1 03:0{i}:00 lab sshd[{}]: {message}\n", 4300 + i);
        journal += &format!(
            "{}\n",
            json!({"__REALTIME_TIMESTAMP":format!("{}000000",1735689600+60*i),"_HOSTNAME":"lab","_PID":(4300+i).to_string(),"_COMM":"sshd","MESSAGE":message})
        );
    }
    local +=
        "Jan  1 03:05:00 lab sshd[999]: Failed password for amy from 192.0.2.88 port 1111 ssh2\n";
    write(root, "var/log/auth.log", local);
    write(root, "var/log/journal.jsonl", journal);
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn matches_recover_only_supported_dates_and_intervals() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    ssh(root, 3);
    write(root,"var/log/dpkg.log","2025-01-01 03:01:30 install demo:amd64 <none> 1\n2025-01-01 03:12:00 install other:amd64 <none> 1\n");
    let a = &inspect(root)[0];
    assert_eq!(a["time_status"], "Inferred");
    assert_eq!(a["timezone"], "UTC+03:00");
    assert_eq!(a["matches"], 3);
    let db = parse(root, "linux-auth", "var/log/auth.log", a);
    assert_eq!(count(&db,"select count(*) from linux_auth where time_utc LIKE '2025-01-01 00:%' AND time_basis='Matched dated event'"),3);
    assert_eq!(
        count(
            &db,
            "select count(*) from linux_auth where time_utc IS NULL AND account='amy'"
        ),
        1
    );
    let db = parse(root, "linux-packages", "var/log/dpkg.log", a);
    assert_eq!(
        count(
            &db,
            "select count(*) from linux_packages where time_utc LIKE '2025-01-01 00:01:30%'"
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            "select count(*) from linux_packages where time_utc IS NULL"
        ),
        1
    );
}

#[test]
fn duplicates_and_wrong_hosts_cannot_confirm_a_clock() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    ssh(root, 1);
    for i in 1..5 {
        fs::copy(
            root.join("var/log/auth.log"),
            root.join(format!("var/log/auth.log.{i}")),
        )
        .unwrap();
    }
    assert_eq!(inspect(root)[0]["time_status"], "Unknown");
    ssh(root, 3);
    write(root, "etc/hostname", "other");
    write(root, "etc/timezone", "Asia/Riyadh");
    let a = &inspect(root)[0];
    assert_eq!(a["time_status"], "Conflicting");
    assert!(a.get("anchors").is_none());
}
#[test]
fn disagreement_blocks_inference_preserving_explicit_utc() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    ssh(root, 3);
    write(root, "etc/timezone", "Europe/London");
    let a = &inspect(root)[0];
    assert_eq!(a["time_status"], "Conflicting");
    let db = parse(root, "linux-auth", "var/log/auth.log", a);
    assert_eq!(
        count(
            &db,
            "select count(*) from linux_auth where time_utc IS NOT NULL"
        ),
        0
    );
    let db = parse(root, "linux-auth", "var/log/journal.jsonl", a);
    assert_eq!(
        count(
            &db,
            "select count(*) from linux_auth where time_utc IS NOT NULL"
        ),
        3
    );
}
#[test]
fn historical_rules_refuse_dst_gaps_and_folds() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(
        root,
        "etc/localtime",
        jiff_tzdb::get("America/New_York").unwrap().1,
    );
    write(root, "etc/timezone", "America/New_York\n");
    write(root,"var/log/dpkg.log","2025-01-02 10:00:00 install winter <none> 1\n2025-06-02 10:00:00 install summer <none> 1\n2025-03-09 02:15:00 install gap <none> 1\n2025-11-02 01:15:00 install fold <none> 1\n");
    let a = &inspect(root)[0];
    let db = parse(root, "linux-packages", "var/log/dpkg.log", a);
    assert_eq!(count(&db,"select count(*) from linux_packages where time_utc LIKE '%15:00:00%' AND package='winter'"),1);
    assert_eq!(count(&db,"select count(*) from linux_packages where time_utc LIKE '%14:00:00%' AND package='summer'"),1);
    assert_eq!(count(&db,"select count(*) from linux_packages where time_utc IS NULL AND time_basis='Unresolved local clock change'"),2);
    write(root, "etc/timezone", "Asia/Riyadh");
    assert_eq!(inspect(root)[0]["time_status"], "Conflicting");
}
#[test]
fn independent_host_folders_and_big_endian_ipv6() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for (sub, order, marker) in [("alpha", "big", 2), ("beta", "little", 1)] {
        let dir = root.join(sub);
        let mut elf = [0u8; 64];
        elf[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, marker, 1]);
        elf[16..20].copy_from_slice(if marker == 2 {
            &[0, 2, 0, 22]
        } else {
            &[2, 0, 62, 0]
        });
        write(&dir, "usr/bin/ls", elf);
        write(
            &dir,
            "proc/cpuinfo",
            format!("byte order : {order} endian\n"),
        );
    }
    write(
        root,
        "alpha/proc/net/tcp",
        "0: C0000201:01BB C6336403:01BB 01 0:0 0:0 0 1000 0 218\n",
    );
    write(root,"alpha/proc/net/tcp6","0: 20010DB8000000000000000000001234:0016 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 123\n");
    let hosts = inspect(root);
    assert_eq!(hosts[0]["order_status"], "Confirmed");
    assert_eq!(hosts[0]["byte_order"], "big");
    assert_eq!(hosts[1]["byte_order"], "little");
    let db = parse(root, "linux-network", "alpha/proc/net/tcp", &hosts[0]);
    assert_eq!(count(&db,"select count(*) from linux_network where src_address='192.0.2.1' AND dst_address='198.51.100.3' AND byte_order='big'"),1);
    let db = parse(root, "linux-network", "alpha/proc/net/tcp6", &hosts[0]);
    assert_eq!(
        count(
            &db,
            "select count(*) from linux_network where src_address='2001:db8::1234' AND src_port=22"
        ),
        1
    );
}
#[test]
fn conflicting_byte_order_preserves_both_interpretations() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(
        root,
        "proc/net/tcp",
        "0: 0100007F:0016 00000000:0000 0A 0:0 0:0 0 0 0 1\n",
    );
    assert_eq!(inspect(root)[0]["order_status"], "Unknown");
    write(root, "proc/cpuinfo", "Byte order : Big Endian\n");
    let a = &inspect(root)[0];
    assert_eq!(a["order_status"], "Conflicting");
    let db = parse(root, "linux-network", "proc/net/tcp", a);
    assert_eq!(count(&db,"select count(*) from linux_network where src_address IS NULL AND dst_address='0.0.0.0' AND address_interpretations LIKE '%127.0.0.1%' AND address_interpretations LIKE '%1.0.0.127%'"),1);
}
#[test]
fn kernel_audit_duplicates_match_by_serial_and_epoch() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut raw = String::new();
    let mut local = String::new();
    for i in 0..3 {
        let id = format!("audit({}.100:{i})", 1735689600 + 60 * i);
        raw += &format!("type=SYSCALL msg={id}: pid=4\n");
        local += &format!("Jan  1 03:0{i}:00 lab kernel: audit: type=1300 {id}: pid=4\n");
    }
    write(root, "var/log/audit/audit.log", raw);
    write(root, "var/log/syslog", local);
    let a = &inspect(root)[0];
    assert_eq!(a["timezone"], "UTC+03:00");
    assert_eq!(a["matches"], 3);
}

#[test]
fn compressed_journal_supports_firewall_times_only_when_complete() {
    use flate2::{write::GzEncoder, Compression};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut local = String::new();
    let mut journal = GzEncoder::new(Vec::new(), Compression::fast());
    for i in 0..3 {
        let message = format!(
            "[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.1 DST=192.0.2.5 PROTO=TCP SPT={} DPT=22",
            4000 + i
        );
        local += &format!("Jan  1 03:0{i}:00 lab kernel: {message}\n");
        writeln!(journal, "{}", json!({"__REALTIME_TIMESTAMP":format!("{}000000",1735689600+60*i),"_HOSTNAME":"lab","_COMM":"kernel","MESSAGE":message})).unwrap();
    }
    let mut data = journal.finish().unwrap();
    write(root, "var/log/ufw.log", local);
    write(root, "var/log/journal.jsonl.gz", &data);
    let ctx = inspect(root);
    assert_eq!(ctx[0]["matches"], 3, "{ctx}");
    let db = root.join("ufw.db");
    let result = Command::new(EXE)
        .arg("linux-network")
        .arg(root.join("var/log/ufw.log"))
        .arg("--linux-root")
        .arg(root)
        .arg("-o")
        .arg(&db)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(count(&Connection::open(db).unwrap(),"select count(*) from linux_network where time_utc LIKE '2025-01-01 00:%' AND time_basis='Matched dated event'"),3);
    data.truncate(data.len() - 4);
    write(root, "var/log/journal.jsonl.gz", data);
    assert_eq!(inspect(root)[0]["time_status"], "Unknown");
}
