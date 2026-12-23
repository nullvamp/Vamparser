use rusqlite::Connection;
use std::{fs, io::Write, path::Path, process::Command};

fn run(input: &Path, out: &Path) -> Connection {
    let res = Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg("macos-apps")
        .arg(input)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap();
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    Connection::open(out).unwrap()
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn permissions_use_the_schema_and_preserve_the_wal() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp
        .path()
        .join("Users/test/Library/Application Support/com.apple.TCC");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("TCC.db");
    let live = Connection::open(&path).unwrap();
    live.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
    CREATE TABLE access(service,client,client_type,auth_value,auth_reason,last_modified,csreq);
    INSERT INTO access VALUES('A','org.test',0,2,3,1609459200,'DO_NOT_COPY'),
    ('B','/Applications/App',1,3,2,1609459200,NULL),('C','org.test',0,0,1,0,NULL),('D','org.test',0,1,1,0,NULL);").unwrap();
    let original = fs::read(&path).unwrap();
    let wal = dir.join("TCC.db-wal");
    let before = fs::read(&wal).unwrap();
    let output = tmp.path().join("output.db");
    let db = run(&path, &output);
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(fs::read(&wal).unwrap(), before);
    assert_eq!(
        count(&db, "SELECT count(*) FROM macos_apps WHERE account='test'"),
        4
    );
    assert_eq!(count(&db,"SELECT count(*) FROM macos_apps WHERE status='Allowed' AND service='A' AND auth_reason=3 AND bundle_id='org.test' AND time_utc='2021-01-01 00:00:00.000000 UTC'"),1);
    assert_eq!(count(&db,"SELECT count(*) FROM macos_apps WHERE status='Limited' AND file_path='/Applications/App' AND bundle_id IS NULL"),1);
    assert_eq!(count(&db,"SELECT count(*) FROM macos_apps WHERE status IN ('Denied','Unknown') AND time_utc IS NULL"),2);
    assert!(!String::from_utf8_lossy(&fs::read(&output).unwrap()).contains("DO_NOT_COPY"));
    drop(live);
    let old = tmp.path().join("TCC.db");
    Connection::open(&old).unwrap().execute_batch("CREATE TABLE access(service,client,client_type,allowed); INSERT INTO access VALUES('Cam','org.test',0,1);").unwrap();
    let db = run(&old, &tmp.path().join("legacy.db"));
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM macos_apps WHERE status='Allowed' AND time_utc IS NULL"
        ),
        1
    );
}

#[test]
fn rotations_preserve_local_time_and_do_not_merge_reused_pids() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = tmp.path();
    let data=b"2026-07-01 09:30:00+03 host installd[2]: PackageKit: ----- Begin install -----\n2026-07-01 09:30:01+03 host installd[2]: PackageKit: Install Succeeded\nJul  2 16:10:00 host installd[2]: PackageKit: Install Failed: unavailable\n";
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(data).unwrap();
    let mut bz = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
    bz.write_all(data).unwrap();
    for (suffix, bytes) in [("gz", gz.finish().unwrap()), ("bz2", bz.finish().unwrap())] {
        let path = folder.join(format!("install.log.1.{suffix}"));
        fs::write(&path, bytes).unwrap();
        let db = run(&path, &folder.join(format!("{suffix}.db")));
        assert_eq!(count(&db,"SELECT count(*) FROM macos_apps WHERE status='Succeeded' AND transaction_id IS NOT NULL AND time_utc='2026-07-01 06:30:01.000000 UTC'"),1);
        assert_eq!(count(&db,"SELECT count(*) FROM macos_apps WHERE status='Failed' AND transaction_id IS NULL AND time_utc IS NULL AND original_time LIKE 'Jul%'"),1);
    }
}

#[test]
fn history_keeps_packages_together_and_reports_corrupt_receipts() {
    let tmp = tempfile::tempdir().unwrap();
    let history = tmp.path().join("InstallHistory.plist");
    fs::write(&history,r#"<plist version="1.0"><array><dict><key>packageIdentifiers</key><array><string>org.a</string><string>org.b</string></array><key>date</key><date>2024-01-01T00:00:00Z</date></dict></array></plist>"#).unwrap();
    let db = run(&history, &tmp.path().join("installs.db"));
    assert_eq!(count(&db,"SELECT count(*) FROM macos_apps WHERE package_id IS NULL AND json_array_length(package_ids)=2 AND time_utc LIKE '2024-01-01%'"),1);
    let folder = tmp.path().join("private/var/db/receipts");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("good.plist"),r#"<plist version="1.0"><dict><key>PackageIdentifier</key><string>org.a</string><key>InstallPrefixPath</key><string>../Library</string></dict></plist>"#).unwrap();
    fs::write(folder.join("bad.plist"), b"broken").unwrap();
    fs::write(folder.join("bad.bom"), b"BOMStore\0\0").unwrap();
    let db = run(&folder, &tmp.path().join("receipts.db"));
    assert_eq!(count(&db, "SELECT count(*) FROM app_issues"), 2);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM macos_apps WHERE package_id='org.a' AND file_path IS NULL"
        ),
        1
    );
}
#[test]
fn policy_codes_and_undated_behavior_remain_observations() {
    let tmp = tempfile::tempdir().unwrap();
    let xp = tmp.path().join("XPdb");
    Connection::open(&xp).unwrap().execute_batch("CREATE TABLE events(violated_rule,exec_path,dt,exec_cdhash);INSERT INTO events VALUES('example','/bin/tool','2025-12-01 23:50:00',X'1234AB');").unwrap();
    let db = run(&xp, &tmp.path().join("history.db"));
    assert_eq!(count(&db,"SELECT count(*) FROM macos_apps WHERE time_utc IS NULL AND original_time='2025-12-01 23:50:00' AND code_hash='1234ab' AND status IS NULL"),1);
    let policy = tmp.path().join("ExecPolicy");
    Connection::open(&policy).unwrap().execute_batch("CREATE TABLE policy_scan_cache(bundle_id,policy_match,timestamp); INSERT INTO policy_scan_cache VALUES('org.a',7,1609459200);").unwrap();
    let db = run(&policy, &tmp.path().join("assessment.db"));
    assert_eq!(count(&db,"SELECT count(*) FROM macos_apps WHERE kind='macos_app_assessment' AND status_code=7 AND status IS NULL"),1);
    let reject = tmp.path().join(".LastGKReject");
    fs::write(&reject, r#"<plist version="1.0"><dict/></plist>"#).unwrap();
    let db = run(&reject, &tmp.path().join("rejections.db"));
    assert_eq!(count(&db, "SELECT count(*) FROM macos_apps"), 0);
}
