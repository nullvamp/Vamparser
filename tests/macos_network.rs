use rusqlite::Connection;
use std::{fs, path::Path, process::Command};

fn run(kind: &str, path: &Path, output: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg(kind)
        .arg(path)
        .arg("-o")
        .arg(output)
        .output()
        .unwrap()
}
fn parse(kind: &str, path: &Path) -> Connection {
    let before = fs::read(path).unwrap();
    let out = path.with_extension("db");
    let res = run(kind, path, &out);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(before, fs::read(path).unwrap());
    Connection::open(out).unwrap()
}
fn count(db: &Connection, filter: &str) -> i64 {
    db.query_row(
        &format!("SELECT count(*) FROM macos_network WHERE {filter}"),
        [],
        |r| r.get(0),
    )
    .unwrap()
}
#[test]
fn exact_ssid_bytes_and_dated_records_stay_distinct() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir
        .path()
        .join("Library/Preferences/com.apple.wifi.known-networks.plist");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path,r#"<plist version="1.0"><dict>
      <key>a</key><dict><key>SSID</key><data>AP8=</data><key>LastDiscoveredAt</key><date>2026-01-01T10:00:00Z</date></dict>
      <key>b</key><dict><key>SSID</key><data>IGEg</data><key>JoinedBySystemAt</key><date>2026-01-01T10:02:00Z</date>
      <key>SupportedSecurityTypes</key><array><string>Open</string><string>WPA2</string></array>
      <key>BSSList</key><array><dict><key>BSSID</key><string>02:00:00:00:00:01</string></dict></array>
      <key>Password</key><string>EXCLUDED_DATA</string></dict></dict></plist>"#).unwrap();
    let db = parse("macos-network", &path);
    assert_eq!(count(&db, "kind='macos_net_saved' AND time_utc IS NULL"), 2);
    assert_eq!(
        count(&db, "ssid_hex='00ff' AND kind='macos_net_discovery'"),
        1
    );
    assert_eq!(count(&db,"ssid_hex='206120' AND kind='macos_net_join' AND ssid=' a ' AND security='Open, WPA2' AND time_utc='2026-01-01 10:02:00.000000 UTC'"),1);
    assert_eq!(count(&db, "bssid IS NOT NULL AND time_utc IS NULL"), 1);
    assert_eq!(count(&db, "summary LIKE '%EXCLUDED%'"), 0);
}
#[test]
fn usage_preserves_uncheckpointed_wal_and_handles_partial_schemas() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("netusage.sqlite");
    let db = Connection::open(&p).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
        CREATE TABLE zprocess(z_pk INTEGER PRIMARY KEY,zprocname TEXT,ztimestamp REAL);
        CREATE TABLE zliveusage(zhasprocess INTEGER,zwifiout INTEGER,zwwanin INTEGER);
        INSERT INTO zprocess VALUES(1,'Sync',1.25),(2,'No counters',NULL);
        INSERT INTO zliveusage VALUES(1,1000,5);",
    )
    .unwrap();
    let wal = p.with_extension("sqlite-wal");
    let snapshot = fs::read(&wal).unwrap();
    let result = parse("macos-network", &p);
    assert_eq!(snapshot, fs::read(wal).unwrap());
    assert_eq!(count(&result,"transport='Wi-Fi' AND bytes_out=1000 AND bytes_in IS NULL AND time_utc='2001-01-01 00:00:01.250000 UTC'"),1);
    assert_eq!(
        count(
            &result,
            "transport='Cellular' AND bytes_in=5 AND bytes_out IS NULL"
        ),
        1
    );
    assert_eq!(
        count(&result, "program='No counters' AND time_utc IS NULL"),
        1
    );
}
#[test]
fn nested_inventory_retains_device_parent_without_inventing_times() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("hardware.json");
    fs::write(&path,r#"{"SPUSBDataType":[{"_items":[{"_name":"USB drive","serial_num":"Lab","Media":[{"volumes":[{"mount_point":"/Volumes/Lab","bsd_name":"disk2s1"}]}]}]}],"SPStorageDataType":[{"bsd_name":"disk1","mount_point":"/"}]}"#).unwrap();
    let db = parse("macos-network", &path);
    assert_eq!(count(&db, "time_utc IS NULL"), 3);
    assert_eq!(
        count(&db, "transport='USB' AND serial='Lab' AND disk='disk2s1'"),
        1
    );
    assert_eq!(
        count(&db, "disk='disk1' AND transport IS NULL AND serial IS NULL"),
        1
    );
    let bad = tmp.path().join("other.json");
    fs::write(&bad, "{}").unwrap();
    let out = tmp.path().join("other.db");
    assert!(!run("macos-network", &bad, &out).status.success());
    assert!(!out.exists());
}
#[test]
fn log_evidence_requires_producer_and_success() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("devices.ndjson");
    let log = |process: &str, msg: &str| {
        serde_json::json!({"eventType":"logEvent","timestamp":"2026-01-01T08:00:00Z","processImagePath":process,"eventMessage":msg,"userID":0,"processID":10}).to_string()
    };
    let msg = "mounted disk, id = /dev/disk5s1, success.";
    fs::write(
        &p,
        [
            log(
                "/kernel",
                "USBMSC Identifier (non-unique): <private> 0x1234 0x0021 0x1",
            ),
            log("/user/logger", msg),
            log("/usr/libexec/diskarbitrationd", msg),
            log(
                "diskarbitrationd",
                "unmounted disk, id = /dev/disk5s1, failure.",
            ),
        ]
        .join("\n"),
    )
    .unwrap();
    let db = parse("macos-unified", &p);
    assert_eq!(count(&db, "1"), 2);
    assert_eq!(
        count(
            &db,
            "disk='disk5s1' AND activity_row=3 AND transport IS NULL"
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            "vendor_id='0x1234' AND serial IS NULL AND disk IS NULL"
        ),
        1
    );
}

#[test]
fn leases_accept_exported_filenames_and_reject_an_unspecified_address() {
    let tmp = tempfile::tempdir().unwrap();
    for (name, ip, expected) in [
        ("en0,2-0-0-0-0-9.plist", "0.0.0.0", 0),
        ("en0-1,02_00_00_00_00_09", "192.0.2.3", 1),
    ] {
        let path = tmp.path().join(name);
        fs::write(&path,format!(r#"<plist version="1.0"><dict><key>LeaseStartDate</key><date>2026-12-21T10:00:09Z</date><key>SSID</key><string>Guest</string><key>IPAddress</key><string>{ip}</string></dict></plist>"#)).unwrap();
        let db = parse("macos-network", &path);
        assert_eq!(
            count(
                &db,
                "interface='en0' AND hardware_address='02:00:00:00:00:09' AND ssid='Guest'"
            ),
            1
        );
        assert_eq!(count(&db, "ip IS NOT NULL"), expected);
    }
}
