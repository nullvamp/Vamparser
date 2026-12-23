use rusqlite::Connection;
use std::{fs, path::Path, process::Command};
fn run(cmd: &str, path: &Path, out: &Path) -> bool {
    Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg(cmd)
        .arg(path)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap()
        .status
        .success()
}
fn user(policy: Vec<u8>) -> plist::Value {
    use plist::Value::*;
    Dictionary(
        [
            ("name".to_string(), Array(vec![String("caseuser".into())])),
            ("uid".into(), Array(vec![String("502".into())])),
            ("ShadowHashData".into(), String("must-not-appear".into())),
            ("accountPolicyData".into(), Array(vec![Data(policy)])),
        ]
        .into_iter()
        .collect(),
    )
}
#[test]
fn binary_account_embedded_policy_and_damaged_policy() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("user.plist");
    for (i,bytes) in [b"<plist version=\"1.0\"><dict><key>creationTime</key><real>1700000000.25</real><key>failedLoginTimestamp</key><integer>0</integer></dict></plist>".to_vec(),vec![3,7]].into_iter().enumerate(){
        user(bytes).to_file_binary(&input).unwrap();
        let out=dir.path().join(format!("{i}.db"));
        assert!(run("macos-accounts",&input,&out));
        assert!(!run("macos-accounts",&input,&out));
        let db=Connection::open(&out).unwrap();
        let (count,time):(usize,Option<String>)=db.query_row("SELECT count(*),max(time_utc) FROM macos_records",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert_eq!(count,2-i);
        assert_eq!(time.as_deref(),(i==0).then_some("2023-11-14 22:13:20.250000 UTC"));
        assert!(!String::from_utf8_lossy(&fs::read(out).unwrap()).contains("must-not-appear"));
    }
}
#[test]
fn non_mac_products_rejected_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("SystemVersion.plist");
    let out = dir.path().join("test.db");
    fs::write(&path,"<plist version=\"1.0\"><dict><key>ProductName</key><string>iPhone OS</string><key>ProductVersion</key><string>16</string></dict></plist>").unwrap();
    assert!(!run("macos-system", &path, &out));
    assert!(!out.exists());
}
#[test]
fn complete_sessions_survive_truncated_tail() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("utmpx");
    let out = dir.path().join("sessions.db");
    let mut b = vec![0u8; 2 * 628 + 4];
    b[..10].copy_from_slice(b"utmpx-1.00");
    b[296] = 10;
    b[628 + 296] = 7;
    b[628..632].copy_from_slice(b"user");
    b[628 + 300..628 + 304].copy_from_slice(&1700000000u32.to_le_bytes());
    fs::write(&path, b).unwrap();
    assert!(run("macos-logins", &path, &out));
    let db = Connection::open(out).unwrap();
    assert_eq!(db.query_row("SELECT source_locator FROM macos_records WHERE account='user' AND kind='macos_session'",[],|r|r.get::<_,String>(0)).unwrap(),"byte 628");
}
#[test]
fn audit_outcomes_require_recognised_tokens_and_valid_trailers() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit");
    let out = dir.path().join("logins.db");
    let mut b = vec![0x14, 0, 0, 0, 68, 5];
    b.extend(45021u16.to_be_bytes());
    b.extend([0, 0]);
    b.extend(1700000000u32.to_be_bytes());
    b.extend(75u32.to_be_bytes());
    b.push(0x24);
    b.extend(501u32.to_be_bytes());
    b.extend([0; 32]);
    b.extend([0x27, 0, 0, 0, 0, 0, 0x13, 0xb1, 0x05, 0, 0, 0, 68]);
    let mut data = b.clone();
    b[55] = 0x44;
    data.extend(&b);
    b[55] = 0x27;
    b[56] = 2;
    data.extend(&b);
    b[63] = 1;
    data.extend(&b);
    data.extend(&b[..16]);
    fs::write(&path, data).unwrap();
    assert!(run("macos-logins", &path, &out));
    let db = Connection::open(out).unwrap();
    let row: (i32, i32, String) = db
        .query_row(
            "SELECT count(*),sum(status),min(time_utc) FROM macos_records WHERE uid=501",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(row, (2, 2, "2023-11-14 22:13:20.075000 UTC".into()))
}

#[test]
fn host_name_and_legacy_policy_dates_survive() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("preferences.plist");
    let out = dir.path().join("sys.db");
    fs::write(&input,r#"<plist version="1.0"><dict><key>System</key><dict><key>System</key><dict><key>HostName</key><string>studio.example</string></dict></dict></dict></plist>"#).unwrap();
    assert!(run("macos-system", &input, &out));
    let db = Connection::open(out).unwrap();
    assert_eq!(
        db.query_row("SELECT host FROM macos_records", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "studio.example"
    );
    let input = dir.path().join("dana.plist");
    let out = dir.path().join("policy.db");
    fs::write(&input,r#"<plist version="1.0"><dict><key>name</key><string>dana</string><key>uid</key><integer>501</integer><key>passwordpolicyoptions</key><array><dict><key>lastLoginTimestamp</key><date>2021-03-04T05:06:07Z</date></dict></array></dict></plist>"#).unwrap();
    assert!(run("macos-accounts", &input, &out));
    let db = Connection::open(out).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT time_utc FROM macos_records WHERE kind='macos_last_login'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "2021-03-04 05:06:07.000000 UTC"
    );
}
