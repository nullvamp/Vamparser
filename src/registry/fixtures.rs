use regf::{DataType, HiveBuilder, KeyTreeNode, KeyTreeValue};
use rusqlite::Connection;
use std::{fs, path::Path};

fn wide(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}
fn add(t: &mut KeyTreeNode, path: &str, name: &str, kind: DataType, data: Vec<u8>) {
    t.get_or_create_path(path).values.push(KeyTreeValue {
        name: name.to_owned(),
        data_type: kind,
        data,
    });
}
fn mru(t: &mut KeyTreeNode, k: &str, id: u32, v: Vec<u8>) {
    add(t, k, &id.to_string(), DataType::Binary, v);
    add(
        t,
        k,
        "MRUListEx",
        DataType::Binary,
        [id.to_le_bytes(), u32::MAX.to_le_bytes()].concat(),
    );
}
fn user() -> Vec<u8> {
    let mut t = KeyTreeNode::new("ROOT");
    let drive = vec![7, 0, 0x2f, b'C', b':', b'\\', 0];
    let mut folder = vec![0; 14];
    folder[2] = 0x31;
    folder.extend(b"Training\0");
    folder[0] = folder.len() as u8;
    let full = [drive.clone(), folder.clone(), vec![0; 2]].concat();
    let explorer = r"Software\Microsoft\Windows\CurrentVersion\Explorer";
    mru(
        &mut t,
        &format!(r"{explorer}\WordWheelQuery"),
        7,
        wide("training notes"),
    );
    add(
        &mut t,
        r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
        r"C:\Training\Review.exe",
        DataType::Binary,
        vec![1; 16],
    );
    add(
        &mut t,
        r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
        r"C:\Training\Review.exe",
        DataType::String,
        wide("~ WIN7RTM"),
    );
    mru(
        &mut t,
        &format!(r"{explorer}\RecentDocs\.txt"),
        3,
        wide("Résumé.txt"),
    );
    mru(
        &mut t,
        &format!(r"{explorer}\ComDlg32\OpenSavePidlMRU\*"),
        1,
        full.clone(),
    );
    mru(
        &mut t,
        &format!(r"{explorer}\ComDlg32\LastVisitedPidlMRU"),
        9,
        [wide("notepad.exe"), full].concat(),
    );
    let bag = r"Software\Microsoft\Windows\Shell\BagMRU";
    mru(&mut t, bag, 0, drive);
    mru(&mut t, &format!(r"{bag}\0"), 2, folder);
    add(
        &mut t,
        &format!(r"{bag}\0\2"),
        "NodeSlot",
        DataType::Dword,
        7u32.to_le_bytes().to_vec(),
    );
    add(
        &mut t,
        r"Software\Microsoft\Terminal Server Client\Default",
        "MRU0",
        DataType::String,
        wide("training.example.test"),
    );
    add(
        &mut t,
        r"Software\Microsoft\Terminal Server Client\Servers\training.example.test",
        "UsernameHint",
        DataType::String,
        wide(r"EXAMPLE\Trainee"),
    );
    HiveBuilder::from_tree(t).build().unwrap()
}
fn software() -> Vec<u8> {
    let mut t = KeyTreeNode::new("ROOT");
    let base = r"Microsoft\Windows NT\CurrentVersion\NetworkList";
    let profile_id = "{1FB6A366-B932-41DE-81AA-CD815E52E629}";
    let p = format!(r"{base}\Profiles\{profile_id}");
    let s = format!(r"{base}\Signatures\Unmanaged\Training");
    add(
        &mut t,
        &p,
        "ProfileName",
        DataType::String,
        wide("Training Wi-Fi"),
    );
    add(
        &mut t,
        &p,
        "DateCreated",
        DataType::Binary,
        [2025u16, 6, 1, 9, 11, 10, 39, 123]
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect(),
    );
    add(
        &mut t,
        &p,
        "DateLastConnected",
        DataType::Binary,
        vec![0; 16],
    );
    add(
        &mut t,
        &s,
        "DefaultGatewayMac",
        DataType::Binary,
        vec![2, 0, 0, 0, 0, 0xab],
    );
    add(
        &mut t,
        &s,
        "ProfileGuid",
        DataType::String,
        wide(&profile_id.to_ascii_lowercase()),
    );
    add(
        &mut t,
        &s,
        "DnsSuffix",
        DataType::String,
        wide("example.test"),
    );
    HiveBuilder::from_tree(t).build().unwrap()
}
#[test]
fn network_local_time_is_not_converted_to_utc() {
    let dir = tempfile::tempdir().unwrap();
    let db = run(dir.path(), "SOFTWARE", software());
    let pair = db
        .query_row(
            "SELECT created_local,gateway_mac FROM registry_networks n JOIN registry_signatures s
        ON n.profile_guid=s.profile_guid COLLATE NOCASE WHERE last_connected_local IS NULL",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .unwrap();
    assert_eq!(
        pair,
        ("2025-06-09 11:10:39.123".into(), "02:00:00:00:00:AB".into())
    );
}
fn system() -> Vec<u8> {
    let mut t = KeyTreeNode::new("ROOT");
    add(
        &mut t,
        "Select",
        "Current",
        DataType::Dword,
        2u32.to_le_bytes().to_vec(),
    );
    let svc = r"ControlSet002\Services\DemoService";
    add(
        &mut t,
        svc,
        "ImagePath",
        DataType::ExpandString,
        wide(r#""C:\Users\Public\Demo Service.exe" --sample"#),
    );
    add(
        &mut t,
        svc,
        "ObjectName",
        DataType::String,
        wide("LocalService"),
    );
    add(
        &mut t,
        svc,
        "Start",
        DataType::Dword,
        2u32.to_le_bytes().to_vec(),
    );
    add(
        &mut t,
        &format!(r"{svc}\Parameters"),
        "ServiceDll",
        DataType::String,
        wide(r"C:\Windows\System32\demo.dll"),
    );
    add(
        &mut t,
        r"ControlSet001\Services\OldService",
        "ImagePath",
        DataType::String,
        wide(r"C:\Windows\old.exe"),
    );
    let device = r"ControlSet002\Enum\USBSTOR\Disk&Ven_Demo\Training&0";
    add(
        &mut t,
        device,
        "FriendlyName",
        DataType::String,
        wide("Training disk"),
    );
    add(
        &mut t,
        &format!(
            r"{device}\Properties\{}\0066",
            super::artifacts::DEVICE_DATES
        ),
        "",
        DataType::Binary,
        134395549000000000u64.to_le_bytes().to_vec(),
    );
    let mut shim = b"10ts\0\0\0\0".to_vec();
    let mut app = wide(r"C:\Windows\notepad.exe");
    app.truncate(app.len() - 2);
    shim.extend(((app.len() + 12) as u32).to_le_bytes());
    shim.extend((app.len() as u16).to_le_bytes());
    shim.extend(app);
    shim.extend(134395549000000000u64.to_le_bytes());
    shim.extend([0, 0]);
    add(
        &mut t,
        r"ControlSet002\Control\Session Manager\AppCompatCache",
        "AppCompatCache",
        DataType::Binary,
        shim,
    );
    HiveBuilder::from_tree(t).build().unwrap()
}
fn run(root: &Path, name: &str, data: Vec<u8>) -> Connection {
    let file = root.join(name);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, &data).unwrap();
    let out = root.join("output.db");
    super::run(&file, &out, false).unwrap();
    assert_eq!(fs::read(&file).unwrap(), data);
    Connection::open(out).unwrap()
}
#[test]
fn reads_history_and_nested_bags() {
    let tmp = tempfile::tempdir().unwrap();
    let db = run(tmp.path(), "Users/Mira/NTUSER.DAT", user());
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM registry_history WHERE profile='Mira'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        10
    );
    let field = |sql: &str| db.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
    assert_eq!(
        field(
            "SELECT target FROM registry_history WHERE artifact='explorer_search' AND mru_rank=1"
        ),
        "training notes"
    );
    assert_eq!(
        field("SELECT application FROM registry_history WHERE artifact='compatibility_layer'"),
        "~ WIN7RTM"
    );
    assert_eq!(
        field(
            "SELECT target FROM registry_history WHERE artifact='recent_document' AND mru_rank=1"
        ),
        "Résumé.txt"
    );
    assert_eq!(
        field("SELECT target FROM registry_history WHERE artifact='shellbag' AND node_slot=7"),
        r"C:\Training"
    );
    assert_eq!(field("SELECT application FROM registry_history WHERE artifact='last_visited' AND target='C:\\Training'"),"notepad.exe");
    assert_eq!(
        field("SELECT username_hint FROM registry_history WHERE artifact='rdp_server'"),
        r"EXAMPLE\Trainee"
    );
}
#[test]
fn reads_usb_dates_and_services_from_selected_control_set() {
    let tmp = tempfile::tempdir().unwrap();
    let db = run(tmp.path(), "SYSTEM", system());
    let n = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(n("SELECT count(*) FROM registry_services WHERE current_set=1 AND filename='Demo Service.exe' AND start_mode='Automatic' AND service_dll IS NOT NULL"),1);
    assert_eq!(
        n("SELECT count(*) FROM registry_services WHERE current_set=0"),
        1
    );
    assert_eq!(n("SELECT count(*) FROM registry_usb WHERE property='last_arrival' AND observed_utc IS NOT NULL AND device_name='Training disk'"),1);
    assert_eq!(
        super::shimcache_hive(&tmp.path().join("SYSTEM"), &tmp.path().join("shim.db")).unwrap(),
        1
    );
}
#[test]
#[ignore = "writes generated Registry samples into an empty directory"]
fn write_training_hives() {
    let target = std::path::PathBuf::from(std::env::var_os("VAMPARSER_SAMPLE_DIR").unwrap());
    assert!(target.read_dir().unwrap().next().is_none());
    for (name, data) in [
        ("Users/Mira/NTUSER.DAT", user()),
        ("Windows/System32/config/SYSTEM", system()),
        ("Windows/System32/config/SOFTWARE", software()),
    ] {
        let file = target.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, data).unwrap();
    }
}
