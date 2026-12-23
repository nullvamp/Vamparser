use rusqlite::Connection;
use std::{fs, path::Path, process::Command};
fn invoke(input: &Path, out: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg("macos-files")
        .arg(input)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap()
}
fn read(input: &Path, out: &Path) -> Connection {
    let res = invoke(input, out);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    Connection::open(out).unwrap()
}
fn n(db: &Connection, cond: &str) -> i64 {
    db.query_row(
        &format!("SELECT count(*) FROM macos_files WHERE {cond}"),
        [],
        |r| r.get(0),
    )
    .unwrap()
}
#[test]
fn trash_names_are_exact_and_a_missing_file_stays_metadata_only() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("System/Volumes/Data/Users/dana/.Trash");
    fs::create_dir_all(dir.join("folder")).unwrap();
    let mut records = atlas_dsstore::Store::default();
    records
        .set_put_back(
            "Brief 2.pdf",
            "System/Volumes/Data/Users/dana/Documents",
            "Brief.pdf",
        )
        .unwrap();
    records.set_put_back("Old", "/tmp", "Old").unwrap();
    records
        .set_put_back("folder", "/Users/dana/Downloads", "example")
        .unwrap();
    records
        .set_put_back("Bad", "/Users/dana/../other", "test")
        .unwrap();
    let bytes = records.to_bytes().unwrap();
    fs::write(dir.join(".DS_Store"), &bytes).unwrap();
    for f in ["Brief 2.pdf", "folder/note", "Bad"] {
        fs::write(dir.join(f), "sample").unwrap();
    }
    let db = read(&dir, &tmp.path().join("output.db"));
    assert_eq!(
        n(
            &db,
            "kind='macos_files_trash' AND account='dana' AND time_utc IS NULL AND size_bytes=6"
        ),
        3
    );
    assert_eq!(
        n(
            &db,
            "label='Old' AND kind='macos_files_putback' AND in_trash=0"
        ),
        1
    );
    assert_eq!(
        n(
            &db,
            "label='Brief 2.pdf' AND original_path='/Users/dana/Documents/Brief.pdf'"
        ),
        1
    );
    assert_eq!(n(&db,"label='folder/note' AND original_path='/Users/dana/Downloads/example/note' AND note IS NOT NULL"),1);
    assert_eq!(n(&db, "label='Bad' AND original_path IS NULL"), 1);
    assert_eq!(fs::read(dir.join(".DS_Store")).unwrap(), bytes);
    assert!(!invoke(&dir, &dir.join("inside.db")).status.success());
    assert!(!dir.join("inside.db").exists());
}
#[test]
fn corrupt_trash_store_does_not_hide_captured_files() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join(".Trashes/502");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(".DS_Store"), "broken").unwrap();
    fs::write(dir.join("data"), "abc").unwrap();
    let db = read(&dir, &tmp.path().join("output.db"));
    assert_eq!(n(&db, "kind='macos_files_warning'"), 1);
    assert_eq!(
        n(
            &db,
            "target_path='/.Trashes/502/data' AND account IS NULL AND size_bytes=3"
        ),
        1
    );
}
#[test]
fn finder_search_terms_stay_out_of_timeline_and_paths_are_validated() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp
        .path()
        .join("Users/dana/Library/Preferences/.GlobalPreferences.plist");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let xml = r#"<plist version="1.0"><dict>
        <key>NSNavRecentPlaces</key><array>
        <string>file://localhost/Users/dana/Shared%20work</string>
        <string>file://server/Users/dana/Other</string>
        <string>file:///Users/dana/%2e%2e/Other</string>
        </array><key>SGTRecentFileSearches</key><array><dict><key>name</key><string>PRIVATE_TERM</string></dict></array></dict></plist>"#;
    fs::write(&path, xml).unwrap();
    let db = read(&path, &tmp.path().join("output.db"));
    assert_eq!(n(&db, "1"), 2);
    assert_eq!(
        n(
            &db,
            "account='dana' AND target_path='/Users/dana/Shared work'"
        ),
        1
    );
    assert_eq!(n(&db, "summary LIKE '%PRIVATE_TERM%'"), 0);
    assert_eq!(n(&db, "search_text='PRIVATE_TERM'"), 1);
    assert_eq!(fs::read_to_string(path).unwrap(), xml);
}
#[test]
fn unsupported_or_corrupt_sources_leave_no_database() {
    let tmp = tempfile::tempdir().unwrap();
    for (name, content) in [
        ("store.db", "8tsd"),
        (
            "com.apple.LSSharedFileList.RecentDocuments.sfl3",
            r#"<plist version="1.0"><dict><key>$objects</key><array/><key>$top</key><dict><key>root</key><dict><key>CF$UID</key><integer>5</integer></dict></dict></dict></plist>"#,
        ),
    ] {
        let path = tmp.path().join(name);
        fs::write(&path, content).unwrap();
        let out = tmp.path().join("out.db");
        assert!(!invoke(&path, &out).status.success());
        assert!(!out.exists());
    }
}
#[test]
#[ignore = "Requires the public Plaso Spotlight fixtures with maps, decompressed"]
fn mac_files_spotlight_formats_and_missing_maps() {
    let root = std::env::var("VAMPARSER_SPOTLIGHT_FIXTURES").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    for version in ["spotlight-10.13", "spotlight-12"] {
        for file in ["store.db", ".store.db"] {
            let p = Path::new(&root).join(version).join(file);
            let db = read(&p, &tmp.path().join(format!("{version}-{file}")));
            assert_eq!(n(&db, "kind='macos_files_index'"), 3);
            let file_id = if version == "spotlight-12" { 18 } else { 20 };
            assert_eq!(
                n(
                    &db,
                    &format!("target_path='/LICENSE' AND file_id='{file_id}' AND index_dates IS NOT NULL")
                ),
                1
            );
            assert_eq!(n(&db, "kind='macos_files_warning'"), 0);
        }
    }
    let core = read(
        &Path::new(&root).join("CoreSpotlight/store.db"),
        &tmp.path().join("core.db"),
    );
    assert_eq!(n(&core, "kind='macos_files_core'"), 1848);
    let p = tmp.path().join("store.db");
    fs::copy(Path::new(&root).join("spotlight-12/store.db"), &p).unwrap();
    let missing = read(&p, &tmp.path().join("missing.db"));
    assert_eq!(
        n(
            &missing,
            "kind='macos_files_warning' AND note LIKE '%missing%'"
        ),
        1
    );
    assert_eq!(n(&missing, "target_path IS NOT NULL"), 0);
}
