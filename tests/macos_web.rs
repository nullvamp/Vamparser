use rusqlite::Connection;
use std::{fs, path::Path, process::Command};

fn parse(file: &Path, out: &Path) -> Connection {
    let p = Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg("macos-web")
        .arg(file)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap();
    assert!(p.status.success(), "{}", String::from_utf8_lossy(&p.stderr));
    Connection::open(out).unwrap()
}

#[test]
fn committed_wal_rows_and_ordered_redirects_survive_without_writing_evidence() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = tmp
        .path()
        .join("Mac/Users/dana/Library/Application Support/Google/Chrome/Profile 2");
    fs::create_dir_all(&folder).unwrap();
    let f = folder.join("History");
    let db = Connection::open(&f).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA wal_autocheckpoint=0;
 CREATE TABLE visits(id PRIMARY KEY,url,visit_time,from_visit,transition,visit_duration);
 CREATE TABLE urls(id PRIMARY KEY,url,title);
 CREATE TABLE visit_source(id PRIMARY KEY,source);
 CREATE TABLE downloads(id PRIMARY KEY,start_time,end_time,target_path,received_bytes,total_bytes,state,opened,referrer,tab_url);
 CREATE TABLE downloads_url_chains(id,chain_index,url);
 INSERT INTO visits VALUES(1,1,11644473600123456,0,257,567);
 INSERT INTO urls VALUES(1,'https://a.test/','Home');
 INSERT INTO visit_source VALUES(1,0);
 INSERT INTO downloads VALUES(9,11644473600123456,11644473600223456,'/Users/dana/Downloads/demo.pkg',5,5,1,1,'ref','page');
 INSERT INTO downloads_url_chains VALUES(9,1,'https://b.test/f'),(9,0,'https://a.test/r');").unwrap();
    let bytes =
        || ["History", "History-wal", "History-shm"].map(|n| fs::read(folder.join(n)).unwrap());
    let before = bytes();
    let out = parse(&f, &tmp.path().join("test.db"));
    assert_eq!(before, bytes());
    let check = |s| out.query_row(s, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(check("SELECT count(*) FROM macos_web"), 2);
    assert_eq!(check("SELECT count(*) FROM macos_web WHERE browser='Chrome' AND account='dana' AND profile='Profile 2' AND scope LIKE '%Mac' AND time_utc='1970-01-01 00:00:00.123456 UTC'"),2);
    assert_eq!(check("SELECT count(*) FROM macos_web WHERE visit_source=0 AND transition=257 AND duration_us=567"),1);
    assert_eq!(check("SELECT count(*) FROM macos_web WHERE url='https://b.test/f' AND json_extract(url_chain,'$[0]')='https://a.test/r' AND opened=1 AND referrer='ref' AND tab_url='page'"),1);
}

#[test]
fn safari_partial_schema_and_apple_epoch_do_not_require_optional_columns() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("History.db");
    let db = Connection::open(&f).unwrap();
    db.execute_batch("CREATE TABLE history_items(id,url);CREATE TABLE history_visits(id,visit_time,history_item);
 INSERT INTO history_visits VALUES(7,0.125,999);").unwrap();
    let out = parse(&f, &tmp.path().join("test.db"));
    assert_eq!(out.query_row("SELECT time_utc FROM macos_web WHERE url IS NULL AND account IS NULL AND title IS NULL",[],|r|r.get::<_,String>(0)).unwrap(),"2001-01-01 00:00:00.125000 UTC");
}

#[test]
fn legacy_chrome_seconds_and_firefox_destination_annotations() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("History");
    let db = Connection::open(&f).unwrap();
    db.execute_batch("CREATE TABLE visits(id,url,visit_time,from_visit,transition);CREATE TABLE urls(id,url,title);
 CREATE TABLE downloads(id,full_path,url,start_time,received_bytes,total_bytes,state);
 INSERT INTO downloads VALUES(2,'/tmp/file','https://example.test',1,2,2,1);").unwrap();
    let out = parse(&f, &tmp.path().join("legacy.db"));
    assert_eq!(
        out.query_row(
            "SELECT time_utc FROM macos_web WHERE target_path='/tmp/file' AND end_utc IS NULL",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "1970-01-01 00:00:01.000000 UTC"
    );
    let f = tmp.path().join("places.sqlite");
    let db = Connection::open(&f).unwrap();
    db.execute_batch(r#"CREATE TABLE moz_places(id,url,title);CREATE TABLE moz_historyvisits(id,place_id,visit_date,from_visit,visit_type);
 CREATE TABLE moz_annos(id,place_id,anno_attribute_id,content,dateAdded);
 CREATE TABLE moz_anno_attributes(id,name);
 INSERT INTO moz_anno_attributes VALUES(1,'downloads/destinationFileURI'),(2,'downloads/metaData');
 INSERT INTO moz_annos VALUES(1,2,1,'file:///Users/dana/A%20B',1000),(2,2,2,'{"endTime":1234,"state":1}',1001),
 (3,3,1,'file://remote/Users/dana/other',2001);"#).unwrap();
    let out = parse(&f, &tmp.path().join("firefox.db"));
    assert_eq!(out.query_row("SELECT end_utc FROM macos_web WHERE target_path='/Users/dana/A B' AND time_utc IS NULL AND annotation_utc='1970-01-01 00:00:00.001000 UTC'",[],|r|r.get::<_,String>(0)).unwrap(),"1970-01-01 00:00:01.234000 UTC");
    assert_eq!(out.query_row("SELECT count(*) FROM macos_web WHERE target_path IS NULL AND recorded_path LIKE 'file://remote%'",[],|r|r.get::<_,i64>(0)).unwrap(),1);
}

#[test]
fn safari_plist_rounds_fractional_seconds_and_preserves_the_source_time() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("Downloads.plist");
    let mut entry = plist::Dictionary::new();
    let stamp = std::time::UNIX_EPOCH + std::time::Duration::new(1_671_044_726, 862_792_900);
    entry.insert(
        "DownloadEntryDateAddedKey".into(),
        plist::Value::Date(stamp.into()),
    );
    entry.insert(
        "DownloadEntryPath".into(),
        plist::Value::String("/tmp/document".into()),
    );
    let mut p = plist::Dictionary::new();
    p.insert(
        "DownloadHistory".into(),
        plist::Value::Array(vec![plist::Value::Dictionary(entry)]),
    );
    plist::Value::Dictionary(p).to_file_binary(&f).unwrap();
    let out = parse(&f, &tmp.path().join("result.db"));
    let (utc, source) = out
        .query_row("SELECT time_utc,original_time FROM macos_web", [], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .unwrap();
    assert!(utc.ends_with(".862793 UTC"), "{utc}");
    assert!(source.contains(".86279"), "{source}");
}
