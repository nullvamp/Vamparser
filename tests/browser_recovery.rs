use rusqlite::Connection;
use std::{fs, path::Path, process::Command};
fn run(input: &Path, out: &Path) -> Connection {
    let res = Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg("macos-web")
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
const CHROME:&str="CREATE TABLE visits(id INTEGER PRIMARY KEY,url,visit_time,from_visit,transition,originator_cache_guid);
 CREATE TABLE urls(id INTEGER PRIMARY KEY,url,title);
 INSERT INTO urls VALUES(1,'https://example.test/','News');
 INSERT INTO visits VALUES(1,1,12622780800000000,0,1,'peer-x');";
#[test]
fn captures_intermediate_transactions_and_rejects_stale_frames() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let input = dir.join("History");
    let db = Connection::open(&input).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
        .unwrap();
    db.execute_batch(CHROME).unwrap();
    db.execute_batch(
        "PRAGMA wal_checkpoint(TRUNCATE);DELETE FROM visits WHERE id=1;
 INSERT INTO visits VALUES(91,1,12622780803000000,0,1,NULL);DELETE FROM visits WHERE id=91;
 INSERT INTO visits VALUES(92,1,12622780805000000,0,1,'foreign');",
    )
    .unwrap();
    let copy = || ["History", "History-wal", "History-shm"].map(|n| fs::read(dir.join(n)).unwrap());
    let original = copy();
    let output = run(&input, &dir.join("out.db"));
    assert_eq!(copy(), original);
    assert_eq!(
        count(
            &output,
            "SELECT count(*) FROM macos_web WHERE device_id='foreign'"
        ),
        1
    );
    assert_eq!(
        count(
            &output,
            "SELECT count(*) FROM browser_context WHERE kind='browser_recovered_visit'"
        ),
        2
    );
    assert_eq!(count(&output,"SELECT count(*) FROM browser_context WHERE source_locator LIKE 'WAL commit 2%visits.id=91'"),1);
    let broken = dir.join("broken");
    fs::create_dir(&broken).unwrap();
    let [base, mut wal, _] = original;
    wal[32 + 4120 + 18] ^= 0x10;
    fs::write(broken.join("History"), base).unwrap();
    fs::write(broken.join("History-wal"), wal).unwrap();
    let partial = run(&broken.join("History"), &dir.join("broken.db"));
    assert_eq!(count(&partial, "SELECT count(*) FROM browser_issues"), 1);
    assert_eq!(
        count(
            &partial,
            "SELECT count(*) FROM browser_context WHERE source_locator LIKE '%visits.id=91'"
        ),
        0
    );
    db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    let done = run(&input, &dir.join("done.db"));
    assert_eq!(
        count(
            &done,
            "SELECT count(*) FROM browser_context WHERE kind='browser_recovered_visit'"
        ),
        0
    );
}
#[test]
fn site_metadata_excludes_values_and_full_urls() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let p = dir.join("Cookies");
    Connection::open(&p).unwrap().execute_batch("CREATE TABLE cookies(host_key,creation_utc,value,encrypted_value);
 INSERT INTO cookies VALUES('.example.test',12622780800000000,'SENSITIVE_FIXTURE','SENSITIVE_FIXTURE')").unwrap();
    let session = serde_json::json!({"windows":[{"tabs":[{"entries":[{"url":"https://example.test/pages?for=SENSITIVE_FIXTURE"}]}]}]});
    let mut bytes = b"mozLz40\0".to_vec();
    bytes.extend(lz4_flex::block::compress_prepend_size(
        session.to_string().as_bytes(),
    ));
    fs::write(dir.join("sessionstore.jsonlz4"), bytes).unwrap();
    let cache = dir.join("Cache_Data");
    fs::create_dir(&cache).unwrap();
    let key = b"1/0/https://example.test/file?item=SENSITIVE_FIXTURE";
    let mut entry = vec![0u8; 24];
    entry[0..8].copy_from_slice(&0xfcfb6d1ba7725c30u64.to_le_bytes());
    entry[12..16].copy_from_slice(&(key.len() as u32).to_le_bytes());
    entry.extend(key);
    fs::write(cache.join("abcd_0"), entry).unwrap();
    let store = dir.join("Local Storage/leveldb");
    fs::create_dir_all(&store).unwrap();
    fs::write(
        store.join("001.log"),
        b"META:https://example.test\0SENSITIVE_FIXTURE",
    )
    .unwrap();
    for (i, f) in [p, dir.join("sessionstore.jsonlz4"), cache, store]
        .into_iter()
        .enumerate()
    {
        let out = dir.join(format!("output{i}.db"));
        let db = run(&f, &out);
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM browser_context WHERE domain='example.test' AND url IS NULL"
            ),
            1
        );
        assert!(!String::from_utf8_lossy(&fs::read(&out).unwrap()).contains("SENSITIVE_FIXTURE"));
    }
}

#[test]
fn safari_tombstones_and_unused_space_are_not_visits() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("History.db");
    let db = Connection::open(&input).unwrap();
    db.execute_batch("PRAGMA secure_delete=OFF;
 CREATE TABLE history_items(id INTEGER PRIMARY KEY,url TEXT);CREATE TABLE history_visits(id INTEGER PRIMARY KEY,visit_time,history_item);
 CREATE TABLE history_tombstones(url,start_time,end_time);
 INSERT INTO history_tombstones VALUES('https://removed.example/',1,2);
 INSERT INTO history_items VALUES(1,'https://fragment.example/'),(2,'https://other.example/');DELETE FROM history_items WHERE id=1;").unwrap();
    let output = run(&input, &tmp.path().join("out.db"));
    assert_eq!(count(&output, "SELECT count(*) FROM macos_web"), 0);
    assert_eq!(count(&output,"SELECT count(*) FROM browser_context WHERE kind='browser_tombstone' AND time_utc IS NULL"),1);
    assert_eq!(count(&output,"SELECT count(*) FROM browser_context WHERE kind='browser_fragment' AND domain='fragment.example' AND confidence='Inferred' AND time_utc IS NULL"),1);
}

#[test]
fn biome_stream_versions_preserve_device_and_reject_checksum_errors() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir
        .path()
        .join("Mac/Users/test/Library/Biome/streams/restricted");
    let mut msg = vec![0x18, 1, 0x21];
    msg.extend(10f64.to_le_bytes());
    msg.extend(b"\x32\x07app.one");
    let mut v1 = vec![0u8; 56 + 32];
    v1[52..56].copy_from_slice(b"SEGB");
    v1[56..60].copy_from_slice(&(msg.len() as u32).to_le_bytes());
    v1[60] = 1;
    v1[80..84].copy_from_slice(&crc32fast::hash(&msg).to_le_bytes());
    v1.extend(&msg);
    let len = v1.len() as u32;
    v1[..4].copy_from_slice(&len.to_le_bytes());
    let f = base.join("App.InFocus/local");
    fs::create_dir_all(&f).unwrap();
    fs::write(f.join("001"), v1).unwrap();
    let db = run(&f, &dir.path().join("focus.db"));
    assert_eq!(count(&db,"SELECT count(*) FROM browser_context WHERE bundle_id='app.one' AND origin='Local' AND time_utc='2001-01-01 00:00:10.000000 UTC'"),1);
    let mut msg = vec![0x11];
    msg.extend(5f64.to_le_bytes());
    msg.extend(b"\x2a\x0cexample.test");
    let mut data = vec![0u8; 40];
    data[..4].copy_from_slice(b"SEGB");
    data[4] = 1;
    data[32..36].copy_from_slice(&crc32fast::hash(&msg).to_le_bytes());
    data.extend(&msg);
    data.extend(((msg.len() + 8) as u32).to_le_bytes());
    data.extend(3u32.to_le_bytes());
    data.extend(5f64.to_le_bytes());
    let f = base.join("App.WebUsage/remote/phone-1");
    fs::create_dir_all(&f).unwrap();
    fs::write(f.join("002"), &data).unwrap();
    data[32] ^= 1;
    fs::write(f.join("003"), data).unwrap();
    let db = run(&f, &dir.path().join("web.db"));
    assert_eq!(count(&db,"SELECT count(*) FROM browser_context WHERE domain='example.test' AND device_id='phone-1' AND origin='Synced' AND confidence='Recovered'"),1);
    assert_eq!(count(&db, "SELECT count(*) FROM browser_issues"), 1);
}

#[test]
fn rollback_preimages_are_not_counted_twice_or_applied_to_evidence() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let input = dir.join("History");
    let journal = dir.join("History-journal");
    let db = Connection::open(&input).unwrap();
    db.execute_batch("PRAGMA page_size=4096;").unwrap();
    db.execute_batch(CHROME).unwrap();
    let original = fs::read(&input).unwrap();
    db.execute_batch("DELETE FROM visits").unwrap();
    drop(db);
    let changed = fs::read(&input).unwrap();
    let pages = (original.len() / 4096) as u32;
    let mut data = vec![0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
    for v in [pages, 1234, pages, 512, 4096] {
        data.extend(v.to_be_bytes());
    }
    data.resize(512, 0);
    for (i, page) in original.as_chunks::<4096>().0.iter().enumerate() {
        data.extend((i as u32 + 1).to_be_bytes());
        data.extend(page);
        let sum = (1..=20)
            .map(|n| u32::from(page[4096 - n * 200]))
            .sum::<u32>()
            + 1234;
        data.extend(sum.to_be_bytes());
    }
    fs::write(&journal, &data).unwrap();
    let result = run(&input, &dir.join("good.db"));
    assert_eq!(count(&result, "SELECT count(*) FROM macos_web"), 1);
    assert_eq!(
        count(
            &result,
            "SELECT count(*) FROM browser_context WHERE kind='browser_recovered_visit'"
        ),
        0
    );
    assert_eq!(count(&result, "SELECT count(*) FROM browser_issues"), 0);
    assert_eq!(fs::read(&input).unwrap(), changed);
    assert_eq!(fs::read(&journal).unwrap(), data);
    data.truncate(500);
    fs::write(&journal, &data).unwrap();
    let result = run(&input, &dir.join("bad.db"));
    assert_eq!(count(&result, "SELECT count(*) FROM macos_web"), 0);
    assert!(count(&result, "SELECT count(*) FROM browser_issues") > 0);
    assert_eq!(fs::read(&input).unwrap(), changed);
    assert_eq!(fs::read(&journal).unwrap(), data);
}

#[test]
fn recovers_safari_and_firefox_visits_and_chrome_downloads_from_earlier_views() {
    for (name,table,kind,setup) in [
        ("History.db","history_visits","browser_recovered_visit",
         "CREATE TABLE history_visits(id INTEGER PRIMARY KEY,history_item,visit_time);
          CREATE TABLE history_items(id INTEGER PRIMARY KEY,url);
          INSERT INTO history_items VALUES(1,'https://example.test/');
          INSERT INTO history_visits VALUES(3,1,800000000.25);"),
        ("places.sqlite","moz_historyvisits","browser_recovered_visit",
         "CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id,visit_date,from_visit,visit_type);
          CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url,title);
          INSERT INTO moz_places VALUES(1,'https://example.test/','Page');
          INSERT INTO moz_historyvisits VALUES(3,1,1755500000000000,0,1);"),
        ("History","downloads","browser_recovered_download",
         "CREATE TABLE visits(id INTEGER PRIMARY KEY,url,visit_time,from_visit,transition);
          CREATE TABLE urls(id INTEGER PRIMARY KEY,url,title);
          CREATE TABLE downloads(id INTEGER PRIMARY KEY,start_time,end_time,target_path,received_bytes,total_bytes,state);
          CREATE TABLE downloads_url_chains(id,chain_index,url);
          INSERT INTO downloads VALUES(3,13300000000000000,13300000002000000,'/Users/dana/Downloads/file',900,900,1);
          INSERT INTO downloads_url_chains VALUES (3,1,'https://example.test/file'),(3,0,'https://other.test/redirect');")
    ] {
        let tmp=tempfile::tempdir().unwrap();
        let input=tmp.path().join(name);
        let db=Connection::open(&input).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA wal_autocheckpoint=0;").unwrap();
        db.execute_batch(setup).unwrap();
        db.execute_batch(&format!("PRAGMA wal_checkpoint(TRUNCATE); DELETE FROM {table};")).unwrap();
        let inputs=|| ["","-wal"].map(|suffix|fs::read(tmp.path().join(format!("{name}{suffix}"))).unwrap());
        let before=inputs();
        let result=run(&input,&tmp.path().join("out.db"));
        assert_eq!(inputs(),before);
        assert_eq!(count(&result,"SELECT count(*) FROM macos_web"),0);
        let locator=format!("Database before WAL, {table}.id=3");
        assert_eq!(result.query_row("SELECT count(*) FROM browser_context WHERE kind=?1 AND source_locator=?2
          AND confidence='Recovered' AND time_utc IS NOT NULL AND domain='example.test'",[kind,&locator],|r|r.get::<_,i64>(0)).unwrap(),1);
    }
}
