use plist::{Dictionary, Uid, Value};
use rusqlite::Connection;
use std::{fs, path::Path, process::Command};

fn dict(entries: Vec<(&str, Value)>) -> Value {
    Value::Dictionary(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect::<Dictionary>(),
    )
}
fn run(src: &Path, out: &Path, success: bool) {
    let r = Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg("macos-startup")
        .arg(src)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap();
    assert_eq!(
        r.status.success(),
        success,
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
}
#[test]
fn agents_preserve_arguments_and_isolate_bad_neighbors() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("Users/dana/Library/LaunchAgents");
    fs::create_dir_all(&dir).unwrap();
    let plist = dict(vec![
        ("Label", "org.demo".into()),
        ("Program", "/Applications/Demo".into()),
        (
            "ProgramArguments",
            Value::Array(vec!["different".into(), "two words".into()]),
        ),
        ("Disabled", false.into()),
        ("RunAtLoad", true.into()),
        ("KeepAlive", dict(vec![("SuccessfulExit", false.into())])),
    ]);
    plist.to_file_xml(dir.join("job.plist")).unwrap();
    fs::write(dir.join("damaged.plist"), b"bplist00").unwrap();
    let out = root.path().join("a.db");
    run(&dir, &out, true);
    run(&dir, &out, false);
    let db = Connection::open(out).unwrap();
    let (scope,args,triggers):(String,String,String)=db.query_row("SELECT scope,arguments,triggers FROM macos_startup WHERE account='dana' AND program='/Applications/Demo' AND disabled=0 AND kind='macos_launch_agent' AND configuration='/Users/dana/Library/LaunchAgents/job.plist'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert!(Path::new(&scope).ends_with(root.path().file_name().unwrap()));
    assert_eq!(args, r#"["different","two words"]"#);
    assert!(triggers.contains("Run at load") && triggers.contains("SuccessfulExit"));
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM startup_files WHERE issue IS NOT NULL",
            [],
            |r| r.get::<_, i32>(0)
        )
        .unwrap(),
        1
    );
}
#[test]
fn keyed_background_store_resolves_uids_and_rejects_cycles() {
    let root = tempfile::tempdir().unwrap();
    let src = root.path().join("BackgroundItems-v13.btm");
    let uid = |i| Value::Uid(Uid::new(i));
    let entry = dict(vec![
        (
            "url",
            dict(vec![(
                "NS.relative",
                "file:///Users/dana/Example%20App.app".into(),
            )]),
        ),
        ("disposition", 5.into()),
        ("type", 4.into()),
        ("name", uid(7)),
    ]);
    let mut archive = dict(vec![
        ("$top", dict(vec![("$0", uid(1)), ("$1", uid(2))])),
        (
            "$objects",
            Value::Array(vec![
                "$null".into(),
                dict(vec![("version", 13.into())]),
                dict(vec![("store", uid(3))]),
                dict(vec![("itemsByUserIdentifier", uid(4))]),
                dict(vec![
                    ("NS.keys", Value::Array(vec![uid(5)])),
                    ("NS.objects", Value::Array(vec![uid(6)])),
                ]),
                dict(vec![("NS.uuidbytes", Value::Data(vec![0xab; 16]))]),
                dict(vec![(
                    "NS.objects",
                    Value::Array(vec![entry, dict(vec![("type", 32.into())])]),
                )]),
                "Example App".into(),
            ]),
        ),
    ]);
    archive.to_file_binary(&src).unwrap();
    let out = root.path().join("btm.db");
    run(&src, &out, true);
    let db = Connection::open(out).unwrap();
    let (label,uuid):(String,String)=db.query_row("SELECT label,member_uuid FROM macos_startup WHERE hidden AND NOT allowed AND NOT disabled AND program='/Users/dana/Example App.app'",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert_eq!(label, "Example App");
    assert_eq!(uuid, "ABABABAB-ABAB-ABAB-ABAB-ABABABABABAB");
    assert_eq!(
        db.query_row("SELECT count(*) FROM macos_startup", [], |r| r
            .get::<_, i32>(0))
            .unwrap(),
        1
    );
    archive
        .as_dictionary_mut()
        .unwrap()
        .get_mut("$objects")
        .unwrap()
        .as_array_mut()
        .unwrap()[7] = uid(7);
    archive.to_file_binary(&src).unwrap();
    let bad = root.path().join("cycle.db");
    run(&src, &bad, false);
    assert!(!bad.exists())
}
#[test]
fn overrides_and_aliases() {
    let root = tempfile::tempdir().unwrap();
    let src = root.path().join("disabled.501.plist");
    dict(vec![("demo.job", true.into())])
        .to_file_binary(&src)
        .unwrap();
    let out = root.path().join("disable.db");
    run(&src, &out, true);
    let db = Connection::open(out).unwrap();
    db.query_row(
        "SELECT 1 FROM macos_startup WHERE disabled AND uid=501 AND label='demo.job'",
        [],
        |_| Ok(()),
    )
    .unwrap();
    let mut alias = vec![0u8; 150];
    alias.extend([0, 18, 0, 8]);
    alias.extend(b"/App.app");
    alias[4..6].copy_from_slice(&162u16.to_be_bytes());
    alias[7] = 2;
    let src = root.path().join("com.apple.loginitems.plist");
    dict(vec![(
        "SessionItems",
        dict(vec![(
            "CustomListItems",
            Value::Array(vec![
                dict(vec![("Alias", Value::Data(alias)), ("Hide", true.into())]),
                dict(vec![
                    ("Name", "Unknown".into()),
                    ("Alias", Value::Data(b"book".to_vec())),
                ]),
            ]),
        )]),
    )])
    .to_file_binary(&src)
    .unwrap();
    let out = root.path().join("login.db");
    run(&src, &out, true);
    let db = Connection::open(out).unwrap();
    db.query_row(
        "SELECT 1 FROM macos_startup WHERE hidden AND program='/App.app'",
        [],
        |_| Ok(()),
    )
    .unwrap();
    db.query_row(
        "SELECT 1 FROM macos_startup WHERE label='Unknown' AND program IS NULL",
        [],
        |_| Ok(()),
    )
    .unwrap();
}

#[test]
fn hash_table_login_item_back_reference_and_bookmark() {
    let tmp = tempfile::tempdir().unwrap();
    let mut bytes = b"book".to_vec();
    bytes.resize(48, 0);
    bytes[12..16].copy_from_slice(&48u32.to_le_bytes());
    let mut body = vec![0; 4];
    let mut refs = Vec::new();
    for name in ["Applications", "Example.app"] {
        refs.extend((body.len() as u32).to_le_bytes());
        body.extend((name.len() as u32).to_le_bytes());
        body.extend(0x101u32.to_le_bytes());
        body.extend(name.as_bytes());
        body.resize(body.len().next_multiple_of(4), 0)
    }
    let array = body.len() as u32;
    body.extend((refs.len() as u32).to_le_bytes());
    body.extend(0x601u32.to_le_bytes());
    body.extend(refs);
    let toc = body.len() as u32;
    body[..4].copy_from_slice(&toc.to_le_bytes());
    for n in [24u32, 0xfffffffe, 1, 0, 1, 0x1004, array, 0] {
        body.extend(n.to_le_bytes())
    }
    bytes.extend(body);
    let length = bytes.len() as u32;
    bytes[4..8].copy_from_slice(&length.to_le_bytes());
    let uid = |n| Value::Uid(Uid::new(n));
    let archive = dict(vec![
        ("$top", dict(vec![("root", uid(1))])),
        (
            "$objects",
            Value::Array(vec![
                "$null".into(),
                dict(vec![
                    ("version", 2.into()),
                    (
                        "backgroundItems",
                        dict(vec![("allContainers", Value::Array(vec![uid(2)]))]),
                    ),
                ]),
                dict(vec![("internalItems", uid(3))]),
                dict(vec![
                    ("$class", uid(5)),
                    ("$0", 5.into()),
                    ("$1", uid(4)),
                    ("$2", uid(0)),
                ]),
                dict(vec![
                    ("container", uid(2)),
                    ("bookmark", dict(vec![("data", Value::Data(bytes))])),
                    ("hidden", false.into()),
                ]),
                dict(vec![("$classname", "NSHashTable".into())]),
            ]),
        ),
    ]);
    let src = tmp.path().join("backgrounditems.btm");
    archive.to_file_binary(&src).unwrap();
    let out = tmp.path().join("archive.db");
    run(&src, &out, true);
    let db = Connection::open(out).unwrap();
    db.query_row("SELECT 1 FROM macos_startup WHERE program='/Applications/Example.app' AND hidden=0 AND label='Example.app'",[],|_|Ok(())).unwrap();
}

#[test]
fn relative_helpers_require_one_parent_in_the_same_user_bucket() {
    let temp = tempfile::tempdir().unwrap();
    let src = temp.path().join("BackgroundItems-v16.btm");
    let app = dict(vec![
        ("type", 2.into()),
        ("identifier", "parent".into()),
        ("url", "file:///Applications/Test%20App.app/".into()),
    ]);
    let helper = |path: &str| {
        dict(vec![
            ("type", 4.into()),
            ("container", "parent".into()),
            (
                "url",
                dict(vec![
                    ("NS.base", "file:///".into()),
                    ("NS.relative", path.into()),
                ]),
            ),
        ])
    };
    let child = helper("Contents/Library/LoginItems/Test%20Helper.app");
    let items = dict(vec![
        (
            "one",
            Value::Array(vec![
                child.clone(),
                app.clone(),
                helper("Contents/%2e%2e/Escape.app"),
            ]),
        ),
        ("two", Value::Array(vec![child.clone()])),
        ("three", Value::Array(vec![child, app.clone(), app])),
    ]);
    dict(vec![(
        "store",
        dict(vec![("itemsByUserIdentifier", items)]),
    )])
    .to_file_binary(&src)
    .unwrap();
    let out = temp.path().join("case.db");
    run(&src, &out, true);
    let db = Connection::open(out).unwrap();
    let paths: Vec<Option<String>> = db
        .prepare(
            "SELECT program FROM macos_startup WHERE kind='macos_background_login' ORDER BY rowid",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        paths,
        vec![
            Some("/Applications/Test App.app/Contents/Library/LoginItems/Test Helper.app".into()),
            None,
            None,
            None
        ]
    );
}
#[test]
fn a_message_alone_cannot_claim_launchd_activity() {
    let temp = tempfile::tempdir().unwrap();
    let src = temp.path().join("log.json");
    let mut entries = Vec::new();
    for (process, pid, message) in [
        (
            "/sbin/launchd",
            1,
            "Successfully spawned App[45] because ipc (mach)",
        ),
        ("/tmp/launchd", 1, "service state: running"),
        ("/sbin/launchd", 42, "service state: running"),
        ("/sbin/launchd", 1, "xpcproxy spawned with pid 45"),
        ("/sbin/launchd", 1, "internal event: WILL_SPAWN, code = 0"),
    ] {
        entries.push(serde_json::json!({"processImagePath":process,"processID":pid,"eventType":"logEvent","eventMessage":message,
            "subsystem":"gui/501/com.example.app [45]","timestamp":"2026-12-19T12:00:00Z"}))
    }
    fs::write(&src, serde_json::to_vec(&entries).unwrap()).unwrap();
    let out = temp.path().join("logs.db");
    assert!(Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg("macos-unified")
        .arg(src)
        .arg("-o")
        .arg(&out)
        .status()
        .unwrap()
        .success());
    let db = Connection::open(out).unwrap();
    let count: i64 = db
        .query_row("SELECT COUNT(*) FROM macos_launchd", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
    db.query_row("SELECT 1 FROM macos_launchd WHERE activity_row=1 AND domain_uid=501 AND child_pid=45 AND launch_reason='ipc (mach)'",[],|_|Ok(())).unwrap();
}
