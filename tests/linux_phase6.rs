use rusqlite::Connection;
use serde_json::json;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

fn put(root: &Path, name: &str, body: impl AsRef<[u8]>) -> PathBuf {
    let path = root.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, body).unwrap();
    path
}
fn run(input: &Path, parser: &str, ok: bool) -> PathBuf {
    let db = input.with_added_extension("db");
    let out = Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg(parser)
        .arg(input)
        .arg("-o")
        .arg(&db)
        .output()
        .unwrap();
    assert_eq!(
        ok,
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(db.exists(), ok);
    db
}
fn parse(input: &Path, parser: &str) -> Connection {
    Connection::open(run(input, parser, true)).unwrap()
}
fn scalar(db: &Connection, sql: &str) -> String {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn docker_metadata_is_scoped_and_allowlisted() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let id = "b".repeat(64);
    let v = json!({"Id":id,"Config":{"Image":"worker:1","Env":["SECRET_PLACEHOLDER"],"Cmd":["SECRET_PLACEHOLDER"]},"State":{"Running":true,"ExitCode":0,"FinishedAt":"0001-01-01T00:00:00Z"},"Created":"2026-01-20T17:00:04+02:00","Name":"/worker"});
    let config = put(
        root,
        &format!("var/lib/docker/containers/{id}/config.v2.json"),
        v.to_string(),
    );
    let db = parse(&config, "linux-container");
    assert_eq!(scalar(&db,"SELECT name||' '||image||' '||time_utc FROM linux_containers WHERE privileged IS NULL AND finished IS NULL AND exit_code IS NULL"),"worker worker:1 2026-01-20 15:00:04.000000 UTC");
    assert_eq!(
        scalar(&db, "SELECT scope FROM linux_containers"),
        root.canonicalize().unwrap().to_string_lossy()
    );
    assert!(
        !String::from_utf8_lossy(&fs::read(config.with_added_extension("db")).unwrap())
            .contains("SECRET_PLACEHOLDER")
    );
    let wrong = put(
        root,
        &format!("{}/config.v2.json", "c".repeat(64)),
        v.to_string(),
    );
    run(&wrong, "linux-container", false);
    let host = put(
        config.parent().unwrap(),
        "hostconfig.json",
        r#"{"Privileged":true,"Binds":["/:/host:ro","named:/data"],"Mounts":[{"Type":"bind","Source":"/srv","Target":"/data","ReadOnly":false}]}"#,
    );
    let db = parse(&host, "linux-container");
    assert_eq!(
        scalar(
            &db,
            "SELECT group_concat(host_path||writable) FROM linux_mounts"
        ),
        "/0,/srv1"
    );
    let inspect = put(root, "docker-inspect.json", json!([v]).to_string());
    assert_eq!(
        scalar(
            &parse(&inspect, "linux-container"),
            "SELECT container_id FROM linux_containers"
        ),
        id
    );
}

#[test]
fn docker_log_rotations_and_invalid_json() {
    let temp = tempfile::tempdir().unwrap();
    let id = "d".repeat(64);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    writeln!(
        gz,
        "bad\n{}",
        json!({"log":" test\n","stream":"stderr","time":"2026-01-20T17:00:04.123456789Z"})
    )
    .unwrap();
    let bytes = gz.finish().unwrap();
    let input = put(temp.path(), &format!("{id}-json.log.1.gz"), &bytes);
    let db = parse(&input, "linux-container-log");
    assert_eq!(
        scalar(
            &db,
            "SELECT line||' '||original_time||message FROM linux_container_logs"
        ),
        "2 2026-01-20T17:00:04.123456789Z test\n"
    );
    let broken = put(
        temp.path(),
        &format!("{id}-json.log.2.gz"),
        &bytes[..bytes.len() - 5],
    );
    run(&broken, "linux-container-log", false);
}

#[test]
fn cri_preserves_fragments_and_never_invents_an_id() {
    let t = tempfile::tempdir().unwrap();
    let body = "2026-09-01T14:10:45Z stdout P hello\nbad\n2026-09-01T14:10:46Z stdout F  world\n";
    let f = put(t.path(), "var/log/pods/test_demo_a-b/worker/0.log", body);
    let db = parse(&f, "linux-container-log");
    assert_eq!(scalar(&db,"SELECT group_concat(fragment||message) FROM linux_container_logs WHERE pod='demo' AND container_id IS NULL AND namespace='test' AND pod_uid='a-b'"),"Phello,F world");
    let id = "3".repeat(64);
    let f = put(
        t.path(),
        &format!("var/log/containers/demo_test_work-er-{id}.log"),
        body,
    );
    assert_eq!(
        scalar(
            &parse(&f, "linux-container-log"),
            "SELECT container_id FROM linux_container_logs WHERE container='work-er'"
        ),
        id
    );
}

#[test]
fn only_consistent_pid_and_full_id_link() {
    let t = tempfile::tempdir().unwrap();
    let id = "1".repeat(64);
    let other = "2".repeat(64);
    for (pid, groups) in [
        (
            1,
            format!("3:cpu:/docker/{id}\n0::/system.slice/docker-{id}.scope"),
        ),
        (2, format!("3:cpu:/docker/{id}\n0::/docker/{other}")),
        (3, "0::/docker/abc".into()),
        (
            4,
            format!("0::/kubepods.slice/cri-containerd-{other}.scope"),
        ),
    ] {
        put(
            t.path(),
            &format!("proc/{pid}/status"),
            format!("Name:\tapp\nPid:\t{pid}\nPPid:\t0\n"),
        );
        put(t.path(), &format!("proc/{pid}/cgroup"), groups);
    }
    put(t.path(), "proc/5/cgroup", format!("0::/docker/{id}"));
    let db = parse(&t.path().join("proc"), "linux-processes");
    assert_eq!(
        scalar(&db, "SELECT group_concat(pid||runtime) FROM linux_cgroups"),
        "1docker,4containerd"
    );
}

#[test]
fn literal_startup_settings_do_not_include_arguments() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let f=put(r,"etc/xdg/autostart/demo.desktop","[Desktop Entry]\nType=Application\nName=Demo\nHidden=true\nExec=\"/tmp/demo app\" HIDDEN_ARG\nOnlyShowIn=GNOME;\n[Desktop Action Open]\nExec=/bin/other\n");
    let db = parse(&f, "linux-persistence");
    assert_eq!(
        scalar(
            &db,
            "SELECT target FROM linux_persistence WHERE hidden AND only_show_in='GNOME;'"
        ),
        "/tmp/demo app"
    );
    let f = put(
        r,
        "etc/ld.so.preload",
        "# comment\n/tmp/one.so:/lib/two.so # /tmp/excluded\n",
    );
    assert_eq!(
        scalar(
            &parse(&f, "linux-persistence"),
            "SELECT group_concat(target) FROM linux_persistence"
        ),
        "/tmp/one.so,/lib/two.so"
    );
    for (path, body, kind) in [
        (
            "proc/modules",
            "bridge 123 1 test, Live 0xffffffff",
            "module_snapshot",
        ),
        (
            "etc/modules-load.d/static.conf",
            "; skip\nbridge\n",
            "module_config",
        ),
        ("etc/modules", "bridge HIDDEN_ARG", "module_config"),
    ] {
        let db = parse(&put(r, path, body), "linux-persistence");
        assert_eq!(
            scalar(
                &db,
                "SELECT kind FROM linux_persistence WHERE target='bridge'"
            ),
            kind
        );
    }
}

#[test]
fn inspect_preserves_complete_objects_and_flags_missing_fields() {
    let t = tempfile::tempdir().unwrap();
    let id = "3".repeat(64);
    let v = json!({"Id":id,"Config":{"Image":"job"}});
    let no_id = json!({"Config":{"Image":"orphan"},"State":{}});
    let damaged = format!(r#"[{v},42,{no_id},{{"Id":"bad","Config":{{}}}},{{"Id":""#);
    let db = parse(
        &put(t.path(), "docker-inspect.json", damaged),
        "linux-container",
    );
    assert_eq!(
        scalar(&db, "SELECT group_concat(record) FROM linux_containers"),
        "1,3"
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT incomplete FROM linux_containers WHERE running IS NULL AND record=1"
        ),
        "Missing State"
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT identity_basis FROM linux_containers WHERE container_id IS NULL"
        ),
        "Unresolved"
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT partial||skipped||damaged_tail FROM linux_container_recovery"
        ),
        "221"
    );
    let file = put(t.path(), &format!("{id}/config.v2.json"), no_id.to_string());
    assert_eq!(
        scalar(
            &parse(&file, "linux-container"),
            "SELECT container_id FROM linux_containers WHERE identity_basis='Directory ID'"
        ),
        id
    );
}

#[test]
fn unknown_times_preserve_the_original_message() {
    let t = tempfile::tempdir().unwrap();
    let f = put(
        t.path(),
        &format!("{}-json.log", "4".repeat(64)),
        concat!(
            "{\"log\":\"early\",\"time\":\"invalid\",\"stream\":\"stdout\"}\n",
            "{\"log\":\"late\",\"stream\":\"stderr\"}\n",
            "{\"log\":\"?\",\"time\":\"2025-02-01T00:00:00-00:00\",\"stream\":\"stdout\"}\n",
            "\u{0}bad\n"
        ),
    );
    let db = parse(&f, "linux-container-log");
    assert_eq!(
        scalar(
            &db,
            "SELECT group_concat(message) FROM linux_container_logs WHERE time_utc IS NULL"
        ),
        "early,late,?"
    );
    assert_eq!(
        scalar(&db, "SELECT undated||skipped FROM linux_log_recovery"),
        "31"
    );
}

#[test]
fn interleaved_oci_fragments_recover_without_changing_original_lines() {
    let t = tempfile::tempdir().unwrap();
    let f=put(t.path(),&format!("var/lib/containers/storage/overlay-containers/{}/userdata/ctr.log","5".repeat(64)),
        "2026-10-20T10:12:00Z stdout P one\n2026-10-20T10:12:01Z stderr P two\n2026-10-20T10:12:01Z stdout F  line\n2026-10-20T10:12:02Z stderr F !\n");
    let db = parse(&f, "linux-container-log");
    assert_eq!(scalar(&db,"SELECT group_concat(assembled_message) FROM linux_container_logs WHERE kind='podman_log'"),"one line,two!");
    assert_eq!(
        scalar(
            &db,
            "SELECT message||source_lines FROM linux_container_logs WHERE line=3"
        ),
        " line1, 3"
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT assembled||unmatched_parts FROM linux_log_recovery"
        ),
        "20"
    );
}

#[test]
fn fragment_join_stops_on_invalid_line_reverse_time_or_oversize() {
    let t = tempfile::tempdir().unwrap();
    let a = "2026-01-05T02:00:00Z";
    let b = "2026-01-05T02:00:02Z";
    let long = "L".repeat(550_000);
    let f=put(t.path(),"var/log/pods/qa_test_123/web/0.log",format!("{a} stdout P start\nbad\n{b} stdout F x\n{b} stderr P b\n{a} stderr F a\n{a} stdout P {long}\n{b} stdout F {long}\n{a} stderr P left\n"));
    let db = parse(&f, "linux-container-log");
    assert_eq!(
        scalar(
            &db,
            "SELECT assembled||unmatched_parts||skipped FROM linux_log_recovery"
        ),
        "041"
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT cast(count(*) as text) FROM linux_log_signature"
        ),
        "0"
    );
}

#[test]
fn journal_link_requires_structured_full_id_and_agreeing_short_id() {
    let t = tempfile::tempdir().unwrap();
    let id = "a".repeat(64);
    let mut v = json!({"__REALTIME_TIMESTAMP":"1770000000123456","CONTAINER_ID_FULL":id,"CONTAINER_NAME":"demo","CONTAINER_ID":"aaaaaaaaaaaa","_HOSTNAME":"host-a","MESSAGE":"PRIVATE_BODY"});
    let good = v.to_string();
    v["CONTAINER_ID"] = json!("bbbbbbbbbbbb");
    let f = put(
        t.path(),
        "var/log/journal.jsonl",
        format!("{good}\n{v}\n{{\"MESSAGE\":\"CONTAINER_ID_FULL={id}\"}}\n"),
    );
    let db = parse(&f, "linux-auth");
    assert_eq!(
        scalar(
            &db,
            "SELECT group_concat(container_id) FROM linux_journal_containers"
        ),
        id
    );
    assert_eq!(
        scalar(&db, "SELECT scope FROM linux_journal_containers"),
        t.path().canonicalize().unwrap().to_string_lossy()
    );
    assert!(
        !String::from_utf8_lossy(&fs::read(f.with_added_extension("db")).unwrap())
            .contains("PRIVATE_BODY")
    );
}

#[test]
fn docker_local_rejects_a_damaged_boundary_and_keeps_original_offsets() {
    let t = tempfile::tempdir().unwrap();
    // Independently encoded wire fields for stdout, 1 ns past epoch, and "job".
    let payload = b"\x0a\x06stdout\x10\x01\x1a\x03job";
    let len = (payload.len() as u32).to_be_bytes();
    let record = [len.as_slice(), payload, len.as_slice()].concat();
    let dir = format!("var/lib/docker/containers/{}/local-logs", "9".repeat(64));
    let path = format!("{dir}/container.log");
    let damaged = [
        record.as_slice(),
        record.as_slice(),
        &len,
        payload,
        b"\x00\x00\x00\x00",
    ]
    .concat();
    let db = parse(&put(t.path(), &path, damaged), "linux-container-log");
    assert_eq!(scalar(&db,"SELECT group_concat(expanded_offset) FROM linux_container_logs WHERE kind='docker_local_log' AND stream='stdout' AND message='job' AND original_time='1'"),"0,23");
    assert_eq!(
        scalar(&db, "SELECT cast(skipped AS text) FROM linux_log_recovery"),
        "1"
    );
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&record).unwrap();
    let db = parse(
        &put(t.path(), &format!("{path}.1.gz"), gz.finish().unwrap()),
        "linux-container-log",
    );
    assert_eq!(
        scalar(&db, "SELECT scope FROM linux_container_logs"),
        t.path().canonicalize().unwrap().to_string_lossy()
    );
    run(
        &put(t.path(), &format!("{path}.2"), b"\xff\xff\xff\xff"),
        "linux-container-log",
        false,
    );
}
