use rusqlite::Connection;
use std::{fs, process::Command};

fn fixture(name: &str, cmd: &str, data: &str) -> (tempfile::TempDir, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join(name);
    fs::create_dir_all(input.parent().unwrap()).unwrap();
    fs::write(&input, data).unwrap();
    let output = dir.path().join("case.db");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_vamparser"))
            .args(["--json", cmd])
            .arg(&input)
            .arg("-o")
            .arg(&output)
            .output()
            .unwrap()
    };
    let result = run();
    assert!(
        result.status.success(),
        "{:?}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!run().status.success());
    assert_eq!(fs::read_to_string(input).unwrap(), data);
    (dir, Connection::open(output).unwrap())
}
fn count(db: &Connection, predicate: &str) -> usize {
    db.query_row(
        &format!("SELECT count(*) FROM linux_activity WHERE {predicate}"),
        [],
        |row| row.get(0),
    )
    .unwrap()
}

#[test]
fn bash_keeps_timestamp_boundaries_and_line_numbers() {
    let (_d, db) = fixture(
        "home/mira/.bash_history",
        "linux-history",
        "pwd\n#1735689600\nprintf hello\nprintf world\n#1735689660\nls /etc\n#1735689670\ncat \\\n",
    );
    assert_eq!(count(&db, "account='mira'"), 4);
    assert_eq!(count(&db, "program='pwd' AND time_utc IS NULL"), 1);
    assert_eq!(count(&db,"line_start=3 AND line_end=4 AND time_utc='2025-01-01 00:00:00.000000 UTC' AND command LIKE '%world'"),1);
    assert_eq!(count(&db, "complete=0"), 1);
}
#[test]
fn zsh_preserves_elapsed_time_without_reusing_it() {
    let (_d, db) = fixture(
        "root/.zsh_history",
        "linux-history",
        ": 1735689600:14;printf text\\\ncontinued\nls\n: 0:0;pwd\n",
    );
    assert_eq!(
        count(
            &db,
            "shell='zsh' AND account='root' AND duration_seconds=14 AND line_end=2"
        ),
        1
    );
    assert_eq!(count(&db, "time_utc IS NULL"), 2);
    assert_eq!(count(&db, "program='ls' AND duration_seconds IS NULL"), 1);
}
#[test]
fn system_and_spooled_entries_keep_distinct_accounts() {
    let (_d, db) = fixture(
        "etc/cron.d/maint",
        "linux-cron",
        r"# comment
SHELL=/bin/sh
MAILTO = admin
*/10 5 * JAN-MAY MON-FRI maintenance /bin/date +\%F%INPUT
@reboot root /tmp/demo --dry-run
61 * * * * root /bin/date
*/0 * * * * root /bin/date
@invalid root /bin/date
",
    );
    assert_eq!(count(&db, "1"), 2);
    assert_eq!(
        count(
            &db,
            r"account='maintenance' AND program='/bin/date' AND command='/bin/date +\%F'"
        ),
        1
    );
    assert_eq!(count(&db, "account='root' AND schedule='@reboot'"), 1);
    let (_d, db) = fixture(
        "var/spool/cron/crontabs/lee",
        "linux-cron",
        "@hourly /bin/date -u\n",
    );
    assert_eq!(
        count(
            &db,
            "account='lee' AND scope='user' AND program='/bin/date'"
        ),
        1
    );
}
#[test]
fn unit_directives_respect_sections_continuations_and_resets() {
    let (_d, db) = fixture(
        "etc/systemd/system/a.service",
        "linux-unit",
        r"[Unit]
ExecStart=/tmp/wrong-section
[Service]
ExecStart=/tmp/reset
ExecStart=
ExecStart=-/usr/bin/printf \
# continued
  hello
User=demo
Environment=UNRELATED=omitted
",
    );
    assert_eq!(count(&db, "1"), 1);
    assert_eq!(count(&db,"scope='system' AND program='/usr/bin/printf' AND account='demo' AND line_start=6 AND line_end=8 AND command LIKE '%hello'"),1);
    let (_d, db) = fixture(
        "home/ada/.config/systemd/user/a.service.d/extra.conf",
        "linux-unit",
        "[Service]\nExecStart=\nExecStart=/usr/bin/date\n",
    );
    assert_eq!(count(&db,"unit_name='a.service' AND kind='service_override' AND scope='user' AND account IS NULL"),1);
}
#[test]
fn timer_targets_are_explicit_or_derived_without_fake_times() {
    for (suffix, target) in [
        ("", "sync.service"),
        ("Unit=demo.service\n", "demo.service"),
    ] {
        let (_d,db)=fixture("etc/systemd/system/sync.timer","linux-unit",&format!("[Timer]\nOnCalendar=weekly\nOnBootSec=\nOnBootSec=10min\nOnCalendar=daily\n{suffix}"));
        assert_eq!(count(&db, "1"), 2);
        assert_eq!(
            count(
                &db,
                &format!("target_unit='{target}' AND time_utc IS NULL AND schedule<>'weekly'")
            ),
            2
        );
    }
}
