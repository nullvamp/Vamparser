//! Offline Linux evidence. Never evaluate shell syntax from a collection.
pub(crate) mod access;
pub(crate) mod activity;
mod containers;
mod persistence;
mod processes;
pub use containers::{container, container_log};
pub use persistence::persistence;
mod sessions;
pub use access::access;
pub use processes::processes;
pub use sessions::sessions;
mod audit;
pub mod context;
mod files;
mod journal;
mod network;
mod packages;
pub use activity::{cron, history, unit};
use anyhow::{bail, ensure, Context, Result};
pub use audit::audit;
use chrono::{DateTime, NaiveDateTime, Utc};
pub use files::files;
use flate2::read::MultiGzDecoder;
pub use journal::journal;
pub use network::network;
pub use packages::packages;
use regex::Regex;
use rusqlite::{params, Connection};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, Read},
    net::IpAddr,
    path::Path,
    sync::LazyLock,
};

const MAX_LINE: u64 = 1024 * 1024;
const MAX_EXPANDED: u64 = 4 * 1024 * 1024 * 1024;

// Only convert an explicit offset. The analysis PC's local time zone is unrelated.
fn offset_time(stamp: &str) -> Option<String> {
    let date = DateTime::parse_from_rfc3339(stamp)
        .or_else(|_| DateTime::parse_from_str(stamp, "%Y-%m-%dT%H:%M:%S%.f%z"))
        .ok()?;
    crate::time::forensic(Some(date.with_timezone(&Utc)))
}

fn input_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase()
}

fn valid_log_time(s: &str) -> bool {
    // Use a leap year only to validate month/day. Never assign it to the event.
    if s.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        offset_time(s).is_some()
    } else {
        NaiveDateTime::parse_from_str(&format!("2000 {s}"), "%Y %b %e %H:%M:%S").is_ok()
    }
}

fn read_lines(path: &Path, process: impl FnMut(u64, &str) -> Result<bool>) -> Result<usize> {
    lines(path, false, process)
}

pub(crate) fn lines(
    path: &Path,
    preserve: bool,
    process: impl FnMut(u64, &str) -> Result<bool>,
) -> Result<usize> {
    Ok(counted_lines(path, preserve, process)?.0)
}

fn counted_lines(
    path: &Path,
    preserve: bool,
    mut process: impl FnMut(u64, &str) -> Result<bool>,
) -> Result<(usize, usize)> {
    let mut file = BufReader::new(File::open(path)?);
    let gzip = file.fill_buf()?.starts_with(&[0x1f, 0x8b]);
    ensure!(
        gzip || path
            .extension()
            .is_none_or(|s| !s.eq_ignore_ascii_case("gz")),
        "Invalid gzip header"
    );
    let stream: Box<dyn Read> = if gzip {
        Box::new(MultiGzDecoder::new(file))
    } else {
        Box::new(file)
    };
    let mut input = BufReader::with_capacity(128 * 1024, stream);
    let (mut n, mut kept, mut invalid, mut expanded) = (0, 0, 0, 0u64);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let len = input
            .by_ref()
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut buf)? as u64;
        if len == 0 {
            break;
        }
        n += 1;
        expanded += len;
        ensure!(
            expanded <= MAX_EXPANDED,
            "Linux input exceeds 4 GiB after decompression"
        );
        ensure!(len <= MAX_LINE, "Linux input line {n} exceeds 1 MiB");
        let Ok(line) = std::str::from_utf8(&buf) else {
            invalid += 1;
            continue;
        };
        let line = line
            .trim_start_matches('\u{feff}')
            .trim_end_matches(['\r', '\n']);
        let line = if preserve { line } else { line.trim() };
        if !preserve && (line.is_empty() || line.starts_with('#')) {
            continue;
        }
        if line.contains('\0') {
            invalid += 1;
            continue;
        }
        if process(n, line)? {
            kept += 1
        } else {
            invalid += 1
        }
    }
    if invalid > 0 {
        eprintln!("{invalid} lines skipped (unrelated, malformed or unsupported)")
    }
    Ok((kept, invalid))
}

use crate::output::staged_output;

fn output_db(path: &Path) -> Result<Connection> {
    File::create_new(path).context("Choose a new output database")?;
    Ok(Connection::open(path)?)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == ':' || c == '/')
}
fn hostname(name: &str) -> bool {
    valid_name(name)
        && name != "-"
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

pub fn system(input: &Path, output: &Path) -> Result<usize> {
    let name = input
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    ensure!(
        matches!(
            name.as_str(),
            "passwd" | "group" | "hostname" | "os-release"
        ),
        "Expected os-release, hostname, passwd or group"
    );
    ensure!(
        input.metadata()?.len() <= 64 * 1024 * 1024,
        "Linux system file exceeds 64 MiB"
    );
    let mut db = output_db(output)?;
    let tx = db.transaction()?;
    tx.execute_batch("CREATE TABLE linux_system(
        source_path TEXT NOT NULL,line INTEGER PRIMARY KEY,kind TEXT NOT NULL,account TEXT,uid INTEGER,gid INTEGER,
        home TEXT,shell TEXT,group_name TEXT,members TEXT,hostname TEXT,distribution_id TEXT,distribution TEXT,version TEXT
    );")?;
    let path = input.to_string_lossy();
    let mut fields = BTreeMap::new();
    let mut hosts = 0;
    let count = read_lines(input, |line, text| {
        match name.as_str() {
            "passwd" => {
                let p = text.split(':').collect::<Vec<_>>();
                if p.len() != 7 || !valid_name(p[0]) {
                    return Ok(false);
                }
                let (Ok(uid), Ok(gid)) = (p[2].parse::<u32>(), p[3].parse::<u32>()) else {
                    return Ok(false);
                };
                // Deliberately omit password and free-form personal details.
                tx.prepare_cached(
                    "INSERT INTO linux_system(source_path,line,kind,account,uid,gid,home,shell)
                    VALUES(?,?,'local_account',?,?,?,?,?)",
                )?
                .execute(params![path, line, p[0], uid, gid, p[5], p[6]])?;
            }
            "group" => {
                let p = text.split(':').collect::<Vec<_>>();
                if p.len() != 4 || !valid_name(p[0]) {
                    return Ok(false);
                }
                let Ok(gid) = p[2].parse::<u32>() else {
                    return Ok(false);
                };
                let members = p[3]
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>();
                if members.iter().any(|m| !valid_name(m)) {
                    return Ok(false);
                }
                tx.prepare_cached(
                    "INSERT INTO linux_system(source_path,line,kind,group_name,gid,members)
                    VALUES(?,?,'local_group',?,?,?)",
                )?
                .execute(params![
                    path,
                    line,
                    p[0],
                    gid,
                    serde_json::to_string(&members)?
                ])?;
            }
            "hostname" => {
                if !hostname(text) {
                    return Ok(false);
                }
                hosts += 1;
                ensure!(hosts == 1, "Ambiguous hostname file");
                tx.execute("INSERT INTO linux_system(source_path,line,kind,hostname) VALUES(?,?,'host_name',?)",params![path,line,text])?;
            }
            _ => {
                let Some((key, raw)) = text.split_once('=') else {
                    return Ok(false);
                };
                if matches!(key, "ID" | "NAME" | "PRETTY_NAME" | "VERSION_ID") {
                    let value = raw.trim();
                    let value = ['"', '\'']
                        .into_iter()
                        .find_map(|q| value.strip_prefix(q)?.strip_suffix(q))
                        .unwrap_or(value);
                    if !value.is_empty() && value.len() <= 1024 {
                        fields.insert(key.to_owned(), (line, value.to_owned()));
                    }
                }
            }
        }
        Ok(true)
    })?;
    let count = if name == "os-release" {
        let Some((line, id)) = fields.get("ID") else {
            bail!("Missing distribution ID")
        };
        ensure!(
            id.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c)),
            "Invalid distribution ID"
        );
        let get = |key: &str| fields.get(key).map(|(_, v)| v.as_str());
        tx.execute(
            "INSERT INTO linux_system(source_path,line,kind,distribution_id,distribution,version)
            VALUES(?,?,'os_release',?,?,?)",
            params![
                path,
                line,
                id,
                get("PRETTY_NAME").or_else(|| get("NAME")).unwrap_or(id),
                get("VERSION_ID")
            ],
        )?
    } else {
        count
    };
    ensure!(count > 0, "No valid records in {name}");
    tx.commit()?;
    Ok(count)
}

#[derive(Default, Debug)]
pub(crate) struct Entry {
    stamp: Option<String>,
    utc: Option<String>,
    host: Option<String>,
    pub(crate) process: String,
    pid: Option<u32>,
    pub(crate) kind: &'static str,
    pub(crate) account: String,
    pub(crate) method: Option<String>,
    pub(crate) address: Option<String>,
    pub(crate) port: Option<u16>,
    pub(crate) invalid_user: bool,
    pub(crate) target: Option<String>,
    pub(crate) program: Option<String>,
    format: &'static str,
}

// Traditional syslog does not specify the year or UTC offset. Keep it local.
static SYSLOG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"^(?:<\d{1,3}>)?(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+(?P<host>\S+)\s+(?P<app>sshd(?:-session|-auth)?|sudo)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.+)$"
).unwrap()
});
static SSH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"^(Accepted|Failed)\s+([a-zA-Z0-9_./@-]+)\s+for\s+(invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+([0-9]+)(?:\s|$)"
).unwrap()
});

pub(crate) fn access_message(process: &str, msg: &str) -> Option<Entry> {
    message(Entry { process: process.into(), ..Default::default() }, msg)
}

fn message(mut e: Entry, msg: &str) -> Option<Entry> {
    match e.process.as_str() {
        "sshd" | "sshd-session" | "sshd-auth" => {
            let m = SSH.captures(msg.trim())?;
            e.invalid_user = m.get(3).is_some();
            e.kind = match (&m[1], e.invalid_user) {
                ("Accepted", false) => "ssh_accepted",
                ("Failed", _) => "ssh_failed",
                _ => return None,
            };
            e.account = m[4].to_owned();
            e.method = Some(m[2].to_owned());
            e.address = Some(m[5].parse::<IpAddr>().ok()?.to_string());
            e.port = Some(m[6].parse::<u16>().ok().filter(|p| *p != 0)?);
        }
        "sudo" => {
            let (actor, details) = msg.trim().split_once(" : ")?;
            e.account = actor.trim().to_owned();
            let (meta, command) = details.split_once(" ; COMMAND=")?;
            let mut parts = meta.split(" ; ").map(str::trim);
            let first = parts.next()?;
            e.kind = if first.starts_with("TTY=") || first.starts_with("PWD=") {
                "sudo_command"
            } else if first.contains("NOT in sudoers")
                || first.contains("not allowed")
                || first.contains("incorrect password")
                || first.contains("authentication failure")
            {
                "sudo_denied"
            } else {
                return None;
            };
            let target = parts.find_map(|p| p.strip_prefix("USER="))?;
            if !valid_name(target) {
                return None;
            }
            e.target = Some(target.to_owned());
            // Keep only the executable token. Arguments often contain secrets.
            e.program = Some(command.split_ascii_whitespace().next()?.to_owned());
        }
        _ => return None,
    }
    valid_name(&e.account).then_some(e)
}

fn parse_auth(line: &str) -> Option<Entry> {
    if line.starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(line).ok()?;
        let us = v["__REALTIME_TIMESTAMP"].as_str()?.parse::<i64>().ok()?;
        let dt = DateTime::from_timestamp_micros(us)?;
        let app = v["_COMM"]
            .as_str()
            .or_else(|| v["SYSLOG_IDENTIFIER"].as_str())?;
        let e = Entry {
            stamp: Some(us.to_string()),
            utc: crate::time::forensic(Some(dt)),
            host: v["_HOSTNAME"]
                .as_str()
                .filter(|s| hostname(s))
                .map(str::to_owned),
            process: app.to_owned(),
            pid: v["_PID"].as_str().and_then(|s| s.parse().ok()),
            format: "journal JSON",
            ..Entry::default()
        };
        return message(e, v["MESSAGE"].as_str()?);
    }
    let m = SYSLOG.captures(line)?;
    let stamp = &m["stamp"];
    let utc = if stamp.as_bytes()[0].is_ascii_digit() {
        let dt = DateTime::parse_from_rfc3339(stamp).ok()?;
        if stamp.ends_with("-00:00") {
            None
        } else {
            crate::time::forensic(Some(dt.with_timezone(&Utc)))
        }
    } else {
        // Check month, day and time against a leap year without assigning one.
        NaiveDateTime::parse_from_str(&format!("2000 {stamp}"), "%Y %b %e %T").ok()?;
        None
    };
    let e = Entry {
        stamp: Some(stamp.to_owned()),
        utc,
        host: hostname(&m["host"]).then(|| m["host"].to_owned()),
        process: m["app"].to_owned(),
        pid: m.name("pid").and_then(|p| p.as_str().parse().ok()),
        format: "syslog",
        ..Entry::default()
    };
    message(e, &m["msg"])
}

pub fn auth(input: &Path, output: &Path, ctx: &context::ContextData) -> Result<usize> {
    let mut db = output_db(output)?;
    let tx = db.transaction()?;
    tx.execute_batch("CREATE TABLE linux_auth(source_path TEXT NOT NULL,line INTEGER PRIMARY KEY,format TEXT,
        original_time TEXT,time_utc TEXT,host TEXT,process TEXT,pid INTEGER,kind TEXT,account TEXT,
        method TEXT,remote_ip TEXT,remote_port INTEGER,invalid_user INTEGER,target_account TEXT,program TEXT,time_basis TEXT)")?;
    containers::create_journal_index(&tx)?;
    let input_path = input.canonicalize()?;
    let path = input.to_string_lossy();
    let mut insert =
        tx.prepare("INSERT INTO linux_auth VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
    let count = read_lines(input, |line, text| {
        if text.starts_with('{') && text.contains("CONTAINER_ID_FULL") {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
                if let Some(identity) = containers::JournalIdentity::from_fields(|key| {
                    v.get(key).and_then(serde_json::Value::as_str)
                }) {
                    identity.save(
                        &tx,
                        &input_path,
                        line,
                        v["__REALTIME_TIMESTAMP"].as_str(),
                        v["_HOSTNAME"].as_str(),
                    )?;
                    return Ok(true);
                }
                if v.get("CONTAINER_ID_FULL").is_some() {
                    return Ok(false);
                }
            }
        }
        let Some(e) = parse_auth(text) else {
            return Ok(false);
        };
        let (time, basis) = ctx.auth(&e);
        insert.execute(params![
            path,
            line,
            e.format,
            e.stamp,
            time,
            e.host,
            e.process,
            e.pid,
            e.kind,
            e.account,
            e.method,
            e.address,
            e.port,
            e.invalid_user,
            e.target,
            e.program,
            basis
        ])?;
        Ok(true)
    })?;
    drop(insert);
    tx.execute_batch("CREATE INDEX auth_kind ON linux_auth(kind,host,account,remote_ip,time_utc)")?;
    tx.commit()?;
    Ok(count)
}
