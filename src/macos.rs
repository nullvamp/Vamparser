//! Offline Apple property lists, local directory records and session evidence.
pub(crate) mod activity;
pub(crate) mod apps;
pub(crate) mod access;
pub(crate) mod network;
pub(crate) mod files;
mod sessions;
pub(crate) mod startup;
pub(crate) mod web;
use crate::output::staged_output;
use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use plist::{Dictionary, Value};
use rusqlite::{params, Connection};
use std::{
    fs::File,
    io::{Cursor, Read},
    path::Path,
};

const MAX_PLIST: u64 = 16 * 1024 * 1024;
const LOCAL_DB: &str = "var/db/dslocal/nodes/Default";

struct Source<'a> {
    db: &'a Connection,
    path: String,
    scope: String,
}

#[derive(Default)]
struct Record {
    kind: &'static str,
    summary: String,
    locator: String,
    time: Option<String>,
    original: Option<String>,
    host: Option<String>,
    account: Option<String>,
    uid: Option<i64>,
    gid: Option<i64>,
    uuid: Option<String>,
    full_name: Option<String>,
    home: Option<String>,
    shell: Option<String>,
    hidden: Option<bool>,
    group_name: Option<String>,
    member_uuid: Option<String>,
    product: Option<String>,
    version: Option<String>,
    build: Option<String>,
    computer_name: Option<String>,
    local_hostname: Option<String>,
    hostname: Option<String>,
    failure_count: Option<i64>,
    terminal: Option<String>,
    remote_host: Option<String>,
    pid: Option<u32>,
    session_id: Option<u32>,
    event_code: Option<u16>,
    status: Option<u8>,
    terminal_id: Option<u32>,
    effective_uid: Option<u32>,
    file_paths: Vec<String>,
    file_id: Option<String>,
}

impl Source<'_> {
    fn store(&self, r: &Record) -> Result<()> {
        self.db
            .prepare_cached(
                "INSERT INTO macos_records (
        scope,source_path,source_locator,kind,summary,time_utc,original_time,host,account,uid,gid,
        uuid,full_name,home,shell,hidden,group_name,member_uuid,product,version,build,
        computer_name,local_hostname,hostname,failure_count,terminal,remote_host,pid,session_id,
        event_code,status,terminal_id,effective_uid,file_path,other_file_path,file_id)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            )?
            .execute(params![
                self.scope,
                self.path,
                r.locator,
                r.kind,
                r.summary,
                r.time,
                r.original,
                r.host,
                r.account,
                r.uid,
                r.gid,
                r.uuid,
                r.full_name,
                r.home,
                r.shell,
                r.hidden,
                r.group_name,
                r.member_uuid,
                r.product,
                r.version,
                r.build,
                r.computer_name,
                r.local_hostname,
                r.hostname,
                r.failure_count,
                r.terminal,
                r.remote_host,
                r.pid,
                r.session_id,
                r.event_code,
                r.status,
                r.terminal_id,
                r.effective_uid,
                r.file_paths.first(),
                r.file_paths.get(1),
                r.file_id
            ])?;
        Ok(())
    }
}

pub(crate) fn collection(path: &Path, suffix: &str) -> Result<String> {
    let mut root = path;
    if !suffix.is_empty() && root.ends_with(suffix) {
        root = root
            .ancestors()
            .nth(Path::new(suffix).components().count())
            .context("Invalid capture path")?;
        if suffix.starts_with("var/") && root.ends_with("private") {
            root = root.parent().context("Missing capture root")?;
        }
        if root.ends_with("System/Volumes/Data") {
            root = root.ancestors().nth(3).context("Missing volume root")?;
        }
    }
    // Use normal display paths for the case graph, including UNC collections.
    let absolute = root.to_str().context("Cannot represent collection path")?;
    let scope = if let Some(unc) = absolute.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        absolute
            .strip_prefix(r"\\?\")
            .unwrap_or(absolute)
            .to_owned()
    };
    Ok(scope)
}

// Only subtract known suffixes. A loose file cannot identify a different captured root.
fn parse(
    input: &Path,
    output: &Path,
    suffix: &str,
    read: impl FnOnce(&Source, File) -> Result<()>,
) -> Result<usize> {
    let meta = input.symlink_metadata()?;
    ensure!(meta.is_file(), "Expected a collected regular file");
    let path = input.canonicalize()?;
    let scope = collection(&path, suffix)?;
    let file = File::open(&path)?;
    staged_output(output, |db| {
        db.execute_batch("CREATE TABLE macos_records(
            scope TEXT NOT NULL,source_path TEXT NOT NULL,source_locator TEXT NOT NULL,kind TEXT NOT NULL,
            summary TEXT NOT NULL,time_utc TEXT,original_time TEXT,host TEXT,account TEXT,uid INTEGER,gid INTEGER,
            uuid TEXT,full_name TEXT,home TEXT,shell TEXT,hidden INTEGER,group_name TEXT,member_uuid TEXT,
            product TEXT,version TEXT,build TEXT,computer_name TEXT,local_hostname TEXT,hostname TEXT,
            failure_count INTEGER,terminal TEXT,remote_host TEXT,pid INTEGER,session_id INTEGER,
            event_code INTEGER,status INTEGER,terminal_id INTEGER,effective_uid INTEGER,file_path TEXT,other_file_path TEXT,file_id TEXT);")?;
        let src = Source {
            db,
            path: input.display().to_string(),
            scope,
        };
        read(&src, file)?;
        Ok(db.query_row("SELECT count(*) FROM macos_records", [], |r| {
            r.get::<_, i64>(0)
        })? as usize)
    })
}

fn plist(file: File) -> Result<Dictionary> {
    let mut bytes = Vec::new();
    file.take(MAX_PLIST + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_PLIST,
        "Property list exceeds 16 MiB"
    );
    let Value::Dictionary(d) = Value::from_reader(Cursor::new(bytes))? else {
        bail!("Expected a property list dictionary")
    };
    Ok(d)
}
fn first<'a>(d: &'a Dictionary, key: &str) -> Option<&'a Value> {
    match d.get(key)? {
        Value::Array(a) => a.first(),
        v => Some(v),
    }
}
fn clean(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control)).then(|| s.to_owned())
}
fn text(d: &Dictionary, key: &str) -> Option<String> {
    clean(first(d, key)?.as_string()?)
}
fn number(d: &Dictionary, key: &str) -> Option<i64> {
    let v = first(d, key)?;
    v.as_signed_integer()
        .or_else(|| v.as_string()?.parse().ok())
}
fn name(input: &Path) -> Result<&str> {
    input
        .file_name()
        .and_then(|s| s.to_str())
        .context("Missing filename")
}
pub fn system(input: &Path, output: &Path) -> Result<usize> {
    let suffix = match name(input)? {
        "SystemVersion.plist" => "System/Library/CoreServices/SystemVersion.plist",
        "preferences.plist" => "Library/Preferences/SystemConfiguration/preferences.plist",
        "com.apple.loginwindow.plist" => "Library/Preferences/com.apple.loginwindow.plist",
        _ => bail!("Unknown macOS system file"),
    };
    parse(input, output, suffix, |src, file| {
        let d = plist(file)?;
        let mut r = Record::default();
        match name(input)? {
            "SystemVersion.plist" => {
                r.product = text(&d, "ProductName");
                ensure!(
                    matches!(
                        r.product.as_deref(),
                        Some("macOS" | "Mac OS X" | "Mac OS X Server" | "OS X")
                    ),
                    "Not a macOS product"
                );
                r.version = text(&d, "ProductVersion")
                    .context("Missing product version")
                    .map(Some)?;
                r.build = text(&d, "ProductBuildVersion");
                r.kind = "macos_version";
                r.locator = "ProductName, ProductVersion, ProductBuildVersion".into();
                r.summary = format!(
                    "{} {}{}",
                    r.product.as_deref().unwrap_or_default(),
                    r.version.as_deref().unwrap_or_default(),
                    r.build
                        .as_ref()
                        .map(|b| format!(" (build {b})"))
                        .unwrap_or_default()
                );
            }
            "preferences.plist" => {
                let sys = d
                    .get("System")
                    .and_then(Value::as_dictionary)
                    .context("No System dictionary")?;
                if let Some(names) = sys
                    .get("Network")
                    .and_then(|v| v.as_dictionary()?.get("HostNames")?.as_dictionary())
                {
                    r.local_hostname = text(names, "LocalHostName");
                    r.hostname = text(names, "HostName");
                }
                if let Some(system) = sys.get("System").and_then(Value::as_dictionary) {
                    r.hostname = text(system, "HostName").or(r.hostname);
                    r.computer_name = text(system, "ComputerName");
                }
                r.host = r
                    .hostname
                    .clone()
                    .or_else(|| r.local_hostname.clone())
                    .or_else(|| r.computer_name.clone());
                r.kind = "macos_host";
                r.locator =
                    "System.Network.HostNames, System.System.HostName, System.System.ComputerName"
                        .into();
                r.summary = format!(
                    "Mac host {}",
                    r.host.as_deref().context("No saved computer name")?
                );
            }
            _ => {
                for (key, kind) in [
                    ("LoginHook", "macos_login_hook"),
                    ("LogoutHook", "macos_logout_hook"),
                ] {
                    if let Some(path) = text(&d, key) {
                        src.store(&Record {
                            kind,
                            summary: format!("Configured {key}: {path}"),
                            locator: key.into(),
                            file_paths: vec![path],
                            ..Default::default()
                        })?;
                    }
                }
                for (key, kind, label) in [
                    (
                        "lastUserName",
                        "macos_last_user",
                        "Last user named by login window",
                    ),
                    (
                        "autoLoginUser",
                        "macos_auto_login",
                        "Automatic login configured for",
                    ),
                ] {
                    if let Some(user) = text(&d, key) {
                        src.store(&Record {
                            kind,
                            summary: format!("{label} {user}"),
                            account: Some(user),
                            locator: key.into(),
                            ..Default::default()
                        })?;
                    }
                }
                return Ok(());
            }
        }
        src.store(&r)
    })
}

fn policy_time(v: &Value) -> Option<(String, String)> {
    if let Some(date) = v.as_date() {
        let st: std::time::SystemTime = date.into();
        return Some((
            crate::time::forensic(Some(DateTime::<Utc>::from(st)))?,
            date.to_xml_format(),
        ));
    }
    let (s, n) = match v {
        Value::Real(n) => (n.to_string(), *n),
        Value::Integer(i) => (i.to_string(), i.as_signed()? as f64),
        Value::String(s) => (s.clone(), s.parse().ok()?),
        _ => return None,
    };
    if !(1.0..253402300800.0).contains(&n) {
        return None;
    }
    Some((
        crate::time::forensic(DateTime::from_timestamp_micros((n * 1e6).round() as i64))?,
        s,
    ))
}
fn uuid(s: &str) -> Option<String> {
    (s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        }))
    .then(|| s.to_ascii_uppercase())
}
pub fn accounts(input: &Path, output: &Path) -> Result<usize> {
    let dir = input
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let suffix = format!("{LOCAL_DB}/{dir}/{}", name(input)?);
    parse(input, output, &suffix, |src, file| {
        let d = plist(file)?;
        let account = text(&d, "name").context("Missing local directory name")?;
        let mut r = Record {
            locator: "name[0]".into(),
            gid: number(&d, "gid"),
            uuid: text(&d, "generateduid").and_then(|s| uuid(&s)),
            full_name: text(&d, "realname"),
            ..Default::default()
        };
        if dir == "groups" || (dir != "users" && !d.contains_key("uid") && d.contains_key("gid")) {
            r.kind = "macos_group";
            r.summary = format!("Local group {account}");
            r.group_name = Some(account.clone());
            src.store(&r)?;
            for key in ["users", "groupmembers"] {
                for (i, v) in d
                    .get(key)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .enumerate()
                {
                    let Some(s) = v.as_string().and_then(clean) else {
                        continue;
                    };
                    let mut member = Record {
                        kind: "macos_group_member",
                        group_name: r.group_name.clone(),
                        gid: r.gid,
                        locator: format!("{key}[{i}]"),
                        summary: format!("{account} lists {s}"),
                        ..Default::default()
                    };
                    if key == "users" {
                        member.account = Some(s)
                    } else if let Some(id) = uuid(&s) {
                        member.member_uuid = Some(id)
                    } else {
                        continue;
                    }
                    src.store(&member)?;
                }
            }
            return Ok(());
        }
        let uid = number(&d, "uid").context("Missing local user ID")?;
        r.uid = Some(uid);
        r.account = Some(account.clone());
        r.home = text(&d, "home");
        r.shell = text(&d, "shell");
        r.hidden = first(&d, "IsHidden")
            .and_then(Value::as_boolean)
            .or_else(|| match number(&d, "IsHidden") {
                Some(0) => Some(false),
                Some(1) => Some(true),
                _ => None,
            });
        r.kind = "macos_account";
        r.summary = format!("Local account {account} (UID {uid})");
        let policy_key = if d.contains_key("accountPolicyData") {
            "accountPolicyData"
        } else {
            "passwordpolicyoptions"
        };
        let policy = first(&d, policy_key).and_then(|p| match p {
            Value::Dictionary(_) => Some(p.clone()),
            Value::Data(b) => Value::from_reader(Cursor::new(b)).ok(),
            _ => None,
        });
        let policy = policy.as_ref().and_then(Value::as_dictionary);
        r.failure_count = policy.and_then(|p| number(p, "failedLoginCount"));
        src.store(&r)?;
        if let Some(p) = policy {
            for (key, kind, label) in [
                ("creationTime", "macos_account_created", "Account created"),
                (
                    "passwordLastSetTime",
                    "macos_password_changed",
                    "Password last set",
                ),
                (
                    "lastLoginTimestamp",
                    "macos_last_login",
                    "Last login in account policy",
                ),
                (
                    "failedLoginTimestamp",
                    "macos_failed_login",
                    "Last failed login in account policy",
                ),
            ] {
                if let Some((time, original)) = first(p, key).and_then(policy_time) {
                    src.store(&Record {
                        kind,
                        summary: format!("{label} for {account}"),
                        time: Some(time),
                        original: Some(original),
                        locator: format!("{policy_key}[0].{key}"),
                        uid: r.uid,
                        account: r.account.clone(),
                        ..Default::default()
                    })?;
                }
            }
        } else if d.contains_key(policy_key) {
            eprintln!("Skipped unreadable account policy. Kept local account.")
        }
        Ok(())
    })
}

pub fn logins(input: &Path, output: &Path) -> Result<usize> {
    let file = name(input)?;
    let suffix = if file == "utmpx" {
        "var/run/utmpx".into()
    } else {
        format!("var/audit/{file}")
    };
    parse(input, output, &suffix, sessions::read)
}
