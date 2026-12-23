//! Extracted Terminal and remote access artifacts. Never invoke the shell,
//! open key material referenced by a setting, or expand an Include directive.
use super::{collection, name};
use crate::{linux, output::staged_output, time::forensic};
use anyhow::{bail, ensure, Context, Result};
use chrono::DateTime;
use regex::Regex;
use rusqlite::{params, Connection};
use std::{net::IpAddr, path::Path, sync::LazyLock};

#[derive(Default)]
struct Item {
    kind: &'static str,
    label: &'static str,
    account: Option<String>,
    target: Option<String>,
    peer: Option<String>,
    port: Option<u16>,
    method: Option<String>,
    fingerprint: Option<String>,
    program: Option<String>,
    setting: Option<String>,
    session: Option<String>,
    stamp: Option<String>,
    raw: Option<String>,
    duration: Option<u64>,
    shell: Option<&'static str>,
    command: Option<String>,
    tty: Option<String>,
    activity: Option<i64>,
}
fn schema(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE macos_access(
        scope TEXT,source_path TEXT,source_locator TEXT,kind TEXT,summary TEXT,
        time_utc TEXT,original_time TEXT,account TEXT,target_user TEXT,peer TEXT,port INTEGER,
        method TEXT,fingerprint TEXT,program TEXT,setting TEXT,session TEXT,duration_seconds INTEGER,
        shell TEXT,command TEXT,terminal TEXT,activity_row INTEGER UNIQUE);")?;
    Ok(())
}
struct Source<'a> {
    db: &'a Connection,
    scope: String,
    path: String,
    account: Option<String>,
}
impl Source<'_> {
    fn save(&self, loc: &str, r: Item) -> Result<()> {
        let mut summary = r.label.to_owned();
        for value in [
            &r.account,
            &r.peer,
            &r.method,
            &r.program,
            &r.target,
            &r.setting,
            &r.fingerprint,
        ]
        .into_iter()
        .flatten()
        {
            summary.push_str(" - ");
            summary.push_str(value);
        }
        self.db
            .prepare_cached(
                "INSERT INTO macos_access VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            )?
            .execute(params![
                self.scope,
                self.path,
                loc,
                r.kind,
                summary,
                r.stamp,
                r.raw,
                r.account,
                r.target,
                r.peer,
                r.port,
                r.method,
                r.fingerprint,
                r.program,
                r.setting,
                r.session,
                r.duration,
                r.shell,
                r.command,
                r.tty,
                r.activity
            ])?;
        Ok(())
    }
}
fn context(path: &Path) -> Result<(String, Option<String>)> {
    let parent = path.parent().context("Expected a file")?;
    let home = if [".ssh", ".bash_sessions", ".zsh_sessions"]
        .iter()
        .any(|d| parent.ends_with(d))
    {
        parent.parent().context("Missing home folder")?
    } else {
        parent
    };
    if home.parent().is_some_and(|d| d.ends_with("Users")) {
        let account = name(home)?;
        return Ok((
            collection(home, &format!("Users/{account}"))?,
            Some(account.into()),
        ));
    }
    if home.ends_with("var/root") {
        return Ok((collection(home, "var/root")?, Some("root".into())));
    }
    for suffix in [
        "private/etc/ssh/sshd_config.d",
        "private/etc/ssh",
        "private/etc/sudoers.d",
        "private/etc",
        "var/log",
    ] {
        if parent.ends_with(suffix) {
            return Ok((collection(parent, suffix)?, None));
        }
    }
    Ok((collection(path, "")?, None))
}
fn epoch(seconds: i64) -> Option<String> {
    forensic(DateTime::from_timestamp(seconds, 0).filter(|_| (1..253402300800).contains(&seconds)))
}
fn session_name(file: &str) -> Option<&str> {
    let (stem, ext) = file.rsplit_once('.')?;
    (matches!(ext, "session" | "history" | "historynew")
        && !stem.is_empty()
        && stem.len() <= 128
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)))
    .then_some(stem)
}
fn history(src: &Source, path: &Path, shell: &'static str, session: Option<&str>) -> Result<()> {
    let file = name(path)?;
    if file.ends_with(".session") {
        static DATE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r#"^echo ['"]?Restored session:\s*['"]?\$\(/bin/date -r ([0-9]{1,12})\)['"]?\s*$"#,
            )
            .unwrap()
        });
        linux::lines(path, true, |n, line| {
            if let Some(c) = DATE.captures(line.trim()) {
                let sec = c[1].parse()?;
                src.save(
                    &format!("Line {n}"),
                    Item {
                        kind: "macos_access_session",
                        label: "Terminal session restore marker",
                        session: session.map(str::to_owned),
                        stamp: epoch(sec),
                        raw: Some(c[1].into()),
                        account: src.account.clone(),
                        shell: Some(shell),
                        ..Default::default()
                    },
                )?;
            }
            Ok(true)
        })?;
        return Ok(());
    }
    let label = if file.ends_with(".history") {
        "Terminal history snapshot"
    } else if session.is_some() {
        "Terminal session history"
    } else {
        "Saved command"
    };
    linux::activity::read_history(path, shell, None, &mut |r| {
        let loc = if r.start == r.end {
            format!("Line {}", r.start)
        } else {
            format!("Lines {}-{}", r.start, r.end)
        };
        let mut target = None;
        if r.complete && matches!(r.program.as_deref(), Some("sudo" | "/usr/bin/sudo")) {
            // A literal path is suitable for comparison. Do not interpret options,
            // aliases, expansions or command sequences.
            if let Some(cmd) = r
                .command
                .as_deref()
                .and_then(|c| c.split_whitespace().nth(1))
                .filter(|s| {
                    s.starts_with('/') && linux::activity::program(s, false).as_deref() == Some(*s)
                })
            {
                target = Some(cmd.to_string());
            }
        }
        src.save(
            &loc,
            Item {
                kind: "macos_access_history",
                label,
                account: src.account.clone(),
                shell: Some(shell),
                stamp: r.epoch.and_then(epoch),
                raw: r.epoch.map(|v| v.to_string()),
                duration: r.duration,
                program: r.program,
                session: session.map(str::to_owned),
                setting: if r.complete {
                    target
                } else {
                    Some("Incomplete entry".into())
                },
                command: r.command,
                ..Default::default()
            },
        )
    })
}

fn field(s: &str) -> Option<String> {
    let v = s.trim();
    (!v.is_empty()
        && v.len() <= 256
        && !v.contains(['<', '>', '\0', '\n', '\r'])
        && v != "-"
        && v != "(null)")
        .then(|| v.into())
}

fn known_hosts(src: &Source, path: &Path, n: u64, line: &str) -> Result<bool> {
    let mut parts = line.split_whitespace();
    let Some(first) = parts.next() else {
        return Ok(false);
    };
    let (hosts, marker) = if matches!(first, "@revoked" | "@cert-authority") {
        (parts.next().unwrap_or_default(), Some(first.to_string()))
    } else {
        (first, None)
    };
    let Some(ty) = parts.next() else {
        return Ok(false);
    };
    let Some(key) = parts.next() else {
        return Ok(false);
    };
    let Some(a) = linux::access::authorized(path, &format!("{ty} {key}")) else {
        return Ok(false);
    };
    if hosts.len() > 4096 || hosts.split(',').count() > 64 {
        return Ok(false);
    }
    for host in hosts.split(',') {
        let mut port = None;
        let host = if host.starts_with("|1|") {
            "Hashed host"
        } else if let Some((h, p)) = host.strip_prefix('[').and_then(|h| h.split_once("]:")) {
            port = p.parse::<u16>().ok().filter(|p| *p != 0);
            if port.is_none() {
                continue;
            }
            h
        } else {
            host
        };
        let Some(peer) = field(host) else { continue };
        src.save(
            &format!("Line {n}"),
            Item {
                kind: "macos_access_host",
                label: "SSH known host",
                account: src.account.clone(),
                peer: Some(peer),
                method: a.key_type.clone(),
                fingerprint: a.fingerprint.clone(),
                port,
                setting: marker.clone(),
                ..Default::default()
            },
        )?;
    }
    Ok(true)
}
fn config(src: &Source, path: &Path, ty: &str) -> Result<()> {
    let mut conditional = false;
    linux::lines(path, false, |n, line| {
        let loc = format!("Line {n}");
        let mut r = Item {
            account: src.account.clone(),
            ..Default::default()
        };
        match ty {
            "keys" => {
                let Some(a) = linux::access::authorized(path, line) else {
                    return Ok(false);
                };
                r.kind = "macos_access_key";
                r.label = "SSH authorized key";
                r.method = a.key_type;
                r.fingerprint = a.fingerprint;
                r.setting = a.options;
            }
            "hosts" => return known_hosts(src, path, n, line),
            "sudo" => {
                let Some(list) = linux::access::sudo(line) else {
                    return Ok(false);
                };
                for a in list {
                    src.save(
                        &loc,
                        Item {
                            kind: "macos_access_grant",
                            label: "Sudo policy entry",
                            account: a.account,
                            target: a.target,
                            program: a.program,
                            setting: a.tag.map(str::to_owned),
                            peer: a.scope,
                            ..Default::default()
                        },
                    )?
                }
                return Ok(true);
            }
            "sshd" => {
                let Some((key, value)) = line.split_once(|c: char| c == '=' || c.is_whitespace())
                else {
                    return Ok(false);
                };
                let key = key.to_ascii_lowercase();
                if key == "match" {
                    conditional = true;
                    return Ok(true);
                }
                if !matches!(
                    key.as_str(),
                    "permitrootlogin"
                        | "passwordauthentication"
                        | "pubkeyauthentication"
                        | "kbdinteractiveauthentication"
                        | "allowusers"
                        | "allowgroups"
                        | "denyusers"
                        | "denygroups"
                        | "port"
                        | "authenticationmethods"
                        | "authorizedkeysfile"
                        | "include"
                ) {
                    return Ok(true);
                }
                let Some(v) = field(
                    value
                        .split('#')
                        .next()
                        .unwrap_or_default()
                        .trim_start_matches([' ', '=', '\t']),
                ) else {
                    return Ok(false);
                };
                r.kind = "macos_access_sshd";
                r.label = if conditional {
                    "Conditional SSH server setting"
                } else {
                    "SSH server setting"
                };
                r.setting = Some(format!("{key} {v}"));
            }
            _ => {
                let Some(a) = linux::access::startup(path, line) else {
                    return Ok(true);
                };
                r.kind = "macos_access_startup";
                r.label = if a.kind == "startup_source" {
                    "Shell startup include"
                } else {
                    "Shell startup command"
                };
                r.program = a.program;
            }
        }
        src.save(&loc, r)?;
        Ok(true)
    })?;
    Ok(())
}

fn authentication(process: &str, message: &str) -> Option<Item> {
    static SCREEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^Authentication:\s*(SUCCEEDED|FAILED)\s*::\s*User Name:\s*(.*?)\s*::\s*Viewer Address:\s*(\S+?)(?:\s+::|$)").unwrap()
    });
    static KEY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?:^|\s)(SHA256:[A-Za-z0-9+/]{43})(?:\s|$)").unwrap());
    let msg = message.trim();
    if process == "screensharingd" {
        let c = SCREEN.captures(msg)?;
        let (kind, label) = if &c[1] == "SUCCEEDED" {
            (
                "macos_access_screen_ok",
                "Screen Sharing authentication succeeded",
            )
        } else {
            (
                "macos_access_screen_failed",
                "Screen Sharing authentication failed",
            )
        };
        return Some(Item {
            kind,
            label,
            account: field(&c[2]),
            peer: c[3].parse::<IpAddr>().ok().map(|a| a.to_string()),
            ..Default::default()
        });
    }
    let entry = linux::access_message(process, msg)?;
    let (kind, label) = match entry.kind {
        "ssh_accepted" => ("macos_access_ssh_ok", "SSH authentication succeeded"),
        "ssh_failed" => ("macos_access_ssh_failed", "SSH authentication failed"),
        "sudo_command" => ("macos_access_sudo", "Sudo accepted a command"),
        "sudo_denied" => ("macos_access_denied", "Sudo denied a command"),
        _ => return None,
    };
    let fp = if entry.method.as_deref() == Some("publickey") {
        KEY.captures(msg).map(|c| c[1].to_owned())
    } else {
        None
    };
    let tty = if process == "sudo" {
        msg.split_once(" : ")?
            .1
            .split(" ; ")
            .find_map(|s| field(s.trim().strip_prefix("TTY=")?))
    } else {
        None
    };
    Some(Item {
        kind,
        label,
        account: field(&entry.account),
        target: entry.target.as_deref().and_then(field),
        method: entry.method,
        peer: entry.address,
        port: entry.port,
        fingerprint: fp,
        tty,
        setting: entry.invalid_user.then(|| "Invalid user".into()),
        program: entry.program.as_deref().and_then(field),
        ..Default::default()
    })
}

fn system_log(src: &Source, path: &Path) -> Result<()> {
    static LOG: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^([A-Za-z]{3} +\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ (sshd(?:-session|-auth)?|sudo|screensharingd)(?:\[\d+\])?:\s*(.*)$").unwrap()
    });
    linux::lines(path, true, |n, line| {
        if let Some(c) = LOG.captures(line) {
            if let Some(mut r) = authentication(&c[2], &c[3]) {
                r.raw = Some(c[1].to_string());
                r.stamp = forensic(DateTime::parse_from_rfc3339(&c[1]).ok().map(|t| t.to_utc()));
                src.save(&format!("Line {n}"), r)?;
            }
        }
        Ok(true)
    })?;
    Ok(())
}

pub(super) fn unified(db: &Connection) -> Result<()> {
    schema(db)?;
    // One observation per original message. Unresolved arguments cannot
    // supply identities. Keep the effective daemon UID separate from the user.
    let mut q=db.prepare("SELECT rowid,scope,source_path,source_locator,time_utc,original_time,process,message
       FROM macos_activity WHERE kind='macos_unified_log' AND unresolved=0 AND length(message)<=65536
       AND (process LIKE '%sshd' OR process LIKE '%sshd-session' OR process LIKE '%sshd-auth' OR process LIKE '%sudo' OR process LIKE '%screensharingd')")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let process = row.get_ref(6)?.as_str()?;
        let message = row.get_ref(7)?.as_str()?;
        let Some(mut item) = authentication(process.rsplit('/').next().unwrap_or(""), message)
        else {
            continue;
        };
        item.activity = Some(row.get(0)?);
        item.stamp = row.get(4)?;
        item.raw = row.get(5)?;
        Source {
            db,
            scope: row.get(1)?,
            path: row.get(2)?,
            account: None,
        }
        .save(row.get_ref(3)?.as_str()?, item)?;
    }
    Ok(())
}
pub fn parse(input: &Path, output: &Path) -> Result<usize> {
    ensure!(
        input.symlink_metadata()?.is_file(),
        "Expected an extracted regular file"
    );
    let path = input.canonicalize()?;
    let (scope, account) = context(&path)?;
    let dir = path.parent().context("Expected a file")?;
    let file = name(&path)?;
    staged_output(output, |db| {
        schema(db)?;
        let src = Source {
            db,
            scope,
            path: collection(&path, "")?,
            account,
        };
        match file {
            ".bash_history" | "bash_history" => history(&src, &path, "bash", None)?,
            ".sh_history" => history(&src, &path, "sh", None)?,
            ".zsh_history" | "zsh_history" | ".zhistory" | "zhistory" => {
                history(&src, &path, "zsh", None)?
            }
            "authorized_keys" | "authorized_keys2" => config(&src, &path, "keys")?,
            "known_hosts" | "known_hosts.old" => config(&src, &path, "hosts")?,
            "sshd_config" => config(&src, &path, "sshd")?,
            "sudoers" => config(&src, &path, "sudo")?,
            ".zshenv" | ".zprofile" | ".zshrc" | ".zlogin" | ".zlogout" | ".profile"
            | ".bash_profile" | ".bash_login" | ".bash_logout" | ".bashrc" | "zprofile"
            | "zshenv" | "zshrc" | "zlogin" | "profile" | "bashrc" => {
                config(&src, &path, "startup")?
            }
            _ if dir.ends_with(".zsh_sessions") || dir.ends_with(".bash_sessions") => {
                let id = session_name(file).context("Unexpected Terminal session file")?;
                history(
                    &src,
                    &path,
                    if dir.ends_with(".zsh_sessions") {
                        "zsh"
                    } else {
                        "bash"
                    },
                    Some(id),
                )?
            }
            _ if dir.ends_with("etc/ssh/sshd_config.d") && file.ends_with(".conf") => {
                config(&src, &path, "sshd")?
            }
            _ if dir.ends_with("etc/sudoers.d") && !file.contains('.') && !file.ends_with('~') => {
                config(&src, &path, "sudo")?
            }
            _ if file == "system.log" || file.starts_with("system.log.") => {
                system_log(&src, &path)?
            }
            _ => bail!("Unsupported Mac access file"),
        }
        Ok(db.query_row("SELECT count(*) FROM macos_access", [], |r| r.get(0))?)
    })
}
