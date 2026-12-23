//! Package manager logs. An action in a transaction is not proof it completed.
use super::*;

#[derive(Default)]
struct Change {
    line: u64,
    stamp: String,
    action: String,
    name: String,
    arch: Option<String>,
    old: Option<String>,
    new: Option<String>,
    state: &'static str,
    transaction: Option<u64>,
    account: Option<String>,
    automatic: bool,
}

fn package(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+._-@".contains(&b))
}
fn version(s: &str) -> Option<String> {
    (!s.is_empty() && s != "<none>" && s.len() <= 512 && !s.chars().any(char::is_whitespace))
        .then(|| s.to_string())
}
fn local_time(s: &str) -> bool {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").is_ok()
}
fn debian(s: &str) -> Option<(String, Option<String>)> {
    let (name, arch) = s.split_once(':').map_or((s, None), |(k, v)| (k, Some(v)));
    (package(name) && arch.is_none_or(package)).then(|| (name.into(), arch.map(String::from)))
}

fn dpkg(n: u64, s: &str) -> Option<Change> {
    let mut words = s.split_whitespace();
    let stamp = format!("{} {}", words.next()?, words.next()?);
    if !local_time(&stamp) {
        return None;
    }
    let verb = words.next()?;
    let mut c = Change {
        line: n,
        stamp,
        state: "recorded",
        ..Change::default()
    };
    if verb == "status" {
        let status = words.next()?;
        if !matches!(status, "installed" | "not-installed" | "config-files") {
            return None;
        }
        (c.name, c.arch) = debian(words.next()?)?;
        c.action = "status".into();
        c.state = match status {
            "installed" => "installed",
            "config-files" => "config-files",
            _ => "not-installed",
        };
        c.new = version(words.next()?);
    } else {
        if !matches!(
            verb,
            "install" | "upgrade" | "remove" | "purge" | "configure" | "disappear"
        ) {
            return None;
        }
        (c.name, c.arch) = debian(words.next()?)?;
        c.action = verb.into();
        c.old = version(words.next()?);
        c.new = version(words.next()?);
    }
    Some(c)
}

fn pacman(n: u64, s: &str) -> Option<Change> {
    let (stamp, rest) = s.strip_prefix('[')?.split_once("] [ALPM] ")?;
    if offset_time(stamp).is_none()
        && NaiveDateTime::parse_from_str(stamp, "%Y-%m-%d %H:%M").is_err()
    {
        return None;
    }
    let (verb, rest) = rest.split_once(' ')?;
    let (name, versions) = rest.strip_suffix(')')?.split_once(" (")?;
    if !package(name) {
        return None;
    }
    let action = match verb {
        "installed" => "install",
        "removed" => "remove",
        "upgraded" => "upgrade",
        "downgraded" => "downgrade",
        "reinstalled" => "reinstall",
        _ => return None,
    };
    let (old, new) = match action {
        "upgrade" | "downgrade" => {
            let (a, b) = versions.split_once(" -> ")?;
            (Some(version(a)?), Some(version(b)?))
        }
        "remove" => (Some(version(versions)?), None),
        _ => (None, Some(version(versions)?)),
    };
    Some(Change {
        line: n,
        stamp: stamp.into(),
        name: name.into(),
        old,
        new,
        action: action.into(),
        state: "recorded",
        ..Change::default()
    })
}

static RPM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"^(\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d)\s+(?:SUBDEBUG\s+)?([A-Za-z]+):\s+(\S+)\s*$"
).unwrap()
});

fn rpm(n: u64, s: &str) -> Option<Change> {
    let m = RPM.captures(s)?;
    let stamp = &m[1];
    if !valid_log_time(stamp) {
        return None;
    }
    let action = match &m[2] {
        "Installed" | "Install" => "install",
        "Updated" | "Upgrade" => "upgrade",
        "Upgraded" => "replaced",
        "Removed" | "Erased" | "Erase" => "remove",
        "Downgrade" => "downgrade",
        "Downgraded" => "replaced",
        "Reinstalled" | "Reinstall" => "reinstall",
        "Obsoleted" => "replaced",
        _ => return None,
    };
    let spec = &m[3];
    let (epoch, spec) = spec
        .split_once(':')
        .filter(|(epoch, _)| epoch.parse::<u32>().is_ok())
        .map_or((String::new(), spec), |(e, s)| (format!("{e}:"), s));
    let (nv, arch) = spec.rsplit_once('.')?;
    let mut parts = nv.rsplitn(3, '-');
    let release = parts.next()?;
    let v = parts.next()?;
    let name = parts.next()?;
    if !package(name) || !package(arch) || v.is_empty() || release.is_empty() {
        return None;
    }
    let v = Some(version(&format!("{epoch}{v}-{release}"))?);
    let (old, new) = if matches!(action, "remove" | "replaced") {
        (v, None)
    } else {
        (None, v)
    };
    Some(Change {
        line: n,
        stamp: stamp.into(),
        action: action.into(),
        name: name.into(),
        arch: Some(arch.into()),
        old,
        new,
        state: "recorded",
        ..Change::default()
    })
}

#[derive(Default)]
struct Apt {
    start: u64,
    stamp: String,
    account: Option<String>,
    failed: bool,
}

fn apt(
    tx: &Connection,
    s: &mut Apt,
    n: u64,
    line: &str,
    write: &mut impl FnMut(Change) -> Result<()>,
) -> Result<bool> {
    let Some((key, value)) = line.split_once(':') else {
        return Ok(false);
    };
    let value = value.trim();
    if key == "Start-Date" {
        *s = Apt::default();
        if !local_time(value) {
            return Ok(false);
        }
        s.start = n;
        s.stamp = value.into();
        return Ok(true);
    }
    if s.start == 0 {
        return Ok(false);
    }
    match key {
        "Requested-By" => {
            s.account = value
                .split_whitespace()
                .next()
                .filter(|v| valid_name(v))
                .map(String::from)
        }
        "Error" => {
            s.failed = true;
            tx.execute(
                "UPDATE linux_packages SET state='error' WHERE transaction_line=?1",
                [s.start],
            )?;
        }
        "Commandline" | "Comment" => {}
        "End-Date" => {
            let valid = local_time(value);
            let state = if s.failed {
                "error"
            } else if valid {
                "ended"
            } else {
                "incomplete"
            };
            tx.execute(
                "UPDATE linux_packages SET state=?1,end_time=?2 WHERE transaction_line=?3",
                params![state, valid.then_some(value), s.start],
            )?;
            *s = Apt::default();
            return Ok(valid);
        }
        "Install" | "Remove" | "Upgrade" | "Downgrade" | "Purge" | "Reinstall" => {
            let mut clean = true;
            // Commas also separate old and new versions inside parentheses.
            for item in value.split_inclusive("),") {
                let Some((pkg, vs)) = item
                    .trim()
                    .trim_end_matches(',')
                    .strip_suffix(')')
                    .and_then(|entry| entry.split_once(" ("))
                else {
                    clean = false;
                    continue;
                };
                let Some((name, arch)) = debian(pkg) else {
                    clean = false;
                    continue;
                };
                let mut vs = vs.split(',').map(str::trim);
                let first = vs.next().and_then(version);
                let second = vs.next();
                if first.is_none()
                    || vs.next().is_some()
                    || (matches!(key, "Upgrade" | "Downgrade")
                        && (second.and_then(version).is_none() || second == Some("automatic")))
                    || (!matches!(key, "Upgrade" | "Downgrade")
                        && second.is_some_and(|v| v != "automatic"))
                {
                    clean = false;
                    continue;
                }
                let (old, new) = match key {
                    "Upgrade" | "Downgrade" => (first, second.and_then(version)),
                    "Remove" | "Purge" => (first, None),
                    _ => (None, first),
                };
                if old.is_none() && new.is_none() {
                    clean = false;
                    continue;
                }
                write(Change {
                    line: n,
                    stamp: s.stamp.clone(),
                    action: key.to_ascii_lowercase(),
                    name,
                    arch,
                    old,
                    new,
                    state: if s.failed { "error" } else { "incomplete" },
                    transaction: Some(s.start),
                    account: s.account.clone(),
                    automatic: second == Some("automatic"),
                })?;
            }
            return Ok(clean);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

pub fn packages(input: &Path, output: &Path, ctx: &context::ContextData) -> Result<usize> {
    let name = input_name(input);
    let manager = [
        ("dpkg.log", "dpkg"),
        ("history.log", "apt"),
        ("dnf.rpm.log", "dnf"),
        ("yum.log", "yum"),
        ("pacman.log", "pacman"),
    ]
    .into_iter()
    .find(|(prefix, _)| name.starts_with(prefix))
    .context("Unsupported package log name")?
    .1;
    staged_output(output, |tx| {
        tx.execute_batch("CREATE TABLE linux_packages(
        source_path TEXT NOT NULL,line INTEGER,manager TEXT,original_time TEXT,time_utc TEXT,
        action TEXT,package TEXT,architecture TEXT,old_version TEXT,new_version TEXT,state TEXT,
        transaction_line INTEGER,account TEXT,automatic INTEGER,end_time TEXT,time_basis TEXT);
        CREATE INDEX package_tx ON linux_packages(transaction_line) WHERE transaction_line IS NOT NULL;")?;
        let path = input.to_string_lossy();
        let mut count = 0;
        {
            let mut stmt = tx
                .prepare("INSERT INTO linux_packages VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,?)")?;
            let mut write = |c: Change| -> Result<()> {
                let (time, basis) = ctx.local(&c.stamp);
                stmt.execute(params![
                    path,
                    c.line,
                    manager,
                    c.stamp,
                    time,
                    c.action,
                    c.name,
                    c.arch,
                    c.old,
                    c.new,
                    c.state,
                    c.transaction,
                    c.account,
                    c.automatic,
                    basis
                ])?;
                count += 1;
                Ok(())
            };
            let mut state = Apt::default();
            read_lines(input, |n, line| {
                let change = match manager {
                    "apt" => return apt(tx, &mut state, n, line, &mut write),
                    "dpkg" => dpkg(n, line),
                    "pacman" => pacman(n, line),
                    _ => rpm(n, line),
                };
                if let Some(change) = change {
                    write(change)?;
                    return Ok(true);
                }
                Ok(false)
            })?;
        }
        Ok(count)
    })
}
