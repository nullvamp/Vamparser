//! Offline configuration and history, no runtime state or command execution.
use super::*;

#[derive(Default)]
pub(crate) struct Observation {
    pub(crate) start: u64,
    pub(crate) end: u64,
    kind: &'static str,
    account: Option<String>,
    shell: Option<&'static str>,
    pub(crate) epoch: Option<i64>,
    pub(crate) duration: Option<u64>,
    schedule: Option<String>,
    unit: Option<String>,
    directive: Option<String>,
    target: Option<String>,
    pub(crate) program: Option<String>,
    pub(crate) command: Option<String>,
    scope: &'static str,
    pub(crate) complete: bool,
}

fn parse(
    input: &Path,
    output: &Path,
    read: impl FnOnce(&mut dyn FnMut(Observation) -> Result<()>) -> Result<()>,
) -> Result<usize> {
    let mut db = output_db(output)?;
    let tx = db.transaction()?;
    tx.execute_batch("CREATE TABLE linux_activity(
        source_path TEXT NOT NULL,line_start INTEGER PRIMARY KEY,line_end INTEGER,kind TEXT NOT NULL,
        account TEXT,shell TEXT,epoch_seconds INTEGER,time_utc TEXT,duration_seconds INTEGER,
        schedule TEXT,unit_name TEXT,directive TEXT,target_unit TEXT,program TEXT,command TEXT,
        scope TEXT NOT NULL,complete INTEGER NOT NULL
    )")?;
    let mut insert =
        tx.prepare("INSERT INTO linux_activity VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
    let path = input.to_string_lossy();
    let mut count = 0;
    read(&mut |r| {
        let utc = r
            .epoch
            .filter(|t| *t > 0)
            .and_then(|t| DateTime::from_timestamp(t, 0))
            .filter(|d| d.timestamp() < 253402300800);
        insert.execute(params![
            path,
            r.start,
            r.end,
            r.kind,
            r.account,
            r.shell,
            r.epoch,
            crate::time::forensic(utc),
            r.duration,
            r.schedule,
            r.unit,
            r.directive,
            r.target,
            r.program,
            r.command,
            r.scope,
            r.complete
        ])?;
        count += 1;
        Ok(())
    })?;
    drop(insert);
    tx.commit()?;
    Ok(count)
}

fn leaf(file: &Path) -> &str {
    file.file_name().and_then(|n| n.to_str()).unwrap_or("")
}
pub(super) fn owner(path: &Path) -> Option<String> {
    let folder = path.parent()?;
    let name = leaf(folder);
    if name == "root" {
        Some("root".into())
    } else if leaf(folder.parent()?) == "home" && valid_name(name) {
        Some(name.to_owned())
    } else {
        None
    }
}

// Only expose a literal first word to search and reports. The full input
// remains available through local source inspection.
pub(crate) fn program(text: &str, systemd: bool) -> Option<String> {
    let mut text = text.trim_start();
    if systemd {
        text = text.trim_start_matches(['-', '+', '!', ':', '@', '|']);
    } else {
        while let Some((key, rest)) = text.split_once('=') {
            if key.is_empty()
                || !key.bytes().enumerate().all(|(i, c)| {
                    c == b'_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit())
                })
            {
                break;
            }
            let end = rest.find(char::is_whitespace)?;
            let value = &rest[..end];
            if value.contains(['"', '\'', '\\']) {
                return None;
            }
            text = rest[end..].trim_start();
        }
    }
    let token = if let Some(quote @ ('\'' | '"')) = text.chars().next() {
        let (word, rest) = text[1..].split_once(quote)?;
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            return None;
        }
        word
    } else {
        text.split(|c: char| c.is_whitespace() || ";|&<>".contains(c))
            .next()?
    };
    if token.is_empty()
        || token.len() > 4096
        || !token
            .chars()
            .all(|c| c.is_alphanumeric() || "/_.+-@ ".contains(c))
    {
        return None;
    }
    Some(token.to_owned())
}

static ZSH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^: ([0-9]+):([0-9]+);(.*)$").unwrap());
fn odd_slash(s: &str) -> bool {
    s.bytes().rev().take_while(|c| *c == b'\\').count() % 2 == 1
}
fn emit_history(
    epoch: Option<i64>,
    duration: Option<u64>,
    shell: &'static str,
    profile: &Option<String>,
    pending: &mut Option<(u64, u64, String)>,
    save: &mut dyn FnMut(Observation) -> Result<()>,
) -> Result<()> {
    if let Some((start, end, command)) = pending.take() {
        if !command.trim().is_empty() && !command.trim_start().starts_with('#') {
            save(Observation {
                start,
                end,
                kind: "saved_command",
                account: profile.clone(),
                shell: Some(shell),
                epoch,
                duration,
                scope: "history",
                complete: !odd_slash(&command),
                program: program(&command, false),
                command: Some(command),
                ..Default::default()
            })?;
        }
    }
    Ok(())
}

pub fn history(input: &Path, output: &Path) -> Result<usize> {
    let name = leaf(input).strip_suffix(".gz").unwrap_or(leaf(input));
    let shell = match name {
        ".bash_history" | "bash_history" => "bash",
        ".zsh_history" | "zsh_history" | "zhistory" | ".zhistory" => "zsh",
        _ => bail!("Expected a Bash or Zsh history file"),
    };
    parse(input, output, |save| {
        read_history(input, shell, owner(input), save)
    })
}

pub(crate) fn read_history(
    input: &Path,
    shell: &'static str,
    profile: Option<String>,
    save: &mut dyn FnMut(Observation) -> Result<()>,
) -> Result<()> {
    let (mut epoch, mut duration, mut pending) = (None, None, None::<(u64, u64, String)>);
    let mut marked = false;
    lines(input, true, |n, line| {
        if shell == "bash" {
            if let Some(raw) = line
                .strip_prefix('#')
                .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            {
                emit_history(epoch, duration, shell, &profile, &mut pending, save)?;
                marked = true;
                epoch = raw.parse::<i64>().ok();
                return Ok(epoch.is_some());
            }
        }
        if let Some((_, end, command)) = pending.as_mut() {
            if marked || odd_slash(command) {
                ensure!(
                    command.len() + line.len() < MAX_LINE as usize,
                    "History entry exceeds 1 MiB at line {n}"
                );
                command.push('\n');
                command.push_str(line);
                *end = n;
                return Ok(true);
            }
        }
        if pending.is_some() {
            emit_history(epoch, duration, shell, &profile, &mut pending, save)?;
            epoch = None;
            duration = None;
        }
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            return Ok(true);
        }
        let mut text = line;
        if shell == "zsh" {
            if let Some(m) = ZSH.captures(line) {
                epoch = m[1].parse::<i64>().ok();
                duration = m[2].parse::<u64>().ok().filter(|v| *v <= i64::MAX as u64);
                text = m.get(3).unwrap().as_str();
            }
        }
        pending = Some((n, n, text.to_owned()));
        Ok(true)
    })?;
    emit_history(epoch, duration, shell, &profile, &mut pending, save)
}

fn cron_owner(input: &Path) -> Option<String> {
    let dir = input.parent()?;
    (dir.ends_with("var/spool/cron")
        || dir.ends_with("var/spool/cron/crontabs")
        || dir.ends_with("var/cron/tabs"))
    .then(|| leaf(input).to_owned())
}
fn cron_field(raw: &str, index: usize) -> bool {
    let (lo, hi) = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)][index];
    let val = |s: &str| -> Option<u32> {
        if s.bytes().all(|c| c.is_ascii_digit()) {
            return s.parse().ok().filter(|v| (lo..=hi).contains(v));
        }
        let names = match index {
            3 => "jan feb mar apr may jun jul aug sep oct nov dec",
            4 => "sun mon tue wed thu fri sat",
            _ => return None,
        };
        names
            .split_whitespace()
            .position(|v| s.eq_ignore_ascii_case(v))
            .map(|v| v as u32 + lo)
    };
    raw.split(',').all(|part| {
        let base = match part.split_once('/') {
            Some((base, step))
                if (base == "*" || base.contains('-'))
                    && step.parse::<u32>().is_ok_and(|s| s > 0) =>
            {
                base
            }
            Some(_) => return false,
            None => part,
        };
        base == "*"
            || match base.split_once('-') {
                Some((a, b)) => val(a).zip(val(b)).is_some_and(|(a, b)| a <= b),
                None => val(base).is_some(),
            }
    })
}

fn take_word<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let (word, tail) = rest.split_at(rest.find(char::is_whitespace)?);
    *rest = tail.trim_start();
    Some(word)
}
fn cron_line(mut text: &str, user: Option<&str>, n: u64) -> Option<Observation> {
    text = text.trim_start();
    let first = take_word(&mut text)?;
    let schedule = if first.starts_with('@') {
        if !matches!(
            first,
            "@reboot"
                | "@yearly"
                | "@annually"
                | "@monthly"
                | "@weekly"
                | "@daily"
                | "@midnight"
                | "@hourly"
        ) {
            return None;
        }
        first.to_owned()
    } else {
        let mut fields = vec![first];
        for _ in 1..5 {
            fields.push(take_word(&mut text)?)
        }
        if !fields.iter().enumerate().all(|(i, s)| cron_field(s, i)) {
            return None;
        }
        fields.join(" ")
    };
    let account = if let Some(u) = user {
        u
    } else {
        take_word(&mut text)?
    };
    if !valid_name(account) {
        return None;
    }
    // An unescaped percent starts cron's input data, even inside quotes.
    let end = text
        .match_indices('%')
        .find(|(i, _)| !odd_slash(&text[..*i]))
        .map_or(text.len(), |(i, _)| i);
    let command = text[..end].trim_end();
    if command.is_empty() {
        return None;
    }
    Some(Observation {
        start: n,
        end: n,
        kind: "cron_entry",
        scope: if user.is_some() { "user" } else { "system" },
        account: Some(account.into()),
        schedule: Some(schedule),
        program: program(command, false),
        command: Some(command.into()),
        complete: true,
        ..Default::default()
    })
}

pub fn cron(input: &Path, output: &Path, user: Option<&str>) -> Result<usize> {
    let owner = cron_owner(input);
    let user = user.or(owner.as_deref());
    ensure!(user.is_none_or(valid_name), "Invalid cron account name");
    parse(input, output, |save| {
        read_lines(input, |n, line| {
            if line.split_once('=').is_some_and(|(k, _)| {
                !k.trim().is_empty()
                    && k.trim()
                        .bytes()
                        .all(|b| b == b'_' || b.is_ascii_alphanumeric())
            }) {
                return Ok(true);
            }
            let Some(row) = cron_line(line, user, n) else {
                return Ok(false);
            };
            save(row)?;
            Ok(true)
        })?;
        Ok(())
    })
}

fn unit_name(input: &Path) -> Option<(&str, bool)> {
    let name = leaf(input);
    let (name, dropin) = if name.ends_with(".conf") {
        (leaf(input.parent()?).strip_suffix(".d")?, true)
    } else {
        (name, false)
    };
    (name.ends_with(".service") || name.ends_with(".timer")).then_some((name, dropin))
}
fn unit_scope(input: &Path) -> &'static str {
    for dir in input.ancestors().skip(1) {
        if dir.ends_with("systemd/user") {
            return "user";
        }
        if dir.ends_with("systemd/system") {
            return "system";
        }
    }
    "unknown"
}
pub fn unit(input: &Path, output: &Path) -> Result<usize> {
    let (name, dropin) =
        unit_name(input).context("Expected .service, .timer or unit-specific .conf")?;
    let scope = unit_scope(input);
    let timer = name.ends_with(".timer");
    let default_target = if dropin {
        None
    } else {
        name.strip_suffix(".timer").map(|n| format!("{n}.service"))
    };
    ensure!(
        input.metadata()?.len() <= 8 * 1024 * 1024,
        "Unit file exceeds 8 MiB"
    );
    parse(input, output, |save| {
        let mut section = String::new();
        let mut account = None;
        let mut target = default_target.clone();
        let mut rows = Vec::<Observation>::new();
        let mut pending = String::new();
        let mut start = 0;
        read_lines(input, |n, text| {
            if text.starts_with(';') {
                return Ok(true);
            }
            if pending.is_empty() {
                start = n
            }
            if odd_slash(text) {
                pending.push_str(&text[..text.len() - 1]);
                pending.push(' ');
                ensure!(
                    pending.len() <= MAX_LINE as usize,
                    "Unit directive exceeds 1 MiB"
                );
                return Ok(true);
            }
            pending.push_str(text);
            ensure!(
                pending.len() <= MAX_LINE as usize,
                "Unit directive exceeds 1 MiB"
            );
            let line = std::mem::take(&mut pending);
            if let Some(s) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                section = s.to_owned();
                return Ok(true);
            }
            let Some((key, value)) = line.split_once('=') else {
                return Ok(false);
            };
            let key = key.trim();
            let value = value.trim();
            if timer && section == "Timer" {
                if key == "Unit" {
                    target = if value.is_empty() {
                        default_target.clone()
                    } else {
                        Some(value.into())
                    };
                    return Ok(true);
                }
                if !matches!(
                    key,
                    "OnCalendar"
                        | "OnBootSec"
                        | "OnStartupSec"
                        | "OnUnitActiveSec"
                        | "OnUnitInactiveSec"
                        | "OnActiveSec"
                ) {
                    return Ok(true);
                }
                // Empty timer assignments reset both monotonic and calendar lists.
                if value.is_empty() {
                    rows.clear();
                    return Ok(true);
                }
            } else if !timer && section == "Service" {
                if key == "User" {
                    account = (!value.is_empty() && valid_name(value)).then(|| value.to_owned());
                    return Ok(true);
                }
                if !matches!(
                    key,
                    "ExecStart"
                        | "ExecStartPre"
                        | "ExecStartPost"
                        | "ExecCondition"
                        | "ExecReload"
                        | "ExecStop"
                        | "ExecStopPost"
                ) {
                    return Ok(true);
                }
                if value.is_empty() {
                    rows.retain(|r| r.directive.as_deref() != Some(key));
                    return Ok(true);
                }
            } else {
                return Ok(true);
            }
            let kind = match (timer, dropin) {
                (true, true) => "timer_override",
                (true, false) => "timer_definition",
                (false, true) => "service_override",
                (false, false) => "service_definition",
            };
            ensure!(rows.len() < 50000, "Too many directives in a single unit");
            rows.push(Observation {
                start,
                end: n,
                kind,
                scope,
                unit: Some(name.into()),
                directive: Some(key.into()),
                command: (!timer).then(|| value.to_owned()),
                program: (!timer).then(|| program(value, true)).flatten(),
                schedule: timer.then(|| value.into()),
                complete: true,
                ..Default::default()
            });
            Ok(true)
        })?;
        if !pending.is_empty() {
            eprintln!("Incomplete unit directive starting at line {start} skipped")
        }
        for mut row in rows {
            row.account = account.clone();
            row.target = target.clone();
            save(row)?;
        }
        Ok(())
    })
}
