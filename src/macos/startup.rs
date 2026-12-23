//! Offline macOS launchd, session items and Background Task Management settings.
mod archive;
pub(super) use archive::roots as archive_roots;
use super::{clean, collection, name, number, text, uuid, MAX_PLIST};
use anyhow::{bail, ensure, Context, Result};
use plist::{Dictionary, Value};
use rusqlite::{params, Connection};
use std::{
    fs::File,
    io::{Cursor, Read},
    path::Path,
};

#[derive(Default)]
struct Item {
    kind: &'static str,
    locator: String,
    label: Option<String>,
    program: Option<String>,
    arguments: Vec<String>,
    triggers: Vec<String>,
    disabled: Option<bool>,
    uid: Option<u32>,
    member_uuid: Option<String>,
    configuration: Option<String>,
    working_directory: Option<String>,
    run_as: Option<String>,
    hidden: Option<bool>,
    disposition: Option<i64>,
    allowed: Option<bool>,
    item_type: Option<i64>,
    team: Option<String>,
    developer: Option<String>,
    identifier: Option<String>,
    flags: Option<i64>,
    container: Option<String>,
    recorded_url: Option<String>,
}
fn location(file: &Path) -> Result<(String, Option<String>, Option<String>)> {
    let path = collection(file, "")?.replace('\\', "/");
    // Strip only a recognized whole suffix, including the user's home if present.
    let mut suffix = String::new();
    let mut account = None;
    for base in [
        "var/db/com.apple.backgroundtaskmanagement/",
        "var/db/com.apple.xpc.launchd/",
        "Library/Application Support/com.apple.backgroundtaskmanagementagent/",
        "Library/LaunchAgents/",
        "Library/LaunchDaemons/",
        "Library/Preferences/",
    ] {
        let tail = format!("{base}{}", name(file)?);
        let Some(start) = path.strip_suffix(&tail).and_then(|s| s.strip_suffix('/')) else {
            continue;
        };
        suffix = tail;
        if base.starts_with("Library/") {
            if let Some((parent, who)) = start.rsplit_once('/') {
                if parent.ends_with("/Users") && !who.is_empty() {
                    suffix = format!("Users/{who}/{suffix}");
                    account = clean(who);
                } else if start.ends_with("/var/root") {
                    suffix = format!("var/root/{suffix}");
                    account = Some("root".into());
                } else if start.ends_with("/System") {
                    suffix = format!("System/{suffix}");
                }
            }
        }
        break;
    }
    let config = (!suffix.is_empty()).then(|| format!("/{suffix}"));
    Ok((collection(file, &suffix)?, account, config))
}
fn flag(d: &Dictionary, k: &str) -> Option<bool> {
    let v = d.get(k)?;
    v.as_boolean().or_else(|| match v.as_signed_integer()? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    })
}
fn arguments(d: &Dictionary, k: &str) -> Result<Vec<String>> {
    let Some(args) = d.get(k) else {
        return Ok(vec![]);
    };
    args.as_array()
        .context("Expected an argument list")?
        .iter()
        .map(|v| v.as_string().map(str::to_owned).context("Invalid argument"))
        .collect()
}
fn launch(file: &Path, d: &Dictionary) -> Result<Item> {
    let parent = file.parent().context("Missing parent")?;
    let kind = if parent.ends_with("LaunchDaemons") {
        "macos_launch_daemon"
    } else if parent.ends_with("LaunchAgents") {
        "macos_launch_agent"
    } else {
        "macos_launch_job"
    };
    let args = arguments(d, "ProgramArguments")?;
    let program = text(d, "Program")
        .or_else(|| text(d, "BundleProgram"))
        .or_else(|| clean(args.first()?));
    ensure!(program.is_some(), "No launch target");
    let mut triggers = Vec::new();
    if flag(d, "RunAtLoad") == Some(true) {
        triggers.push("Run at load".into())
    }
    if flag(d, "KeepAlive") == Some(true) {
        triggers.push("Keep alive".into())
    }
    if let Some(conditions) = d.get("KeepAlive").and_then(Value::as_dictionary) {
        triggers.push(format!(
            "Conditional keep alive ({})",
            conditions.keys().cloned().collect::<Vec<_>>().join(", ")
        ))
    }
    if let Some(s) = number(d, "StartInterval").filter(|n| *n > 0) {
        triggers.push(format!("Every {s} seconds"))
    }
    for (k, description) in [
        ("StartCalendarInterval", "Calendar schedule"),
        ("WatchPaths", "Path change"),
        ("QueueDirectories", "Directory contents"),
        ("MachServices", "Mach service"),
        ("Sockets", "Socket request"),
        ("LaunchEvents", "Launch event"),
    ] {
        if d.contains_key(k) {
            triggers.push(description.into())
        }
    }
    if triggers.is_empty() {
        triggers.push("No automatic trigger specified".into())
    }
    Ok(Item {
        kind,
        locator: "Label, Program, ProgramArguments, launch conditions".into(),
        label: Some(text(d, "Label").context("Missing job label")?),
        program,
        arguments: args,
        triggers,
        disabled: flag(d, "Disabled"),
        run_as: text(d, "UserName"),
        working_directory: text(d, "WorkingDirectory"),
        ..Item::default()
    })
}
fn override_uid(filename: &str) -> Option<Option<u32>> {
    if filename == "disabled.plist" {
        Some(None)
    } else {
        Some(Some(
            filename
                .strip_prefix("disabled.")?
                .strip_suffix(".plist")?
                .parse()
                .ok()?,
        ))
    }
}
pub(super) fn local_path(v: &Value) -> Option<String> {
    if let Some(bytes) = v.as_data() {
        return archive::alias(bytes);
    }
    if let Some(d) = v.as_dictionary() {
        return ["NS.relative", "data", "NS.data", "path"]
            .iter()
            .find_map(|k| local_path(d.get(k)?));
    }
    let s = v.as_string()?;
    if s.starts_with('/') {
        return clean(s);
    }
    let raw = s.strip_prefix("file://")?;
    let raw = raw
        .strip_prefix("localhost/")
        .or_else(|| raw.strip_prefix('/'))?;
    let mut bytes = vec![b'/'];
    let mut chars = raw.bytes();
    while let Some(b) = chars.next() {
        bytes.push(if b == b'%' {
            let hi = (chars.next()? as char).to_digit(16)?;
            let lo = (chars.next()? as char).to_digit(16)?;
            (hi * 16 + lo) as u8
        } else {
            b
        })
    }
    clean(std::str::from_utf8(&bytes).ok()?)
}
fn login(d: &Dictionary) -> Result<Vec<Item>> {
    let mut rows = vec![];
    for (k, kind, trigger) in [
        ("LoginHook", "macos_login_hook", "Login"),
        ("LogoutHook", "macos_logout_hook", "Logout"),
    ] {
        if let Some(program) = text(d, k) {
            rows.push(Item {
                kind,
                locator: k.into(),
                program: Some(program),
                triggers: vec![trigger.into()],
                ..Item::default()
            })
        }
    }
    if let Some(items) = d
        .get("SessionItems")
        .and_then(Value::as_dictionary)
        .and_then(|d| d.get("CustomListItems"))
        .and_then(Value::as_array)
    {
        for (i, entry) in items.iter().enumerate() {
            let Some(item) = entry.as_dictionary() else {
                eprintln!("Invalid login item {i}");
                continue;
            };
            let program = ["Path", "URL", "Alias", "Bookmark"]
                .iter()
                .find_map(|k| local_path(item.get(k)?));
            if program.is_none() {
                eprintln!("Login item {i}: unresolved target")
            }
            rows.push(Item {
                kind: "macos_login_item",
                locator: format!("SessionItems.CustomListItems[{i}]"),
                label: text(item, "Name"),
                program,
                triggers: vec!["Login".into()],
                hidden: flag(item, "Hide"),
                ..Item::default()
            });
        }
    }
    Ok(rows)
}
// A parent reference is meaningful only within its own user bucket.
// A second candidate invalidates the link even when it appears later.
fn app_parents(items: &[Value]) -> std::collections::HashMap<String, Option<String>> {
    let mut map = std::collections::HashMap::new();
    for d in items.iter().filter_map(Value::as_dictionary) {
        let Some(id) = text(d, "identifier") else {
            continue;
        };
        let path = d
            .get("url")
            .and_then(local_path)
            .map(|s| s.trim_end_matches('/').to_owned())
            .filter(|s| {
                number(d, "type").is_some_and(|n| n & 0xff == 2)
                    && s.ends_with(".app")
                    && safe_parts(&s[1..])
            });
        map.entry(id).and_modify(|x| *x = None).or_insert(path);
    }
    map
}
fn safe_parts(s: &str) -> bool {
    !s.contains(['\\', ':', '?', '#']) && s.split('/').all(|p| !matches!(p, "" | "." | ".."))
}
fn background_url(v: &Value, parent: Option<&str>) -> Option<String> {
    if let Some(s) = local_path(v) {
        return Some(s.trim_end_matches('/').to_owned()).filter(|s| !s.is_empty());
    }
    let raw = v
        .as_string()
        .or_else(|| v.as_dictionary()?.get("NS.relative")?.as_string())?;
    if !raw.starts_with("Contents/") || raw.len() > 4096 {
        return None;
    }
    let path = local_path(&Value::String(format!("file:///{raw}")))?;
    if !safe_parts(path[1..].trim_end_matches('/')) {
        return None;
    }
    let base = if let Some(b) = v.as_dictionary().and_then(|d| d.get("NS.base")) {
        match local_path(b) {
            Some(ref p) if p != "/" => {
                let explicit = p.trim_end_matches('/');
                if parent != Some(explicit) {
                    return None;
                }
                explicit.to_owned()
            }
            None if b.as_string() != Some("") => return None,
            _ => parent?.to_owned(),
        }
    } else {
        parent?.to_owned()
    };
    clean(&format!("{base}{}", path.trim_end_matches('/')))
}
fn background(v: &Value) -> Result<Vec<Item>> {
    let roots = archive::roots(v)?;
    let mut rows = Vec::new();
    for d in roots.iter().filter_map(Value::as_dictionary) {
        if let Some(containers) = d
            .get("backgroundItems")
            .and_then(Value::as_dictionary)
            .and_then(|b| b.get("allContainers"))
            .and_then(Value::as_array)
        {
            for (i, container) in containers.iter().enumerate() {
                let Some(internal) = container
                    .as_dictionary()
                    .and_then(|d| d.get("internalItems"))
                    .and_then(Value::as_array)
                else {
                    eprintln!("Unreadable container {i}");
                    continue;
                };
                for (j, val) in internal.iter().enumerate() {
                    let Some(item) = val.as_dictionary() else {
                        continue;
                    };
                    let program = item.get("bookmark").and_then(local_path);
                    if program.is_none() {
                        eprintln!("Unresolved login bookmark {i}/{j}")
                    }
                    rows.push(Item {
                        kind: "macos_login_item",
                        locator: format!("backgroundItems.allContainers[{i}].internalItems[{j}]"),
                        label: text(item, "name")
                            .or_else(|| clean(program.as_deref()?.rsplit('/').next()?)),
                        hidden: flag(item, "hidden"),
                        program,
                        triggers: vec!["Login".into()],
                        ..Item::default()
                    });
                }
            }
            return Ok(rows);
        }
        let Some(users) = d
            .get("store")
            .and_then(Value::as_dictionary)
            .unwrap_or(d)
            .get("itemsByUserIdentifier")
            .and_then(Value::as_dictionary)
        else {
            continue;
        };
        for (user, list) in users {
            let Some(items) = list.as_array() else {
                eprintln!("Invalid background task list");
                continue;
            };
            let parents = app_parents(items);
            for (i, val) in items.iter().enumerate() {
                let Some(item) = val.as_dictionary() else {
                    eprintln!("Invalid background task {i}");
                    continue;
                };
                let item_type = number(item, "type");
                let ty = item_type.unwrap_or_default();
                if ty & 32 != 0 {
                    continue;
                }
                let disposition = number(item, "disposition");
                let container = text(item, "container");
                let parent = container
                    .as_ref()
                    .and_then(|id| parents.get(id))
                    .and_then(|v| v.as_deref());
                let recorded_url = item
                    .get("url")
                    .and_then(|v| {
                        v.as_string()
                            .or_else(|| v.as_dictionary()?.get("NS.relative")?.as_string())
                    })
                    .and_then(clean);
                let url = item.get("url").and_then(|v| background_url(v, parent));
                let configuration = url.clone().filter(|p| p.ends_with(".plist"));
                let arguments =
                    if item.get("programArguments").and_then(Value::as_string) == Some("") {
                        vec![]
                    } else {
                        arguments(item, "programArguments").unwrap_or_else(|_| {
                            eprintln!("Unreadable arguments for item {i}");
                            vec![]
                        })
                    };
                let program = text(item, "executablePath")
                    .or_else(|| clean(arguments.first()?))
                    .or_else(|| url.filter(|p| !p.ends_with(".plist")))
                    .or_else(|| {
                        item.get("bookmark")
                            .and_then(local_path)
                            .filter(|p| !p.ends_with(".plist"))
                    });
                let kind = if ty & 16 != 0 {
                    "macos_background_daemon"
                } else if ty & 8 != 0 {
                    "macos_background_agent"
                } else if ty & 4 != 0 {
                    "macos_background_login"
                } else {
                    "macos_background_item"
                };
                rows.push(Item {
                    kind,
                    locator: format!("store.itemsByUserIdentifier.{user}[{i}]"),
                    member_uuid: uuid(user),
                    identifier: text(item, "identifier"),
                    label: text(item, "name"),
                    program,
                    arguments,
                    configuration,
                    disposition,
                    item_type,
                    disabled: disposition.map(|n| n & 1 == 0),
                    allowed: disposition.map(|n| n & 2 != 0),
                    hidden: disposition.map(|n| n & 4 != 0),
                    developer: text(item, "developerName"),
                    team: text(item, "teamIdentifier"),
                    flags: number(item, "flags"),
                    container,
                    recorded_url,
                    ..Item::default()
                });
            }
        }
        return Ok(rows);
    }
    bail!("No supported background item store")
}

fn read(file: &Path) -> Result<Vec<Item>> {
    let mut bytes = Vec::new();
    File::open(file)?
        .take(MAX_PLIST + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_PLIST,
        "Startup file exceeds 16 MiB"
    );
    let v = Value::from_reader(Cursor::new(bytes))?;
    let filename = name(file)?;
    if filename.ends_with(".btm") {
        return background(&v);
    }
    let d = v.as_dictionary().context("Expected startup dictionary")?;
    let parent = file.parent().context("Missing parent")?;
    if parent.ends_with("LaunchAgents") || parent.ends_with("LaunchDaemons") {
        return Ok(vec![launch(file, d)?]);
    }
    if filename == "com.apple.loginitems.plist" || filename == "com.apple.loginwindow.plist" {
        return login(d);
    }
    if let Some(uid) = override_uid(filename) {
        let mut out = vec![];
        for key in d.keys() {
            if let Some(disabled) = flag(d, key) {
                out.push(Item {
                    kind: "macos_launch_override",
                    label: clean(key),
                    locator: key.clone(),
                    uid,
                    disabled: Some(disabled),
                    ..Item::default()
                })
            } else {
                eprintln!("Invalid launch override")
            }
        }
        return Ok(out);
    }
    Ok(vec![launch(file, d)?])
}
fn write(db: &Connection, file: &Path, items: Vec<Item>) -> Result<usize> {
    let (scope, account, path) = location(file)?;
    let source = collection(file, "")?;
    let mut insert = db.prepare_cached(
        "INSERT INTO macos_startup VALUES(?,?,?,?,?,?,?,?,?,?, ?,?,?,?,?,?,?,?,?,?, ?,?,?,?,?,?,?,?)",
    )?;
    for r in &items {
        let kind = r.kind.trim_start_matches("macos_").replace('_', " ");
        let setting = match r.disabled {
            Some(true) => " (disabled)",
            Some(false) => " (enabled)",
            None => "",
        };
        let title = r
            .label
            .as_ref()
            .or(r.identifier.as_ref())
            .map_or("", String::as_str);
        let target = r.program.as_deref().unwrap_or("");
        let summary = format!("Mac {kind}{setting}: {title} {target}")
            .trim_end()
            .to_owned();
        let config = if matches!(r.kind, "macos_launch_daemon" | "macos_launch_agent") {
            &path
        } else {
            &r.configuration
        };
        insert.execute(params![
            scope,
            source,
            r.locator,
            r.kind,
            summary,
            account,
            r.uid,
            r.member_uuid,
            r.label,
            r.program,
            serde_json::to_string(&r.arguments)?,
            r.triggers.join(", "),
            r.disabled,
            r.run_as,
            r.working_directory,
            r.hidden,
            r.disposition,
            r.allowed,
            r.item_type,
            r.team,
            r.developer,
            r.identifier,
            r.flags,
            config,
            path,
            name(file)?,
            r.container,
            r.recorded_url
        ])?;
    }
    Ok(items.len())
}
pub fn parse(input: &Path, output: &Path) -> Result<usize> {
    let meta = input.symlink_metadata()?;
    ensure!(
        meta.is_file() || meta.is_dir(),
        "Expected regular file or directory"
    );
    let input = input.canonicalize()?;
    let mut files = Vec::new();
    if meta.is_dir() {
        let overrides = input.ends_with("com.apple.xpc.launchd");
        ensure!(
            overrides || input.ends_with("LaunchAgents") || input.ends_with("LaunchDaemons"),
            "Choose a LaunchAgents, LaunchDaemons or com.apple.xpc.launchd directory"
        );
        for e in input.read_dir()? {
            let e = e?;
            if !e.file_type()?.is_file() {
                continue;
            }
            let path = e.path();
            let filename = name(&path)?;
            if !filename.starts_with("._")
                && filename.ends_with(".plist")
                && (!overrides || override_uid(filename).is_some())
            {
                ensure!(
                    path.canonicalize()?.starts_with(&input),
                    "Outside selected folder"
                );
                files.push(path);
            }
        }
        files.sort();
    } else {
        files.push(input)
    }
    crate::output::staged_output(output, |db| {
        db.execute_batch("CREATE TABLE macos_startup(scope TEXT,source_path TEXT,source_locator TEXT,kind TEXT,summary TEXT,
            account TEXT,uid INTEGER,member_uuid TEXT,label TEXT,program TEXT,arguments TEXT,triggers TEXT,disabled INTEGER,
            run_as TEXT,working_directory TEXT,hidden INTEGER,disposition INTEGER,allowed INTEGER,item_type INTEGER,
            team_id TEXT,developer TEXT,identifier TEXT,flags INTEGER,configuration TEXT,original_path TEXT,filename TEXT,container TEXT,recorded_url TEXT);
            CREATE TABLE startup_files(source_path TEXT,records INTEGER,issue TEXT);")?;
        let mut count = 0;
        let mut valid = 0;
        for file in files {
            let (n, issue) = match read(&file) {
                Ok(rows) => {
                    valid += 1;
                    (write(db, &file, rows)?, None)
                }
                Err(err) => {
                    if meta.is_file() {
                        return Err(err);
                    }
                    let msg = format!("{}: {err}", name(&file)?);
                    eprintln!("{msg}");
                    (0, Some(msg))
                }
            };
            db.execute(
                "INSERT INTO startup_files VALUES(?,?,?)",
                params![collection(&file, "")?, n, issue],
            )?;
            count += n;
        }
        ensure!(valid > 0, "No readable startup settings");
        Ok(count)
    })
}
