//! Read literal startup settings. Do not resolve paths, expand variables or run commands.
use super::*;

fn desktop(input: &Path, db: &Connection) -> Result<usize> {
    let mut fields = BTreeMap::new();
    let (mut entry, mut seen) = (false, false);
    read_lines(input, |line, s| {
        if s.starts_with('[') {
            entry = s == "[Desktop Entry]";
            ensure!(!entry || !seen, "Multiple desktop entries");
            seen |= entry;
        } else if entry {
            if let Some((key, value)) = s.split_once('=') {
                let key = key.trim();
                if matches!(
                    key,
                    "Exec"
                        | "Name"
                        | "Type"
                        | "Hidden"
                        | "OnlyShowIn"
                        | "NotShowIn"
                        | "TryExec"
                        | "X-GNOME-Autostart-enabled"
                ) {
                    ensure!(
                        value.len() <= 8192
                            && fields
                                .insert(key.to_owned(), (line, value.trim().to_owned()))
                                .is_none(),
                        "Duplicate or oversized desktop key"
                    );
                }
            }
        }
        Ok(true)
    })?;
    let get = |key: &str| fields.get(key).map(|(_, s)| s.as_str());
    let hidden = match get("Hidden") {
        Some("true") => true,
        Some("false") | None => false,
        _ => bail!("Invalid Hidden flag"),
    };
    ensure!(
        hidden || get("Type") == Some("Application"),
        "Expected an autostart application"
    );
    let program = get("Exec").and_then(|s| activity::program(s, false));
    ensure!(hidden || program.is_some(), "No literal desktop executable");
    let line = fields
        .get("Exec")
        .or_else(|| fields.get("Hidden"))
        .context("Missing autostart entry")?
        .0;
    Ok(db.execute("INSERT INTO linux_persistence(source_path,line,kind,target,display_name,hidden,gnome_enabled,only_show_in,not_show_in,try_exec) VALUES (?,?,?,?,?,?,?,?,?,?)",
        params![input.to_string_lossy(),line,"xdg_autostart",program,get("Name"),hidden,
            get("X-GNOME-Autostart-enabled").map(str::parse::<bool>).transpose()?,
            get("OnlyShowIn"),get("NotShowIn"),get("TryExec").and_then(|s|activity::program(s,false))])?)
}

fn module_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
}

pub fn persistence(input: &Path, output: &Path) -> Result<usize> {
    let name = input_name(input);
    let dir = input.parent().context("Missing configuration directory")?;
    staged_output(output, |db| {
        db.execute_batch("CREATE TABLE linux_persistence(source_path TEXT,line INTEGER,kind TEXT,target TEXT,display_name TEXT,hidden INTEGER,gnome_enabled INTEGER,only_show_in TEXT,not_show_in TEXT,try_exec TEXT,size_bytes INTEGER,module_state TEXT);")?;
        if name.ends_with(".desktop") && dir.ends_with("autostart") {
            return desktop(input, db);
        }
        let preload = name == "ld.so.preload";
        let loaded = name == "modules" && dir.ends_with("proc");
        ensure!(
            preload
                || loaded
                || (name == "modules" && dir.ends_with("etc"))
                || (name.ends_with(".conf") && dir.ends_with("modules-load.d")),
            "Unknown Linux startup source"
        );
        let mut insert=db.prepare("INSERT INTO linux_persistence(source_path,line,kind,target,size_bytes,module_state) VALUES (?,?,?,?,?,?)")?;
        let mut count = 0;
        read_lines(input, |line, s| {
            let s = s.split('#').next().unwrap_or_default().trim();
            if s.starts_with(';') && !preload {
                return Ok(true);
            }
            if preload {
                for item in s
                    .split(|c: char| c.is_ascii_whitespace() || c == ':')
                    .filter(|v| !v.is_empty())
                {
                    if item.len() > 4096 || item.chars().any(char::is_control) {
                        return Ok(false);
                    }
                    count += insert.execute(params![
                        input.to_string_lossy(),
                        line,
                        "loader_preload",
                        item,
                        None::<i64>,
                        None::<String>
                    ])?;
                }
            } else {
                let mut parts = s.split_whitespace();
                let Some(item) = parts.next().filter(|v| module_name(v)) else {
                    return Ok(false);
                };
                let (kind, size, state) = if loaded {
                    let Some(bytes) = parts
                        .next()
                        .and_then(|v| v.parse::<i64>().ok())
                        .filter(|n| *n >= 0)
                    else {
                        return Ok(false);
                    };
                    let Some(status @ ("Live" | "Loading" | "Unloading")) = parts.nth(2) else {
                        return Ok(false);
                    };
                    ("module_snapshot", Some(bytes), Some(status))
                } else {
                    if name.ends_with(".conf") && parts.next().is_some() {
                        return Ok(false);
                    }
                    ("module_config", None, None)
                };
                count += insert.execute(params![
                    input.to_string_lossy(),
                    line,
                    kind,
                    item,
                    size,
                    state
                ])?;
            }
            Ok(true)
        })?;
        Ok(count)
    })
}
