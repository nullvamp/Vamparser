use super::*;
use regex::Regex;
use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read},
    sync::LazyLock,
};

pub(super) fn history(s: &Source, p: &Path) -> Result<()> {
    let bytes = browser::context::sized(p, 64 * 1024 * 1024)?;
    let v = Value::from_reader(std::io::Cursor::new(bytes))?;
    for (i, item) in v
        .as_array()
        .context("Expected a history array")?
        .iter()
        .enumerate()
    {
        let Some(d) = item.as_dictionary() else {
            s.warn(&format!("Missing history dictionary at item {i}"))?;
            continue;
        };
        let ids = d.get("packageIdentifiers").and_then(Value::as_array);
        let title = text(d, "displayName");
        if title.is_none() && ids.is_none_or(|a| a.is_empty()) {
            s.warn(&format!("Unidentified history item {i}"))?;
            continue;
        }
        let mut r = Item {
            kind: "macos_app_install",
            summary: format!(
                "Install history - {}",
                title.as_deref().unwrap_or("Package")
            ),
            version: text(d, "displayVersion"),
            agent: text(d, "processName"),
            detail: text(d, "contentType"),
            locator: format!("History[{i}]"),
            ..Default::default()
        };
        date(d, "date", &mut r);
        // One history entry can describe a suite of packages.
        let packages: Vec<_> = ids
            .into_iter()
            .flatten()
            .filter_map(|id| clean(id.as_string()?))
            .collect();
        if packages.len() == 1 {
            r.package = packages.first().cloned();
        }
        if !packages.is_empty() {
            r.packages = Some(serde_json::to_string(&packages)?);
        }
        s.save(&r)?
    }
    Ok(())
}
pub(super) fn receipt(s: &Source, p: &Path) -> Result<()> {
    let d = plist(File::open(p)?)?;
    let id = text(&d, "PackageIdentifier").context("Receipt has no PackageIdentifier")?;
    let prefix = d.get("InstallPrefixPath").and_then(Value::as_string);
    let path = prefix
        .filter(|s| !s.contains('\\') && !s.split('/').any(|k| k == ".."))
        .map(|s| format!("/{}", s.trim_matches('/')));
    let mut r = Item {
        kind: "macos_app_receipt",
        summary: format!("Package receipt - {id}"),
        package: Some(id),
        version: text(&d, "PackageVersion"),
        agent: text(&d, "InstallProcessName"),
        filename: text(&d, "PackageFileName"),
        path,
        locator: "PackageIdentifier".into(),
        ..Default::default()
    };
    date(&d, "InstallDate", &mut r);
    s.save(&r)
}
fn stamp(raw: &str) -> Option<String> {
    let raw = if raw.len() >= 22 && matches!(raw.as_bytes().get(raw.len() - 3), Some(b'+' | b'-')) {
        format!("{raw}00")
    } else {
        raw.into()
    };
    timestamp(&raw)
}
static LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?(?:[+-]\d\d(?::?\d\d)?|Z)?|[A-Za-z]{3} +\d{1,2} \d\d:\d\d:\d\d)\s+(\S+)\s+([^\[]+?)(?:\[(\d+)\])?:\s*(.*)$").unwrap()
});
pub(super) fn logs(s: &Source, p: &Path) -> Result<()> {
    let file = File::open(p)?;
    let f: Box<dyn Read> = match p.extension().and_then(|v| v.to_str()) {
        Some("gz") => Box::new(flate2::read::MultiGzDecoder::new(file)),
        Some("bz2") => Box::new(bzip2::read::MultiBzDecoder::new(file)),
        _ => Box::new(file),
    };
    let mut entries = HashMap::new();
    let mut reader = BufReader::new(f);
    let mut data = Vec::new();
    let mut n = 0;
    let mut total = 0u64;
    loop {
        data.clear();
        let len = (&mut reader)
            .take(1024 * 1024 + 1)
            .read_until(b'\n', &mut data)?;
        if len == 0 {
            break;
        }
        total += len as u64;
        if total > 2 * 1024 * 1024 * 1024 {
            s.warn("Stopped after 2 GiB of expanded installer logs")?;
            break;
        }
        n += 1;
        if len > 1024 * 1024 {
            if !data.ends_with(b"\n") {
                let skipped = reader.by_ref().take(16 * 1024 * 1024).skip_until(b'\n')?;
                ensure!(
                    skipped < 16 * 1024 * 1024,
                    "Installer line exceeds recovery limit"
                );
                total += skipped as u64;
            }
            s.warn(&format!("Skipped oversized installer line {n}"))?;
            entries.clear();
            continue;
        }
        let Ok(line) = std::str::from_utf8(&data) else {
            entries.clear();
            continue;
        };
        let Some(c) = LINE.captures(line.trim_end()) else {
            continue;
        };
        let agent = &c[3];
        if !matches!(
            agent,
            "installd"
                | "system_installd"
                | "Installer"
                | "installer"
                | "OSInstaller"
                | "softwareupdated"
                | "appstoreagent"
        ) {
            continue;
        }
        let pid = c.get(4).map(|m| m.as_str()).unwrap_or("");
        let key = format!("{}/{agent}/{pid}", &c[2]);
        let msg = c[5].strip_prefix("PackageKit: ").unwrap_or(&c[5]);
        let mut r = Item {
            kind: "macos_app_installer",
            locator: format!("Line {n}"),
            raw: Some(c[1].to_string()),
            agent: Some(format!("{agent}[{pid}]")),
            stamp: stamp(&c[1]),
            ..Default::default()
        };
        let mut end = false;
        let status = if msg.starts_with("----- Begin install") {
            if !pid.is_empty() && entries.len() < 4096 {
                entries.insert(key.clone(), format!("{key}/line {n}"));
            }
            "Started"
        } else if msg.starts_with("----- End install") {
            end = true;
            "Ended"
        } else if msg.starts_with("Install Failed")
            || msg.starts_with("The install failed")
            || msg.starts_with("Installation failed")
        {
            end = true;
            r.detail = clean(&msg.chars().take(256).collect::<String>());
            "Failed"
        } else if msg.starts_with("Install Succeeded")
            || msg.starts_with("The install was successful")
            || msg.starts_with("Install was successful")
            || msg.starts_with("Installation successful")
        {
            end = true;
            "Succeeded"
        } else if let Some(rest) = msg.strip_prefix("Writing receipt for ") {
            r.package = rest.split_once(" to ").and_then(|(id, _)| clean(id));
            "Writing receipt"
        } else if let Some(rest) = msg.strip_prefix("Extracting ") {
            let url = rest
                .split(" (destination=")
                .next()
                .unwrap_or(rest)
                .split('#')
                .next()
                .unwrap_or("");
            r.path = local_path(&Value::String(url.into()));
            "Extracting"
        } else if let Some(rest) = msg.strip_prefix("Registered bundle ") {
            let url = rest.split(" for uid ").next().unwrap_or(rest);
            r.path = local_path(&Value::String(url.trim_end_matches('/').into()));
            "Registered bundle"
        } else if let Some(rest) = msg.strip_prefix("Opened from: ") {
            r.path = local_path(&Value::String(rest.into()));
            "Opened package"
        } else {
            continue;
        };
        r.transaction = entries.get(&key).cloned();
        if end {
            entries.remove(&key);
        }
        r.status = Some(status.into());
        r.summary = format!("Installer - {status}");
        s.save(&r)?
    }
    Ok(())
}
