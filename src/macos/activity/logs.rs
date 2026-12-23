use super::{bounded, Activity, Output, Path, PathBuf};
use anyhow::{ensure, Result};
use chrono::{DateTime, Utc};
use serde::de::{SeqAccess, Visitor};
use serde::Deserializer;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader},
};
use unifiedlog::{Reader, StringFile};

#[derive(Default)]
pub(super) struct Companions {
    pub times: Vec<PathBuf>,
    pub(super) strings: BTreeMap<String, PathBuf>,
}
impl Companions {
    // Only accept known archive layouts. Never append evidence strings to a filesystem path.
    pub fn add(&mut self, root: &Path, rel: &Path) -> Result<bool> {
        let path = root.join(rel);
        let rel = if root.ends_with("var/db") {
            let Ok(p) = rel
                .strip_prefix("diagnostics")
                .or_else(|_| rel.strip_prefix("uuidtext"))
            else {
                return Ok(false);
            };
            if rel.starts_with("uuidtext")
                && (p.starts_with("timesync") || p.extension().is_some_and(|v| v == "tracev3"))
            {
                return Ok(false);
            }
            if rel.starts_with("diagnostics")
                && !p.starts_with("timesync")
                && !p.extension().is_some_and(|v| v == "tracev3")
            {
                return Ok(false);
            }
            p
        } else {
            rel
        };
        let Some(name) = rel.file_name().and_then(|n| n.to_str()) else {
            return Ok(false);
        };
        let Some(dir) = rel.parent().and_then(|p| p.to_str()) else {
            return Ok(false);
        };
        if name.ends_with(".tracev3")
            && matches!(
                dir,
                "" | "Persist" | "Signpost" | "Special" | "HighVolume" | "LiveData"
            )
        {
            return Ok(true);
        }
        if dir == "timesync" && name.ends_with(".timesync") {
            self.times.push(path);
            return Ok(false);
        }
        let hex = |s: &str, n| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
        if (dir == "dsc" && hex(name, 32)) || (hex(dir, 2) && hex(name, 30)) {
            let key = format!("{dir}/{name}").to_ascii_lowercase();
            ensure!(
                self.strings.insert(key, path).is_none(),
                "Duplicate Unified Log strings file"
            )
        }
        Ok(false)
    }
}

fn nonempty(s: String) -> Option<String> {
    (!s.is_empty()).then_some(s)
}
pub(super) fn summarize(r: &Activity) -> String {
    let parts = [
        r.level.as_deref(),
        r.subsystem.as_deref(),
        r.category.as_deref(),
        r.message.as_deref(),
        r.missing.as_deref(),
    ];
    let mut s = parts
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    if s.is_empty() {
        s = r.kind.clone()
    }
    s
}

pub(super) fn native(
    out: &mut Output,
    path: &Path,
    aux: &Companions,
    recovery: &mut super::recovery::Recovery,
) -> Result<()> {
    let bytes = bounded(path, 64 << 20)?;
    ensure!(bytes.starts_with(&[0, 16, 0, 0]), "Missing tracev3 header");
    let mut budget = 512u64 << 20;
    let mut read_errors = 0;
    let mut reader = Reader::new(|id: StringFile| {
        let key = id.path().to_ascii_lowercase();
        let p = aux.strings.get(&key)?;
        match bounded(p, budget.min(256 << 20)) {
            Ok(data) => {
                budget -= data.len() as u64;
                Some(data)
            }
            Err(_) => {
                read_errors += 1;
                None
            }
        }
    });
    let clock = recovery.prepare(out, path, &bytes, &mut reader)?;
    let log = reader.read(&bytes);
    for problem in log.problems {
        out.warn(problem)
    }
    ensure!(
        log.header.as_ref() == Some(&clock.header),
        "Inconsistent tracev3 headers"
    );
    let deferred = reader.finish();
    for (batch, entries) in [("entry", log.entries), ("deferred entry", deferred)] {
        for (i, e) in entries.into_iter().enumerate() {
            let mut r = Activity {
                kind: format!("macos_unified_{}", e.event_type.name().to_ascii_lowercase()),
                locator: format!("{batch} {}", i + 1),

                boot: (!e.boot_uuid.is_nil()).then(|| e.boot_uuid.to_string()),
                ticks: Some(e.continuous_time.to_string()),
                level: Some(e.log_type.name().to_owned()),
                category: nonempty(e.category),
                subsystem: nonempty(e.subsystem),
                message: nonempty(e.message),
                missing: e.missing,
                activity: (e.activity_id != 0).then(|| e.activity_id.to_string()),
                thread: (e.thread_id != 0).then(|| e.thread_id.to_string()),
                process_uuid: e.process_uuid.map(|id| id.to_string()),
                process: nonempty(e.process),
                sender: nonempty(e.library),
                ..Default::default()
            };
            // The decoder also returns zero for a missing catalog entry.
            if e.pid != 0 || r.process_uuid.is_some() || r.process.is_some() {
                r.uid = (e.euid != u32::MAX).then_some(e.euid);
                r.pid = Some(e.pid.to_string());
            }
            if let Some(loss) = e.loss {
                r.message = Some(format!("{} log messages lost", loss.count))
            }
            clock.fill(&mut r, e.unix_nanos, e.continuous_time);
            let pending = batch == "deferred entry"
                && r.missing
                    .as_deref()
                    .is_some_and(|m| m.starts_with("no oversize chunk "));
            r.summary = summarize(&r);
            out.save(r)?;
            if pending {
                recovery.pending(path, i, out.db.last_insert_rowid())
            }
        }
    }
    if read_errors > 0 {
        out.warn(format!(
            "{read_errors} unreadable or oversized strings files"
        ))
    }
    ensure!(
        out.rows > 0 || out.warnings == 0,
        "No entries recovered from damaged trace"
    );
    Ok(())
}

fn value(v: &Value, key: &str) -> Option<String> {
    match v.get(key)? {
        Value::String(s) => nonempty(s.to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
fn utc(s: &str) -> Option<String> {
    let stamp = DateTime::parse_from_rfc3339(s)
        .or_else(|_| DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f%z"))
        .ok()?;
    crate::time::forensic(Some(stamp.with_timezone(&Utc)))
}
fn save_export(out: &mut Output, v: Value, locator: String) -> Result<()> {
    let Some(event) = v.get("eventType").and_then(Value::as_str) else {
        out.warn(format!("Missing event type at {locator}"));
        return Ok(());
    };
    if !v.is_object()
        || (!v["eventMessage"].is_string()
            && !v["messageType"].is_string()
            && !v["processImagePath"].is_string())
    {
        out.warn(format!("Unrecognized log record at {locator}"));
        return Ok(());
    }
    let original = value(&v, "timestamp");
    let time = original.as_deref().and_then(utc);
    if time.is_none() {
        out.warn(format!("No reliable UTC time at {locator}"))
    }
    let time_basis = Some(
        if time.is_some() {
            "Export timestamp with UTC offset"
        } else {
            "Export has no usable offset"
        }
        .to_owned(),
    );
    let event = match event.to_ascii_lowercase().as_str() {
        "logevent" | "log" => "log",
        "activitycreateevent" | "activity" => "activity",
        "signpostevent" | "signpost" => "signpost",
        "traceevent" | "trace" => "trace",
        "stateevent" | "statedump" => "statedump",
        "lossevent" | "loss" => "loss",
        _ => "other",
    };
    let mut r = Activity {
        kind: format!("macos_unified_{event}"),
        locator,
        time,
        original,
        time_basis,
        pid: value(&v, "processID"),
        uid: value(&v, "userID")
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|id| *id != u32::MAX),
        thread: value(&v, "threadID"),
        boot: value(&v, "bootUUID"),
        ticks: value(&v, "machTimestamp"),
        activity: value(&v, "activityIdentifier"),
        level: value(&v, "messageType"),
        subsystem: value(&v, "subsystem"),
        category: value(&v, "category"),
        process: value(&v, "processImagePath"),
        process_uuid: value(&v, "processImageUUID"),
        sender: value(&v, "senderImagePath"),
        message: value(&v, "eventMessage"),
        ..Default::default()
    };
    if r.message.is_none() {
        r.missing = Some("No message in export".into())
    }
    r.summary = summarize(&r);
    out.save(r)
}

// Use a streaming sequence visitor so multi-gigabyte log show exports stay bounded by one record.
struct Array<'a, 'db>(&'a mut Output<'db>);
impl<'de> Visitor<'de> for Array<'_, '_> {
    type Value = Result<()>;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("an array of log records")
    }
    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut index = 0;
        while let Some(v) = seq.next_element::<Value>()? {
            index += 1;
            if let Err(e) = save_export(self.0, v, format!("item {index}")) {
                return Ok(Err(e));
            }
        }
        Ok(Ok(()))
    }
}
pub(super) fn export(out: &mut Output, path: &Path) -> Result<()> {
    let mut rd = BufReader::new(File::open(path)?);
    if rd.fill_buf()?.starts_with(&[0xef, 0xbb, 0xbf]) {
        rd.consume(3)
    }
    loop {
        let bytes = rd.fill_buf()?;
        if bytes.is_empty() || !bytes[0].is_ascii_whitespace() {
            break;
        }
        rd.consume(1)
    }
    if rd.fill_buf()?.first() == Some(&b'[') {
        let mut de = serde_json::Deserializer::from_reader(rd);
        match de.deserialize_seq(Array(out)) {
            Ok(result) => {
                result?;
                if de.end().is_err() {
                    out.warn("Trailing bytes after log array")
                }
            }
            Err(e) => out.warn(format!("Incomplete log array ({e})")),
        }
    } else {
        for (n, line) in rd.split(b'\n').enumerate() {
            let line = line?;
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match serde_json::from_slice(&line) {
                Ok(v) => save_export(out, v, format!("line {}", n + 1))?,
                Err(_) => out.warn(format!("Unreadable JSON at line {}", n + 1)),
            }
        }
    }
    ensure!(out.rows > 0, "No supported log show records in export");
    Ok(())
}
