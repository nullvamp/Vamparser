//! Decode only known Apple stream fields. Device names and bundle IDs
//! alone cannot establish that a record was created on the captured Mac.
use super::*;
use crate::macos::web::cocoa;
use prost::Message;
use std::collections::BTreeMap;

#[derive(Message)]
struct Focus {
    #[prost(uint32, optional, tag = "3")]
    active: Option<u32>,
    #[prost(double, optional, tag = "4")]
    stamp: Option<f64>,
    #[prost(string, optional, tag = "6")]
    bundle: Option<String>,
}
#[derive(Message)]
struct Usage {
    #[prost(double, optional, tag = "2")]
    stamp: Option<f64>,
    #[prost(uint32, optional, tag = "3")]
    state: Option<u32>,
    #[prost(string, optional, tag = "4")]
    url: Option<String>,
    #[prost(string, optional, tag = "5")]
    domain: Option<String>,
    #[prost(string, optional, tag = "6")]
    bundle: Option<String>,
}

pub(super) fn devices(db: &Connection, out: &Connection, p: &Path) -> Result<()> {
    ensure!(has(db, "DevicePeer")?, "Missing DevicePeer table");
    let names = columns(db, "DevicePeer")?;
    let me = if names.contains("me") { "me" } else { "NULL" };
    let mut q = db.prepare(&format!(
        "SELECT device_identifier,{me} FROM DevicePeer WHERE length(device_identifier)>0"
    ))?;
    let mut rows = q.query([])?;
    let mut i = 0;
    while let Some(r) = rows.next()? {
        i += 1;
        let origin = match r.get::<_, Option<i64>>(1)? {
            Some(1) => "Local",
            Some(0) => "Synced",
            _ => "Unresolved",
        };
        let id: String = r.get(0)?;
        Item {
            kind: "biome_device",
            locator: format!("DevicePeer {i}, device {id}"),
            origin,
            device: Some(id),
            detail: "Device identity from Biome sync metadata.",
            ..Default::default()
        }
        .save(out, p)?;
    }
    Ok(())
}

fn decode(out: &Connection, p: &Path, data: &[u8], locator: String, deleted: bool) -> Result<()> {
    let stream = p
        .ancestors()
        .find(|a| matches!(leaf(a), "App.InFocus" | "App.WebUsage"))
        .context("Missing stream")?;
    let (origin, device) = match p
        .strip_prefix(stream)?
        .iter()
        .map(|s| s.to_str().unwrap_or(""))
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["local", _] => ("Local", None),
        ["remote", id, _] if !id.is_empty() => ("Synced", Some(id.to_string())),
        _ => ("Unresolved", None),
    };
    let mut row = Item {
        locator,
        origin,
        device,
        status: if deleted { "Recovered" } else { "Recorded" },
        ..Default::default()
    };
    let stamp = if leaf(stream) == "App.InFocus" {
        let e = Focus::decode(data)?;
        row.kind = "biome_app_focus";
        row.app = e.bundle.filter(|s| !s.is_empty() && s.len() < 512);
        ensure!(row.app.is_some(), "No bundle");
        row.detail = match e.active {
            Some(1) => "App entered focus",
            Some(0) => "App left focus",
            _ => "App focus event",
        };
        e.stamp
    } else {
        let e = Usage::decode(data)?;
        row.kind = "biome_web_usage";
        row.domain = e
            .domain
            .as_deref()
            .and_then(host)
            .or_else(|| domain(e.url.as_deref()?));
        ensure!(row.domain.is_some(), "Missing web origin");
        row.app = e.bundle.filter(|s| s.len() < 512);
        row.detail = "Web usage recorded by Biome";
        e.stamp
    };
    row.raw = stamp.map(|t| t.to_string());
    row.utc = cocoa(stamp.filter(|s| s.is_finite() && *s > 0. && *s < 10_000_000_000.));
    row.save(out, p)
}

pub(super) fn read(out: &Connection, p: &Path, b: &[u8]) -> Result<()> {
    let mut bad = 0;
    let mut record = |start: usize, end: usize, state: usize, version: usize| -> Result<()> {
        if !matches!(state, 1 | 3) {
            return Ok(());
        }
        let header = if version == 1 { 32 } else { 8 };
        let Some(payload) = b.get(start + header..end) else {
            bad += 1;
            return Ok(());
        };
        if payload.len() > 4 * 1024 * 1024
            || le(b, start + if version == 1 { 24 } else { 0 })? as u32 != crc32fast::hash(payload)
        {
            bad += 1;
            return Ok(());
        }
        let locator = format!("SEGB v{version}, byte {start}, state {state}");
        if let Err(e) = decode(out, p, payload, locator, state == 3) {
            if e.is::<rusqlite::Error>() {
                return Err(e);
            }
            bad += 1;
        }
        Ok(())
    };
    if b.starts_with(b"SEGB") {
        let n = le(b, 4)?;
        ensure!(
            n <= 1_000_000 && 32 + n * 16 <= b.len(),
            "Invalid SEGB trailer length"
        );
        let stop = b.len() - n * 16;
        let mut ends = BTreeMap::new();
        for pos in (stop..b.len()).step_by(16) {
            let end = le(b, pos)? + 32;
            let state = le(b, pos + 4)?;
            if end <= 32 || state == 4 || end > stop {
                continue;
            }
            ends.entry(end)
                .and_modify(|s: &mut usize| *s = (*s).max(state))
                .or_insert(state);
        }
        let mut pos = 32;
        for (end, state) in ends {
            if end < pos + 8 {
                continue;
            }
            record(pos, end, state, 2)?;
            pos = end.next_multiple_of(4);
        }
    } else {
        ensure!(b.get(52..56) == Some(b"SEGB"), "Unknown SEGB layout");
        let end = le(b, 0)?;
        ensure!(end >= 56 && end <= b.len(), "Invalid SEGB length");
        let mut pos = 56;
        while pos + 32 <= end {
            let next = pos + 32 + le(b, pos)?;
            ensure!(next <= end, "Truncated SEGB record");
            record(pos, next, le(b, pos + 4)?, 1)?;
            pos = next.next_multiple_of(8);
        }
    }
    if bad > 0 {
        issue(
            out,
            p,
            &format!("{bad} Biome records failed a checksum or format check"),
        )?
    }
    Ok(())
}
