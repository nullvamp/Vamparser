//! Read only the named download metadata stream. Other ADS contents stay out of the index.
use super::*;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, io::BufRead};

#[derive(Default)]
pub(super) struct Zone {
    pub id: Option<u32>,
    pub host: Option<String>,
    pub referrer: Option<String>,
    pub text: Option<String>,
    pub status: &'static str,
}

fn decode(bytes: &[u8]) -> Option<String> {
    if let Some(b) = bytes
        .strip_prefix(&[0xff, 0xfe])
        .or_else(|| bytes.starts_with(b"[\0").then_some(bytes))
    {
        return String::from_utf16(
            &b.as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .collect::<Vec<_>>(),
        )
        .ok()
        .filter(|_| b.len().is_multiple_of(2));
    }
    if let Some(b) = bytes.strip_prefix(&[0xfe, 0xff]) {
        return String::from_utf16(
            &b.as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_be_bytes)
                .collect::<Vec<_>>(),
        )
        .ok()
        .filter(|_| b.len().is_multiple_of(2));
    }
    std::str::from_utf8(bytes)
        .ok()
        .map(|s| s.trim_start_matches('\u{feff}').to_owned())
}

impl Zone {
    pub fn read(bytes: Option<&[u8]>) -> Self {
        let Some(bytes) = bytes else {
            return Self {
                status: "nonresident",
                ..Self::default()
            };
        };
        let Some(raw) = decode(bytes) else {
            return Self {
                status: "unsupported_encoding",
                ..Self::default()
            };
        };
        let mut z = Self {
            status: "unrecognized",
            ..Self::default()
        };
        let mut section = false;
        let mut seen = [false; 3];
        for line in raw
            .trim_end_matches('\0')
            .split(['\n', '\r'])
            .map(str::trim)
        {
            if line.starts_with('[') {
                section = line.eq_ignore_ascii_case("[ZoneTransfer]");
                continue;
            }
            if !section {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            let field = match key.trim().to_ascii_lowercase().as_str() {
                "zoneid" => 0,
                "hosturl" => 1,
                "referrerurl" => 2,
                _ => continue,
            };
            if seen[field] || value.contains('\0') {
                // Never choose between competing values in forensic evidence.
                z = Self {
                    status: "ambiguous",
                    ..Self::default()
                };
                break;
            }
            seen[field] = true;
            if value.is_empty() {
                continue;
            }
            match field {
                0 => z.id = value.parse().ok(),
                1 => z.host = Some(value.to_owned()),
                _ => z.referrer = Some(value.to_owned()),
            }
        }
        if z.id.is_some() {
            z.status = "parsed"
        } else if z.host.is_some() || z.referrer.is_some() {
            z.status = "partial"
        }
        z.text = Some(raw);
        z
    }
}

const MAX_ZONE: u64 = 64 * 1024;

// A disk import keeps ADS in separate directories. Accept only its exact layout,
// matching the record, attribute, size and digest. Never follow a log-supplied path.
fn verified_stream(
    root: &Path,
    volume: &str,
    row: &serde_json::Value,
    record: u64,
    attr: u16,
    size: u64,
) -> Option<Vec<u8>> {
    let path = row["path"].as_str()?.replace('\\', "/");
    let parts: Vec<_> = path.split('/').collect();
    let ["Streams", vol, dir, name] = parts.as_slice() else {
        return None;
    };
    let counter = dir.strip_prefix(&format!("Record-{record}-{attr}-"))?;
    if *vol != volume
        || counter.is_empty()
        || !counter.bytes().all(|b| b.is_ascii_digit())
        || !name.eq_ignore_ascii_case("Zone.Identifier")
        || size > MAX_ZONE
        || row["bytes"].as_u64()? != size
    {
        return None;
    }
    let mut file = root.to_owned();
    for component in parts {
        file.push(component);
        let m = file.symlink_metadata().ok()?;
        if m.is_symlink() {
            return None;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if m.file_attributes() & 0x400 != 0 {
                return None;
            }
        }
    }
    if !file.is_file() {
        return None;
    }
    let mut bytes = vec![];
    File::open(file)
        .ok()?
        .take(size + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 == size && row["sha256"] == format!("{:x}", Sha256::digest(&bytes)))
        .then_some(bytes)
}

pub(super) fn resolve_extracted(db: &Connection, input: &Path, manifest: &Path) -> Result<()> {
    let Some(folder) = input.parent() else {
        return Ok(());
    };
    let (Some(root), Some(volume)) = (folder.parent(), folder.file_name().and_then(|x| x.to_str()))
    else {
        return Ok(());
    };
    let mut stmt = db.prepare(
        "SELECT d.record_number,z.attribute_id,d.size,d.rowid FROM mft_zone_identifiers z
        JOIN mft_data_attributes d ON d.rowid=z.stream_rowid
        JOIN mft_records r USING(record_number,volume_letter)
        WHERE z.status='nonresident' AND r.in_use=1 AND r.base_reference IS NULL",
    )?;
    let mut pending = HashMap::new();
    for entry in stmt.query_map([], |r| {
        Ok((
            (r.get::<_, u64>(0)?, r.get::<_, u16>(1)?),
            (r.get::<_, u64>(2)?, r.get::<_, i64>(3)?),
        ))
    })? {
        let (key, value) = entry?;
        pending
            .entry(key)
            .and_modify(|v| *v = None)
            .or_insert(Some(value));
    }
    if pending.is_empty() {
        return Ok(());
    }
    let Ok(file) = File::open(manifest) else {
        return Ok(());
    };
    let mut log = BufReader::new(file);
    let mut line = Vec::new();
    let mut update=db.prepare("UPDATE mft_zone_identifiers SET zone_id=?,host_url=?,referrer_url=?,zone_text=?,status=?,source_path=?,sha256=? WHERE stream_rowid=?")?;
    while !pending.is_empty() {
        line.clear();
        match log.by_ref().take(256 * 1024).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(n) if n == 256 * 1024 && !line.ends_with(b"\n") => break,
            _ => (),
        }
        if !line.windows(11).any(|s| s == b"ntfs_stream") {
            continue;
        }
        let Ok(row) = serde_json::from_slice::<serde_json::Value>(&line) else {
            continue;
        };
        let s = &row["stream"];
        if s["method"] != "ntfs_stream"
            || !s["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case("Zone.Identifier"))
        {
            continue;
        }
        let (Some(record), Some(attr)) = (
            s["record"].as_u64(),
            s["attribute"].as_u64().and_then(|n| u16::try_from(n).ok()),
        ) else {
            continue;
        };
        let Some(&Some((size, id))) = pending.get(&(record, attr)) else {
            continue;
        };
        let Some(bytes) = verified_stream(root, volume, &row, record, attr, size) else {
            continue;
        };
        let z = Zone::read(Some(&bytes));
        update.execute(params![
            z.id,
            z.host,
            z.referrer,
            z.text,
            z.status,
            row["path"].as_str(),
            row["sha256"].as_str(),
            id
        ])?;
        pending.remove(&(record, attr));
    }
    Ok(())
}
