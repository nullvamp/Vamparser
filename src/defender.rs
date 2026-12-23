//! Read Defender DetectionHistory v1 metadata. This format is independent
//! of event logs, quarantine containers and the files referenced by a finding.
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection};
use std::{fs, io::Read, path::Path};

fn dword(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn string(b: &[u8], offset: usize, len: usize) -> Option<String> {
    if !(2..=131072).contains(&len) || !len.is_multiple_of(2) {
        return None;
    }
    let data = b.get(offset..offset + len)?.strip_suffix(&[0, 0])?;
    let value = String::from_utf16(
        &data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .collect::<Vec<_>>(),
    )
    .ok()?;
    (!value.contains('\0') && !value.is_empty()).then_some(value)
}
fn field(b: &[u8], at: usize) -> Option<(String, usize)> {
    let n = dword(b, at)? as usize;
    if dword(b, at + 4)? != 21 {
        return None;
    }
    Some((string(b, at + 8, n)?, (at + 8 + n).next_multiple_of(8)))
}
fn guid(b: &[u8]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        dword(b, 0).unwrap(),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}
#[derive(Default)]
struct Detection {
    version: String,
    id: String,
    threat: String,
    threat_id: Option<u32>,
    started: Option<u64>,
    sha256: Option<String>,
    tracking_id: Option<String>,
    resources: Vec<(String, String)>,
}
fn parse(b: &[u8]) -> Result<Detection> {
    ensure!(
        b.len() >= 64
            && b.starts_with(&[8, 0, 0, 0, 8, 0, 0, 0])
            && dword(b, 16) == Some(16)
            && dword(b, 20) == Some(30),
        "Unsupported Defender history header"
    );
    let (version, next) = field(b, 40).context("Missing Defender format version")?;
    ensure!(
        version.starts_with("Magic.Version:1."),
        "Unsupported Defender version"
    );
    let (threat, next) = field(b, next).context("Missing Defender threat name")?;
    ensure!(
        threat.len() <= 1024 && !threat.starts_with("Magic."),
        "Invalid threat name"
    );
    let mut out = Detection {
        version,
        id: guid(&b[24..40]),
        threat,
        ..Default::default()
    };
    // Walk the aligned resource descriptors until the nested tracking map.
    let mut pos = next;
    while let Some(n) = dword(b, pos) {
        let Some(kind) = dword(b, pos + 4) else { break };
        if n == 0 || n > 131072 || !matches!(kind, 0 | 5 | 6 | 8 | 10 | 21 | 30) {
            break;
        }
        if kind == 21 {
            let Some((label, end)) = field(b, pos) else {
                break;
            };
            if matches!(
                label.as_str(),
                "file"
                    | "containerfile"
                    | "webfile"
                    | "regkey"
                    | "regvalue"
                    | "process"
                    | "url"
                    | "behavior"
                    | "amsi"
            ) {
                if let Some((path, after)) = field(b, end) {
                    out.resources.push((label, path));
                    pos = after;
                    continue;
                }
            }
        }
        pos = (pos + 8 + n as usize).next_multiple_of(8);
    }
    // Tracking keys are length-prefixed UTF-16 strings and may be unaligned.
    // Accept known typed values only when both name and length are intact.
    for (offset, _) in b[next..]
        .windows(8)
        .enumerate()
        .filter(|(_, s)| *s == b"T\0h\0r\0e\0")
    {
        let at = next + offset;
        let Some(size) = dword(b, at - 4).map(|v| v as usize).filter(|v| *v <= 128) else {
            continue;
        };
        let Some(key) = string(b, at, size) else {
            continue;
        };
        let value = at + size + 4;
        match (key.as_str(), dword(b, value - 4)) {
            ("ThreatTrackingStartTime", Some(4)) => {
                if let Some(bytes) = b.get(value..value + 8) {
                    let ticks = u64::from_le_bytes(bytes.try_into()?);
                    if ticks > 0 && ticks <= i64::MAX as u64 {
                        out.started.get_or_insert(ticks);
                    }
                }
            }
            ("ThreatTrackingThreatId", Some(3)) => {
                out.threat_id = out.threat_id.or_else(|| dword(b, value))
            }
            ("ThreatTrackingSha256" | "ThreatTrackingId", Some(6)) => {
                let Some(n) = dword(b, value) else { continue };
                let Some(s) = string(b, value + 4, n as usize) else {
                    continue;
                };
                if key.ends_with("Sha256")
                    && s.len() == 64
                    && s.bytes().all(|v| v.is_ascii_hexdigit())
                {
                    out.sha256.get_or_insert(s);
                } else if key.ends_with("Id") && s.len() <= 64 {
                    out.tracking_id.get_or_insert(s);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

pub fn run(input: &Path, output: &Path) -> Result<usize> {
    ensure!(!output.exists(), "Choose a new output for Defender history");
    let mut b = Vec::new();
    let limit = 16 * 1024 * 1024;
    fs::File::open(input)?.take(limit + 1).read_to_end(&mut b)?;
    ensure!(
        b.len() as u64 <= limit,
        "Defender history file exceeds 16 MiB"
    );
    let mut item = parse(&b)?;
    let mut db = Connection::open(output)?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE defender_history(source_path TEXT,version TEXT,detection_id TEXT,
        threat_name TEXT,threat_id INTEGER,tracking_id TEXT,tracking_start_utc TEXT,
        raw_filetime TEXT,reported_sha256 TEXT,resource_kind TEXT,resource TEXT)",
    )?;
    if item.resources.is_empty() {
        item.resources.push((String::new(), String::new()))
    }
    let mut count = 0;
    for (kind, path) in item.resources {
        count += tx.execute(
            "INSERT INTO defender_history VALUES(?,?,?,?,?,?,?,?,?,nullif(?,''),nullif(?,''))",
            params![
                input.to_string_lossy(),
                item.version,
                item.id,
                item.threat,
                item.threat_id,
                item.tracking_id,
                crate::time::forensic(item.started.and_then(crate::time::filetime)),
                item.started.map(|t| t.to_string()),
                item.sha256,
                kind,
                path
            ],
        )?;
    }
    tx.commit()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn append(b: &mut Vec<u8>, s: &str) {
        let text: Vec<_> = s
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        b.extend((text.len() as u32).to_le_bytes());
        b.extend(21u32.to_le_bytes());
        b.extend(text);
        b.resize(b.len().next_multiple_of(8), 0);
    }
    #[test]
    fn parses_defender_resources_and_rejects_bad_headers() {
        let mut b = vec![0; 40];
        b[0] = 8;
        b[4] = 8;
        b[16] = 16;
        b[20] = 30;
        append(&mut b, "Magic.Version:1.2");
        append(&mut b, "Test:Example");
        append(&mut b, "file");
        append(&mut b, r"C:\Demo\example.txt");
        append(&mut b, "url");
        append(&mut b, "https://example.test/");
        assert_eq!(parse(&b).unwrap().resources.len(), 2);
        assert!(parse(&b[..62]).is_err());
        b[21] = 255;
        assert!(parse(&b).is_err());
    }
}
