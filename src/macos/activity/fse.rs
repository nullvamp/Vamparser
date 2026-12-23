use super::{Activity, Output};
use anyhow::{bail, ensure, Result};
use flate2::bufread::GzDecoder;
use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
    path::Path,
};

const MAX_CHUNK: usize = 64 * 1024 * 1024;
pub(super) fn journal_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let name = name.strip_suffix(".gz").unwrap_or(name);
    let name = name.strip_prefix("fsevents-").unwrap_or(name);
    (name.len() == 16 && name.bytes().all(|b| b.is_ascii_hexdigit())) || name.ends_with(".fsevents")
}

pub(super) fn read(out: &mut Output, path: &Path) -> Result<()> {
    let mut file = BufReader::new(File::open(path)?);
    let mut part = 0;
    while !file.fill_buf()?.is_empty() {
        part += 1;
        // A buffered read can end between the two gzip signature bytes.
        if file.fill_buf()?.first() == Some(&31) {
            let mut data = Vec::new();
            let result = GzDecoder::new(&mut file)
                .take((MAX_CHUNK + 1) as u64)
                .read_to_end(&mut data);
            ensure!(
                data.len() <= MAX_CHUNK,
                "FSEvents gzip member exceeds 64 MiB"
            );
            let damaged = result.is_err();
            if let Err(e) = result {
                out.warn(format!("Member {part} failed gzip validation ({e})"))
            }
            if !data.is_empty() {
                let mut pos = 0;
                while pos < data.len() {
                    let bytes = &data[pos..];
                    if pos != 0 && !signature(bytes) {
                        break;
                    }
                    let n = match length(bytes) {
                        Ok(n) => n,
                        Err(e) => {
                            out.warn(e.to_string());
                            break;
                        }
                    };
                    parse(out, &bytes[..n.min(bytes.len())], part, pos)?;
                    if n > bytes.len() {
                        out.warn(format!("Short member {part}"));
                        break;
                    }
                    pos += n;
                }
            }
            // A failed header may have consumed no bytes. Avoid looping on the same input.
            if damaged {
                break;
            }
        } else {
            let mut data = vec![0; 12];
            file.read_exact(&mut data)?;
            let size = length(&data)?;
            file.by_ref()
                .take((size - 12) as u64)
                .read_to_end(&mut data)?;
            parse(out, &data, part, 0)?;
            if size != data.len() {
                out.warn("Short FSEvents block");
                break;
            }
        }
    }
    ensure!(
        part != 0 && (out.rows > 0 || out.warnings == 0),
        "No readable FSEvents blocks"
    );
    Ok(())
}
fn signature(data: &[u8]) -> bool {
    matches!(data.get(..4), Some(b"1SLD" | b"2SLD" | b"3SLD"))
}
fn length(data: &[u8]) -> Result<usize> {
    ensure!(
        data.len() >= 12 && signature(data),
        "Unrecognized FSEvents header"
    );
    let n = u32::from_le_bytes(data[8..12].try_into()?) as usize;
    ensure!(
        (12..=MAX_CHUNK).contains(&n),
        "Invalid FSEvents block length {n}"
    );
    Ok(n)
}

// These are the stored journal bits. Apple's live FSEventStream API uses different values.
const FLAGS: &[(u32, &str)] = &[
    (1, "Created"),
    (2, "Removed"),
    (4, "Inode metadata changed"),
    (8, "Renamed or moved"),
    (0x10, "Modified"),
    (0x20, "Exchanged"),
    (0x40, "Finder info changed"),
    (0x80, "Folder created"),
    (0x100, "Permissions changed"),
    (0x200, "Extended attributes changed"),
    (0x400, "Extended attributes removed"),
    (0x1000, "Document revision"),
    (0x4000, "Cloned"),
    (0x80000, "Last hard link removed"),
    (0x02000000, "Mounted"),
    (0x04000000, "Unmounted"),
    (0x20000000, "End of transaction"),
];
fn parse(out: &mut Output, data: &[u8], part: usize, start: usize) -> Result<()> {
    let version = data[0] - b'0';
    let size = match version {
        1 => 12,
        2 => 20,
        3 => 24,
        _ => bail!("Unsupported FSEvents version"),
    };
    let mut pos = 12;
    while pos < data.len() {
        let offset = start + pos;
        let Some(end) = data[pos..].iter().take(65537).position(|&b| b == 0) else {
            out.warn(format!(
                "Unterminated path at member {part}, offset {offset}"
            ));
            break;
        };
        let bytes = &data[pos..pos + end];
        let path = String::from_utf8_lossy(bytes);
        let path_hex = if matches!(&path, std::borrow::Cow::Owned(_)) {
            Some(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
        } else {
            None
        };
        pos += end + 1;
        let Some(fields) = data.get(pos..pos + size) else {
            out.warn(format!(
                "Incomplete record at member {part}, offset {offset}"
            ));
            break;
        };
        pos += size;
        let id = u64::from_le_bytes(fields[..8].try_into()?);
        let flags = u32::from_le_bytes(fields[8..12].try_into()?);
        let file_id = if version >= 2 {
            Some(u64::from_le_bytes(fields[12..20].try_into()?).to_string())
        } else {
            None
        };
        let extra = if version == 3 {
            Some(i32::from_le_bytes(fields[20..24].try_into()?))
        } else {
            None
        };
        let kinds = [
            (0x00800000, "File"),
            (0x01000000, "Directory"),
            (0x00400000, "Symbolic link"),
            (0x00100000, "Hard link"),
        ];
        let labels = |flags_list: &[(u32, &'static str)]| {
            flags_list
                .iter()
                .filter_map(|(f, s)| (flags & f != 0).then_some(*s))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let object = labels(&kinds);
        let mut actions = labels(FLAGS);
        if actions.is_empty() {
            actions = "Filesystem event".into()
        }
        let summary = format!(
            "{actions} | {object} | Event {id}{}",
            file_id
                .as_ref()
                .map(|f| format!(" | File ID {f}"))
                .unwrap_or_default()
        );
        out.save(Activity {
            kind: "macos_fsevent".into(),
            locator: format!("member {part}, expanded byte {offset}"),
            path: Some(path.into_owned()),
            event_id: Some(id.to_string()),
            flags: Some(format!("0x{flags:08X}")),
            actions: Some(actions),
            object: (!object.is_empty()).then_some(object),
            version: Some(version),
            file_id,
            extra,
            path_hex,
            summary,
            ..Default::default()
        })?;
    }
    Ok(())
}
