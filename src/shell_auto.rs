//! Preserve both sides of an automatic Jump List. A damaged shortcut may
//! still have a usable DestList entry, and an unlisted stream can survive.
use super::{network, target, tracker, volume};
use crate::time;
use anyhow::{ensure, Context, Result};
use forensicnomicon::jumplist as jl;
use lnk_core::parse_shell_link;
use rusqlite::{params, Transaction};
use std::{
    collections::BTreeMap,
    io::{Cursor, Read},
    path::Path,
};

pub(super) fn stamp(b: &[u8], at: usize) -> Option<String> {
    time::windows(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}
fn num(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}
#[derive(Default)]
struct Destination {
    position: Option<usize>,
    path: Option<String>,
    modified: Option<String>,
    host: Option<String>,
    count: Option<u32>,
    pin: Option<&'static str>,
}
fn destinations(data: &[u8]) -> Result<Vec<(u32, Destination)>> {
    let mut rows = vec![];
    let mut at = jl::DESTLIST_HEADER_SIZE;
    if data.is_empty() {
        return Ok(rows);
    }
    let extended = num(data, 0).context("Missing DestList version")? >= 2;
    let path_at = if extended {
        jl::DESTLIST_ENTRY_V2_PATH_OFFSET
    } else {
        jl::DESTLIST_ENTRY_V1_PATH_OFFSET
    };
    let expected = num(data, 4).context("Missing DestList count")? as usize;
    while rows.len() < expected && at + path_at <= data.len() {
        let b = &data[at..];
        let len = u16::from_le_bytes(b[path_at - 2..path_at].try_into()?) as usize * 2;
        let Some(path) = b.get(path_at..path_at + len) else {
            break;
        };
        let name = String::from_utf16_lossy(
            &path
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .collect::<Vec<_>>(),
        );
        let hostname = &b[jl::DESTLIST_ENTRY_HOSTNAME_OFFSET
            ..jl::DESTLIST_ENTRY_HOSTNAME_OFFSET + jl::DESTLIST_ENTRY_HOSTNAME_SIZE];
        let host = String::from_utf8_lossy(hostname.split(|&c| c == 0).next().unwrap_or_default())
            .to_string();
        let number =
            num(b, jl::DESTLIST_ENTRY_ENTRY_NUMBER_OFFSET).context("Missing entry number")?;
        let pin = num(b, jl::DESTLIST_ENTRY_PIN_STATUS_OFFSET).map(|n| {
            if n as i32 >= 0 {
                "Pinned"
            } else {
                "Not pinned"
            }
        });
        rows.push((
            number,
            Destination {
                position: Some(rows.len() + 1),
                path: Some(name),
                host: Some(host),
                modified: stamp(b, jl::DESTLIST_ENTRY_LAST_ACCESS_FILETIME_OFFSET),
                pin,
                count: if extended {
                    num(b, jl::DESTLIST_ENTRY_V2_ACCESS_COUNT_OFFSET)
                } else {
                    None
                },
            },
        ));
        at += path_at + len;
        if extended {
            // Newer lists can carry a property store after the path.
            let extra = num(data, at).unwrap_or_default() as usize;
            at += jl::DESTLIST_ENTRY_V2_TRAILING_ALIGNMENT + extra;
        }
    }
    if rows.len() != expected {
        eprintln!("Read {} of {expected} DestList entries", rows.len());
    }
    Ok(rows)
}

pub(super) fn insert(tx: &Transaction<'_>, p: &Path, data: &[u8]) -> Result<usize> {
    let mut doc = cfb::CompoundFile::open(Cursor::new(data))?;
    let mut streams: BTreeMap<u32, String> = doc
        .read_root_storage()
        .filter(|e| e.is_stream())
        .filter_map(|e| Some((u32::from_str_radix(e.name(), 16).ok()?, e.name().to_owned())))
        .collect();
    let mut read = |name: &str| -> Result<Vec<u8>> {
        let mut v = Vec::new();
        doc.open_stream(name)?
            .take(data.len() as u64 + 1)
            .read_to_end(&mut v)?;
        ensure!(v.len() <= data.len(), "Entry exceeds container");
        Ok(v)
    };
    let mut rows = if let Ok(dest) = read("DestList") {
        destinations(&dest)?
    } else {
        eprintln!("Missing DestList. Checking remaining shortcuts.");
        Vec::new()
    };
    let known: std::collections::HashSet<_> = rows.iter().map(|r| r.0).collect();
    rows.extend(
        streams
            .keys()
            .filter(|id| !known.contains(id))
            .map(|id| (*id, Destination::default())),
    );
    let mut n = 0;
    for (number, d) in rows {
        let bytes = streams
            .remove(&number)
            .and_then(|s| read(&s).ok())
            .unwrap_or_default();
        let link = parse_shell_link(&bytes);
        let status = match (d.position, link.is_some()) {
            (None, false) => {
                eprintln!("Unreadable unlisted shortcut {number}");
                continue;
            }
            (None, true) => "Shortcut without a DestList entry",
            (Some(_), false) => "DestList only",
            _ => "Linked",
        };
        let (serial, label, _) = link.as_ref().map(volume).unwrap_or_default();
        let machine = link.as_ref().and_then(|l| tracker(l).0);
        let date = |at| link.as_ref().and_then(|_| stamp(&bytes, at));
        n+=tx.execute("INSERT OR REPLACE INTO Automatic_JumpLists
            (Source_Name,Source_Path,entry_number,AppID,Time_Access,Access_Count,Pin_Status,DestList_Path,Local_Path,
            Network_Share_Name,Volume_Serial,Volume_Label,Tracker_NetBIOS,Target_Created,Target_Accessed,Target_Modified,
            Command_Line_Arguments,Working_Directory,Recent_Position,DestList_Host,Link_Status)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",params![p.file_name().unwrap_or_default().to_string_lossy(),
            p.display().to_string(),number,p.file_stem().unwrap_or_default().to_string_lossy(),d.modified,d.count,d.pin,d.path,
            link.as_ref().and_then(target),link.as_ref().and_then(network),serial.map(|s|format!("{s:08X}")),label,machine,
            date(28),date(36),date(44),link.as_ref().and_then(|l|l.string_data.arguments.as_ref()),
            link.as_ref().and_then(|l|l.string_data.working_dir.as_ref()),d.position,d.host,status])?;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn list_entry_keeps_fraction_without_a_shortcut() {
        let mut b = vec![0; 32 + 114 + 2];
        b[0] = 1;
        b[4] = 1;
        b[32 + 88] = 7;
        b[32 + 112] = 1;
        b[32 + 114] = b'A';
        b[132..140].copy_from_slice(&116444736000000001u64.to_le_bytes());
        let rows = destinations(&b).unwrap();
        assert_eq!(rows[0].0, 7);
        assert_eq!(
            rows[0].1.modified.as_deref(),
            Some("1970-01-01 00:00:00.0000001 UTC")
        );
        assert_eq!(rows[0].1.path.as_deref(), Some("A"));
    }
}
