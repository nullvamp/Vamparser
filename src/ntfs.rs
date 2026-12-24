use crate::time;
use anyhow::Result;
use rusqlite::{params, Connection};
use std::{
    fs::File,
    io::{BufReader, Read},
    path::Path,
};

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64le(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}
fn i64le(b: &[u8], o: usize) -> Option<i64> {
    Some(i64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}
fn utf16(b: &[u8]) -> String {
    String::from_utf16_lossy(
        &b.as_chunks::<2>()
            .0
            .iter()
            .map(|x| u16::from_le_bytes([x[0], x[1]]))
            .collect::<Vec<_>>(),
    )
}
fn stamp(v: u64) -> Option<String> {
    time::forensic(time::filetime(v))
}

fn apply_fixup(record: &mut [u8]) -> bool {
    let Some(off) = u16le(record, 4).map(usize::from) else {
        return false;
    };
    let Some(count) = u16le(record, 6).map(usize::from) else {
        return false;
    };
    if count < 2
        || off < 8
        || off + count * 2 > record.len()
        || !record.len().is_multiple_of(count - 1)
    {
        return false;
    }
    let Some(usn) = record.get(off..off + 2).map(|x| [x[0], x[1]]) else {
        return false;
    };
    let sector_size = record.len() / (count - 1);
    if !matches!(sector_size, 512 | 1024 | 2048 | 4096) {
        return false;
    }
    for i in 1..count {
        let end = i * sector_size;
        if end < 2 || end > record.len() || record[end - 2..end] != usn {
            return false;
        }
        let Some(repl) = record
            .get(off + i * 2..off + i * 2 + 2)
            .map(|x| [x[0], x[1]])
        else {
            return false;
        };
        record[end - 2..end].copy_from_slice(&repl)
    }
    true
}

mod mft;
mod zone;
pub use mft::parse_mft;

fn reason_text(v: u32) -> String {
    const F: &[(u32, &str)] = &[
        (1, "DATA_OVERWRITE"),
        (2, "DATA_EXTEND"),
        (4, "DATA_TRUNCATION"),
        (0x10, "NAMED_DATA_OVERWRITE"),
        (0x20, "NAMED_DATA_EXTEND"),
        (0x40, "NAMED_DATA_TRUNCATION"),
        (0x100, "FILE_CREATE"),
        (0x200, "FILE_DELETE"),
        (0x400, "EA_CHANGE"),
        (0x800, "SECURITY_CHANGE"),
        (0x1000, "RENAME_OLD_NAME"),
        (0x2000, "RENAME_NEW_NAME"),
        (0x4000, "INDEXABLE_CHANGE"),
        (0x8000, "BASIC_INFO_CHANGE"),
        (0x10000, "HARD_LINK_CHANGE"),
        (0x20000, "COMPRESSION_CHANGE"),
        (0x40000, "ENCRYPTION_CHANGE"),
        (0x80000, "OBJECT_ID_CHANGE"),
        (0x100000, "REPARSE_POINT_CHANGE"),
        (0x200000, "STREAM_CHANGE"),
        (0x80000000, "CLOSE"),
    ];
    let s = F
        .iter()
        .filter(|(f, _)| v & f != 0)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(" | ");
    if s.is_empty() {
        format!("0x{v:08X}")
    } else {
        s
    }
}
fn attrs_text(v: u32) -> String {
    let mut x = Vec::new();
    for (f, n) in [
        (1, "READONLY"),
        (2, "HIDDEN"),
        (4, "SYSTEM"),
        (0x10, "DIRECTORY"),
        (0x20, "ARCHIVE"),
        (0x400, "REPARSE_POINT"),
        (0x1000, "OFFLINE"),
    ] {
        if v & f != 0 {
            x.push(n)
        }
    }
    x.join(" | ")
}
fn usn_schema(c: &Connection) -> Result<()> {
    c.execute_batch("CREATE TABLE IF NOT EXISTS journal_extents(
        volume_letter TEXT, stream_offset INTEGER, usn INTEGER, frn TEXT, parent_frn TEXT,
        reason TEXT, source_info TEXT, remaining_extents INTEGER, extent_number INTEGER,
        file_offset INTEGER, byte_length INTEGER, PRIMARY KEY(volume_letter,stream_offset,extent_number))")?;
    c.execute_batch("PRAGMA journal_mode=WAL;CREATE TABLE IF NOT EXISTS journal_events(volume_letter TEXT,filename TEXT,usn INTEGER,major_version INTEGER,frn TEXT,parent_frn TEXT,timestamp TEXT,reason TEXT,source_info TEXT,security_id INTEGER,file_attributes TEXT,record_length INTEGER,parsed_at TEXT,PRIMARY KEY(volume_letter,usn));")?;
    Ok(())
}

struct UsnRow {
    len: usize,
    major: u16,
    frn: String,
    parent: String,
    usn: i64,
    timestamp: Option<String>,
    reason: u32,
    source: u32,
    security: u32,
    attrs: u32,
    name: String,
}
fn reference(data: &[u8], offset: usize, wide: bool) -> Option<String> {
    if wide {
        let id = u128::from_le_bytes(data.get(offset..offset + 16)?.try_into().ok()?);
        Some(format!("0x{id:032x}"))
    } else {
        let id = u64le(data, offset)?;
        Some(format!("{}-{}", id & 0x0000_ffff_ffff_ffff, id >> 48))
    }
}

// V4 stores changed byte ranges. It cannot supply a name or a timestamp.
fn extents(
    tx: &rusqlite::Transaction<'_>,
    record: &[u8],
    volume: &str,
    offset: u64,
) -> Result<usize> {
    if record.len() < 64 {
        return Ok(0);
    }
    let n = u16le(record, 60).unwrap() as usize;
    let size = u16le(record, 62).unwrap() as usize;
    if n == 0 || size < 16 || 64 + n * size > record.len() {
        return Ok(0);
    }
    let id = reference(record, 8, true);
    let parent = reference(record, 24, true);
    let mut count = 0;
    for index in 0..n {
        let pos = 64 + size * index;
        count += tx.execute(
            "INSERT OR IGNORE INTO journal_extents VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            params![
                volume,
                offset,
                i64le(record, 40),
                id,
                parent,
                reason_text(u32le(record, 48).unwrap()),
                format!("0x{:08X}", u32le(record, 52).unwrap()),
                u32le(record, 56),
                index + 1,
                i64le(record, pos),
                i64le(record, pos + 8)
            ],
        )?;
    }
    Ok(count)
}
fn parse_usn_record(record: &[u8]) -> Option<UsnRow> {
    let len = u32le(record, 0)? as usize;
    let major = u16le(record, 4)?;
    if !(60..=65536).contains(&len) || record.len() < len || !matches!(major, 2 | 3) {
        return None;
    }
    let d = if major == 3 { 16 } else { 0 };
    let nlen = u16le(record, 56 + d)? as usize;
    let noff = u16le(record, 58 + d)? as usize;
    let end = noff.checked_add(nlen)?;
    if end > len || noff < 60 + d || !noff.is_multiple_of(2) || !nlen.is_multiple_of(2) {
        return None;
    }
    Some(UsnRow {
        len,
        major,
        frn: reference(record, 8, major == 3)?,
        parent: reference(record, if major == 3 { 24 } else { 16 }, major == 3)?,
        usn: i64le(record, 24 + d)?,
        timestamp: stamp(u64le(record, 32 + d)?),
        reason: u32le(record, 40 + d)?,
        source: u32le(record, 44 + d)?,
        security: u32le(record, 48 + d)?,
        attrs: u32le(record, 52 + d)?,
        name: utf16(record.get(noff..end)?),
    })
}

pub fn parse_usn(input: &Path, output: &Path, volume: &str) -> Result<usize> {
    parse_usn_with_mft(input, output, volume, None)
}

pub fn parse_usn_with_mft(
    input: &Path,
    output: &Path,
    volume: &str,
    mft: Option<&Path>,
) -> Result<usize> {
    let dirs = mft.map(mft::directories).transpose()?;
    let mut reader = BufReader::with_capacity(1024 * 1024, File::open(input)?);
    let mut pending = Vec::with_capacity(1024 * 1024 + 65536);
    let mut chunk = vec![0u8; 1024 * 1024];
    let mut db = Connection::open(output)?;
    usn_schema(&db)?;
    let tx = db.transaction()?;
    tx.execute_batch("CREATE TABLE journal_paths(volume_letter TEXT,usn INTEGER,reconstructed_path TEXT,path_status TEXT,PRIMARY KEY(volume_letter,usn)) WITHOUT ROWID;
        CREATE TABLE journal_source(journal_path TEXT,mft_path TEXT)")?;
    tx.execute(
        "INSERT INTO journal_source VALUES(?,?)",
        params![input.to_string_lossy(), mft.map(|p| p.to_string_lossy())],
    )?;
    let mut insert =
        tx.prepare("INSERT OR IGNORE INTO journal_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
    let mut paths = tx.prepare("INSERT INTO journal_paths VALUES(?,?,?,?)")?;
    let mut count = 0;
    let mut consumed = 0u64;
    let mut skipped = 0;
    loop {
        let read = reader.read(&mut chunk)?;
        if read > 0 {
            pending.extend_from_slice(&chunk[..read])
        }
        let mut at = 0usize;
        while pending.len().saturating_sub(at) >= 60 {
            let len = u32le(&pending, at).unwrap_or(0) as usize;
            let major = u16le(&pending, at + 4).unwrap_or(0);
            if (60..=65536).contains(&len) && matches!(major, 2..=4) {
                if pending.len() - at < len {
                    break;
                }
                if major == 4 {
                    let added = extents(&tx, &pending[at..at + len], volume, consumed + at as u64)?;
                    count += added;
                    if added == 0 {
                        skipped += 1;
                    }
                    at += len;
                    continue;
                }
                if let Some(row) = parse_usn_record(&pending[at..at + len]) {
                    let added = insert.execute(params![
                        volume,
                        row.name,
                        row.usn,
                        row.major,
                        row.frn,
                        row.parent,
                        row.timestamp,
                        reason_text(row.reason),
                        format!("0x{:08X}", row.source),
                        row.security,
                        attrs_text(row.attrs),
                        row.len,
                        time::now()
                    ])?;
                    count += added;
                    if let Some(dirs) = dirs.as_ref().filter(|_| added > 0 && row.major == 2) {
                        let parent = u64le(&pending, at + 16).unwrap();
                        let (path, status) = mft::resolve(dirs, volume, parent, &row.name);
                        paths.execute(params![volume, row.usn, path, status])?;
                    }
                    at += len;
                    continue;
                }
            }
            at += 8
        }
        if at > 0 {
            consumed += at as u64;
            pending.drain(..at);
        }
        if read == 0 {
            break;
        }
    }
    if skipped > 0 {
        eprintln!("Skipped {skipped} invalid or duplicate USN extent records");
    }
    drop(paths);
    drop(insert);
    tx.commit()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    fn v2(name: &str, usn: i64) -> Vec<u8> {
        let wide = name
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let len = (60 + wide.len() + 7) & !7;
        let mut b = vec![0u8; len];
        b[0..4].copy_from_slice(&(len as u32).to_le_bytes());
        b[4..6].copy_from_slice(&2u16.to_le_bytes());
        b[8..16].copy_from_slice(&42u64.to_le_bytes());
        b[16..24].copy_from_slice(&5u64.to_le_bytes());
        b[24..32].copy_from_slice(&usn.to_le_bytes());
        b[40..44].copy_from_slice(&0x100u32.to_le_bytes());
        b[52..56].copy_from_slice(&0x20u32.to_le_bytes());
        b[56..58].copy_from_slice(&(wide.len() as u16).to_le_bytes());
        b[58..60].copy_from_slice(&60u16.to_le_bytes());
        b[60..60 + wide.len()].copy_from_slice(&wide);
        b
    }
    #[test]
    fn parses_v2_and_rejects_truncation() {
        let record = v2("created.txt", 123);
        assert_eq!(parse_usn_record(&record).unwrap().name, "created.txt");
        assert!(parse_usn_record(&record[..40]).is_none());
    }
    #[test]
    fn v3_preserves_wide_ids_and_v4_keeps_extents_out_of_named_events() {
        let mut v3 = v2("a.txt", 77);
        v3.splice(8..24, [0u8; 32]);
        let len = v3.len() as u32;
        v3[..4].copy_from_slice(&len.to_le_bytes());
        v3[4] = 3;
        v3[23] = 0xab;
        v3[74] = 76;
        let row = parse_usn_record(&v3).unwrap();
        assert_eq!(row.frn, "0xab000000000000000000000000000000");
        assert_eq!((row.name.as_str(), row.usn, row.reason), ("a.txt", 77, 256));
        v3[74] = 60;
        assert!(parse_usn_record(&v3).is_none());
        let mut v4 = [0u8; 80];
        v4[0] = 80;
        v4[4] = 4;
        v4[40] = 78;
        v4[60] = 1;
        v4[62] = 16;
        v4[65] = 1;
        v4[73] = 2;
        assert!(parse_usn_record(&v4).is_none());
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("test.db");
        let input = root.path().join("$J");
        fs::write(&input, v4).unwrap();
        assert_eq!(parse_usn(&input, &out, "D:").unwrap(), 1);
        let db = Connection::open(out).unwrap();
        assert_eq!(db.query_row("SELECT count(*) FROM journal_extents WHERE usn=78 AND file_offset=256 AND byte_length=512",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        assert_eq!(
            db.query_row("SELECT count(*) FROM journal_events", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    #[test]
    fn streams_multiple_records() {
        let root = std::env::temp_dir().join(format!("vamparser-usn-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        let input = root.join("$J");
        let output = root.join("usn.db");
        let mut data = v2("one.txt", 1);
        data.extend(v2("two.txt", 2));
        fs::write(&input, data).unwrap();
        assert_eq!(parse_usn(&input, &output, "C:").unwrap(), 2);
        let db = Connection::open(output).unwrap();
        let count: i64 = db
            .query_row("SELECT count(*) FROM journal_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);
        drop(db);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn malformed_mft_produces_no_rows() {
        let root = std::env::temp_dir().join(format!("vamparser-mft-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        let input = root.join("$MFT");
        fs::write(&input, vec![0u8; 1024]).unwrap();
        let output = root.join("mft.db");
        assert_eq!(parse_mft(&input, &output, "C:", None).unwrap(), 0);
        let db = Connection::open(output).unwrap();
        let count: i64 = db
            .query_row("SELECT count(*) FROM mft_records", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        drop(db);
        fs::remove_dir_all(root).unwrap();
    }
}
