use super::*;
use std::collections::{HashMap, HashSet};

const INDEX_MASK: u64 = 0x0000_ffff_ffff_ffff;
const ROOT: u64 = 5;

fn mft_schema(c: &Connection) -> Result<()> {
    c.execute_batch("PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS mft_records(record_number INTEGER,file_name TEXT,volume_letter TEXT,extension TEXT,file_size INTEGER,in_use INTEGER,is_directory INTEGER,flags INTEGER,mft_sequence_number INTEGER,has_ads INTEGER DEFAULT 0,ads_count INTEGER DEFAULT 0,created_time TIMESTAMP,modified_time TIMESTAMP,accessed_time TIMESTAMP,mft_modified_time TIMESTAMP,file_attributes INTEGER,reconstructed_path TEXT,path_status TEXT,source_offset INTEGER,base_reference TEXT,PRIMARY KEY(record_number,volume_letter));
    CREATE TABLE IF NOT EXISTS mft_standard_info(record_number INTEGER,file_name TEXT,volume_letter TEXT,created TIMESTAMP,modified TIMESTAMP,accessed TIMESTAMP,mft_modified TIMESTAMP,flags INTEGER,max_versions INTEGER,version_number INTEGER,class_id INTEGER,owner_id INTEGER,security_id INTEGER,quota_charged INTEGER,usn INTEGER);
    CREATE TABLE IF NOT EXISTS mft_file_names(record_number INTEGER,file_name TEXT,volume_letter TEXT,parent_record INTEGER,parent_sequence INTEGER,namespace INTEGER,created TIMESTAMP,modified TIMESTAMP,accessed TIMESTAMP,mft_modified TIMESTAMP,reconstructed_path TEXT,path_status TEXT,is_primary INTEGER,allocated_size INTEGER,real_size INTEGER,flags INTEGER);
    CREATE TABLE IF NOT EXISTS mft_data_attributes(record_number INTEGER,file_name TEXT,volume_letter TEXT,attribute_name TEXT,resident INTEGER,size INTEGER,data_type TEXT DEFAULT 'Default');
    CREATE TABLE mft_zone_identifiers(stream_rowid INTEGER PRIMARY KEY,attribute_id INTEGER,zone_id INTEGER,host_url TEXT,referrer_url TEXT,zone_text TEXT,status TEXT,source_path TEXT,sha256 TEXT);
    CREATE TABLE mft_source(source_path TEXT,record_size INTEGER,skipped INTEGER);
    CREATE INDEX idx_mft_fn ON mft_file_names(record_number,volume_letter);
    CREATE INDEX idx_mft_data ON mft_data_attributes(record_number,volume_letter);
    CREATE INDEX IF NOT EXISTS idx_mft_records_filename ON mft_records(file_name);
    CREATE INDEX IF NOT EXISTS idx_mft_records_extension ON mft_records(extension);
    CREATE INDEX IF NOT EXISTS idx_mft_filenames_parent ON mft_file_names(parent_record);")?;
    Ok(())
}

struct Name {
    parent: u64,
    text: String,
    namespace: u8,
    times: [Option<String>; 4],
    allocated: u64,
    real: u64,
    flags: u32,
}
impl Name {
    fn priority(&self) -> u8 {
        match self.namespace {
            1 | 3 => 0,
            0 => 1,
            _ => 2,
        }
    }
}
struct Stream {
    name: String,
    instance: u16,
    zone: Option<zone::Zone>,
    resident: bool,
    size: u64,
}
#[derive(Default)]
struct Record {
    id: u64,
    seq: u16,
    flags: u16,
    base: u64,
    standard: Option<Vec<u8>>,
    names: Vec<Name>,
    streams: Vec<Stream>,
}
fn times(v: &[u8]) -> [Option<String>; 4] {
    // NTFS FILETIME has seven fractional digits. Keep the last tick for SI/FN comparisons.
    [0, 8, 24, 16].map(|off| {
        let dt = time::filetime(u64le(v, off)?)?;
        Some(format!(
            "{}.{:07} UTC",
            dt.format("%Y-%m-%d %H:%M:%S"),
            dt.timestamp_subsec_nanos() / 100
        ))
    })
}
fn decode(raw: &mut [u8], slot: u64, dirs_only: bool) -> Option<Record> {
    if raw.get(..4)? != b"FILE" || !apply_fixup(raw) || u32le(raw, 28)? as usize != raw.len() {
        return None;
    }
    let b = raw.get(..u32le(raw, 24)? as usize)?;
    let mut at = u16le(b, 20)? as usize;
    if at < 42 || at < usize::from(u16le(b, 4)?) + 2 * usize::from(u16le(b, 6)?) {
        return None;
    }
    let mut row = Record {
        id: if u16le(b, 4)? >= 48 {
            u64::from(u32le(b, 44)?)
        } else {
            slot
        },
        seq: u16le(b, 16)?,
        flags: u16le(b, 22)?,
        base: u64le(b, 32)?,
        ..Record::default()
    };
    // Some older headers do not store the record number.
    if row.id == 0 {
        row.id = slot
    }
    loop {
        let kind = u32le(b, at)?;
        if kind == 0xffff_ffff {
            break;
        }
        let len = u32le(b, at + 4)? as usize;
        if len < 24 || !len.is_multiple_of(8) {
            return None;
        }
        let a = b.get(at..at + len)?;
        at += len;
        if dirs_only && kind != 0x30 {
            continue;
        }
        let resident = match a[8] {
            0 => true,
            1 if len >= 64 => false,
            _ => return None,
        };
        let header = if resident { 24 } else { 64 };
        let name_end = if a[9] == 0 {
            header
        } else {
            let off = u16le(a, 10)? as usize;
            if off < header {
                return None;
            }
            off + usize::from(a[9]) * 2
        };
        let attr_name = if a[9] > 0 {
            utf16(a.get(u16le(a, 10)? as usize..name_end)?)
        } else {
            String::new()
        };
        let value = if resident {
            let off = u16le(a, 20)? as usize;
            if off < name_end {
                return None;
            }
            a.get(off..off + u32le(a, 16)? as usize)?
        } else {
            &[]
        };
        match kind {
            0x10 if value.len() >= 36 => row.standard = Some(value.to_vec()),
            0x30 if value.len() >= 66 => {
                let wide = value.get(66..66 + usize::from(value[64]) * 2)?;
                row.names.push(Name {
                    parent: u64le(value, 0)?,
                    namespace: value[65],
                    text: utf16(wide),
                    times: if dirs_only {
                        Default::default()
                    } else {
                        times(&value[8..])
                    },
                    allocated: u64le(value, 40)?,
                    real: u64le(value, 48)?,
                    flags: u32le(value, 56)?,
                });
            }
            // A continuation extent isn't a second stream.
            0x80 if resident || u64le(a, 16)? == 0 => row.streams.push(Stream {
                instance: u16le(a, 14)?,
                zone: attr_name
                    .eq_ignore_ascii_case("Zone.Identifier")
                    .then(|| zone::Zone::read(resident.then_some(value))),
                name: attr_name,
                resident,
                size: if resident {
                    value.len() as u64
                } else {
                    u64le(a, 48)?
                },
            }),
            _ => (),
        }
    }
    row.names.sort_by_key(Name::priority);
    Some(row)
}

struct Directory {
    seq: u16,
    parent: u64,
    name: String,
    active: bool,
    ambiguous: bool,
}
pub(super) struct Directories(HashMap<u64, Directory>);

fn record_size(input: &Path) -> Result<usize> {
    let mut head = Vec::new();
    File::open(input)?.take(64 * 1024).read_to_end(&mut head)?;
    for (i, b) in head.chunks(1024).enumerate() {
        if !b.starts_with(b"FILE") {
            continue;
        }
        if let Some(size @ (1024 | 4096)) = u32le(b, 28) {
            if (i * 1024).is_multiple_of(size as usize) {
                return Ok(size as usize);
            }
        }
    }
    Ok(1024)
}
fn visit(
    input: &Path,
    size: usize,
    dirs_only: bool,
    mut save: impl FnMut(Record, u64) -> Result<()>,
) -> Result<usize> {
    let mut file = BufReader::with_capacity(1024 * 1024, File::open(input)?);
    let bytes = file.get_ref().metadata()?.len();
    let mut buf = vec![0u8; size];
    let mut invalid = usize::from(!bytes.is_multiple_of(size as u64));
    for slot in 0..bytes / size as u64 {
        file.read_exact(&mut buf)?;
        if dirs_only && buf[22] & 2 == 0 {
            continue;
        }
        if buf[..4] == [0; 4] && buf.iter().all(|&b| b == 0) {
            continue;
        }
        if let Some(row) = decode(&mut buf, slot, dirs_only) {
            save(row, slot * size as u64)?
        } else {
            invalid += 1
        }
    }
    Ok(invalid)
}
pub(super) fn directories(input: &Path) -> Result<Directories> {
    let mut dirs = HashMap::new();
    visit(input, record_size(input)?, true, |mut r, _| {
        if r.base == 0 && r.flags & 2 != 0 && !r.names.is_empty() {
            let first = r.names.remove(0);
            let ambiguous = r
                .names
                .iter()
                .any(|n| n.namespace != 2 && (n.parent != first.parent || n.text != first.text));
            dirs.entry(r.id)
                .and_modify(|dir: &mut Directory| dir.ambiguous = true)
                .or_insert(Directory {
                    seq: r.seq,
                    parent: first.parent,
                    name: first.text,
                    active: r.flags & 1 != 0,
                    ambiguous,
                });
        }
        Ok(())
    })?;
    Ok(Directories(dirs))
}
fn valid_part(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.contains(['\\', '/', '\0', '\u{fffd}'])
}
pub(super) fn resolve(
    dirs: &Directories,
    volume: &str,
    mut parent: u64,
    name: &str,
) -> (Option<String>, &'static str) {
    if !valid_part(name) {
        return (None, "invalid name");
    }
    let mut parts = vec![name];
    let mut seen = HashSet::new();
    for _ in 0..128 {
        let id = parent & INDEX_MASK;
        if !seen.insert(id) {
            return (None, "parent cycle");
        }
        let Some(d) = dirs.0.get(&id) else {
            return (None, "missing parent");
        };
        if d.seq == 0 || d.seq != (parent >> 48) as u16 {
            return (None, "parent sequence mismatch");
        }
        if !d.active {
            return (None, "deleted parent");
        }
        if d.ambiguous {
            return (None, "ambiguous parent");
        }
        if id == ROOT {
            parts.reverse();
            return (
                Some(format!(r"{}\{}", volume, parts.join("\\"))),
                "MFT snapshot",
            );
        }
        if !valid_part(&d.name) {
            return (None, "invalid parent name");
        }
        parts.push(&d.name);
        parent = d.parent;
    }
    (None, "depth limit")
}

pub fn parse_mft(
    input: &Path,
    output: &Path,
    volume: &str,
    manifest: Option<&Path>,
) -> Result<usize> {
    let size = record_size(input)?;
    let dirs = directories(input)?;
    let mut db = Connection::open(output)?;
    mft_schema(&db)?;
    let tx = db.transaction()?;
    let mut count = 0;
    let mut extensions = 0;
    let skipped = {
        let mut records =
            tx.prepare("INSERT INTO mft_records VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
        let mut info =
            tx.prepare("INSERT INTO mft_standard_info VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
        let mut names =
            tx.prepare("INSERT INTO mft_file_names VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
        let mut data = tx.prepare("INSERT INTO mft_data_attributes VALUES(?,?,?,?,?,?,?)")?;
        let mut zones =
            tx.prepare("INSERT INTO mft_zone_identifiers VALUES(?,?,?,?,?,?,?,NULL,NULL)")?;
        visit(input, size, false, |r, offset| {
            let mut path = None;
            let mut status = "no filename";
            if r.base != 0 {
                extensions += 1;
                status = "extension segment"
            }
            let name = r.names.first().map_or("", |n| n.text.as_str());
            for (i, n) in r.names.iter().enumerate() {
                let (full, state) = if r.base != 0 {
                    (None, "extension segment")
                } else if r.id == ROOT && r.flags & 3 == 3 && n.text == "." {
                    (Some(format!("{volume}\\")), "MFT root")
                } else {
                    resolve(&dirs, volume, n.parent, &n.text)
                };
                let t = &n.times;
                names.execute(params![
                    r.id,
                    n.text,
                    volume,
                    n.parent & INDEX_MASK,
                    n.parent >> 48,
                    n.namespace,
                    t[0],
                    t[1],
                    t[2],
                    t[3],
                    full,
                    state,
                    i == 0,
                    n.allocated,
                    n.real,
                    n.flags
                ])?;
                if i == 0 {
                    path = full;
                    status = state
                }
            }
            let mut file_size = r.names.first().map_or(0, |n| n.real);
            let mut ads = 0;
            for stream in &r.streams {
                let kind = if stream.name.is_empty() {
                    file_size = stream.size;
                    "Default"
                } else {
                    ads += 1;
                    "ADS"
                };
                data.execute(params![
                    r.id,
                    name,
                    volume,
                    stream.name,
                    stream.resident,
                    stream.size,
                    kind
                ])?;
                if let Some(z) = &stream.zone {
                    zones.execute(params![
                        tx.last_insert_rowid(),
                        stream.instance,
                        z.id,
                        z.host,
                        z.referrer,
                        z.text,
                        z.status
                    ])?;
                }
            }
            let mut t: [Option<String>; 4] = Default::default();
            let mut attrs = None;
            if let Some(si) = &r.standard {
                t = times(si);
                attrs = u32le(si, 32);
                info.execute(params![
                    r.id,
                    name,
                    volume,
                    t[0],
                    t[1],
                    t[2],
                    t[3],
                    attrs,
                    u32le(si, 36),
                    u32le(si, 40),
                    u32le(si, 44),
                    u32le(si, 48),
                    u32le(si, 52),
                    i64le(si, 56),
                    i64le(si, 64)
                ])?;
            }
            let ext = Path::new(name)
                .extension()
                .map(|x| x.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            let base = (r.base != 0).then(|| format!("{}-{}", r.base & INDEX_MASK, r.base >> 48));
            records.execute(params![
                r.id,
                name,
                volume,
                ext,
                file_size,
                r.flags & 1 != 0,
                r.flags & 2 != 0,
                r.flags,
                r.seq,
                ads > 0,
                ads,
                t[0],
                t[1],
                t[2],
                t[3],
                attrs,
                path,
                status,
                offset,
                base
            ])?;
            count += 1;
            Ok(())
        })?
    };
    if skipped > 0 {
        eprintln!("Skipped {skipped} damaged or incomplete MFT records")
    }
    if extensions > 0 {
        eprintln!("Kept {extensions} MFT extension segments separately")
    }
    tx.execute(
        "INSERT INTO mft_source VALUES(?,?,?)",
        params![input.to_string_lossy(), size, skipped],
    )?;
    if let Some(log) = manifest {
        zone::resolve_extracted(&tx, input, log)?;
    }
    tx.commit()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn reference(id: u64) -> u64 {
        (1 << 48) | id
    }
    fn directory(name: &str, parent: u64) -> Directory {
        Directory {
            seq: 1,
            name: name.into(),
            parent: reference(parent),
            active: true,
            ambiguous: false,
        }
    }
    #[test]
    fn paths_require_intact_ancestry() {
        let mut dirs = Directories(HashMap::from([
            (5, directory(".", 5)),
            (10, directory("Users", 5)),
            (11, directory("Public", 10)),
        ]));
        let path = || resolve(&dirs, "D:", reference(11), "Readme.txt");
        assert_eq!(path().0.as_deref(), Some(r"D:\Users\Public\Readme.txt"));
        assert_eq!(
            resolve(&dirs, "", reference(11), "a").0.as_deref(),
            Some(r"\Users\Public\a")
        );
        assert_eq!(resolve(&dirs, "", 11, "a").1, "parent sequence mismatch");
        assert_eq!(resolve(&dirs, "", reference(12), "a").1, "missing parent");
        dirs.0.get_mut(&10).unwrap().parent = reference(11);
        assert_eq!(resolve(&dirs, "", reference(11), "a").1, "parent cycle");
        dirs.0.get_mut(&10).unwrap().active = false;
        assert_eq!(resolve(&dirs, "", reference(11), "a").1, "deleted parent");
    }
}
