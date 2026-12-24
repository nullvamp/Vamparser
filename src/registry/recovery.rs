//! Read modern Windows HvLE records into an isolated hive image. Never
//! expose a partially applied log to the Registry reader.
use anyhow::{ensure, Context, Result};
use regf::{calculate_checksum, marvin32_hash, RegistryHive};
use rusqlite::{params, Connection};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

const HEADER: usize = 4096;
const LIMIT: usize = 512 * 1024 * 1024;
// Windows serializes this 64-bit log-entry seed in little-endian order.
// See yarp/RegistryFile.py, MARVIN32_SEED.
const SEED: u64 = 0x82ef4d887a4e55c5;

fn word(b: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(b[pos..pos + 4].try_into().unwrap())
}
fn put(b: &mut [u8], pos: usize, n: u32) {
    b[pos..pos + 4].copy_from_slice(&n.to_le_bytes())
}
fn checksum(b: &mut [u8]) {
    put(b, 508, calculate_checksum(b));
}
fn valid(b: &[u8], kind: u32) -> bool {
    b.len() >= 512
        && &b[..4] == b"regf"
        && word(b, 28) == kind
        && word(b, 508) == calculate_checksum(b)
}

struct Log {
    suffix: &'static str,
    file: fs::File,
    first: u32,
    head: [u8; 512],
}
fn candidate(path: &Path, primary: &[u8], suffix: &'static str) -> Result<Option<Log>> {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    let meta = match fs::symlink_metadata(&name) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    ensure!(
        meta.is_file() && !meta.is_symlink(),
        "Linked or invalid Registry log"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(meta.file_attributes() & 0x400 == 0, "Linked Registry log");
    }
    if meta.len() == 0 {
        return Ok(None);
    }
    let mut file = fs::File::open(name)?;
    let mut head = [0; 512];
    file.read_exact(&mut head)?;
    ensure!(
        valid(&head, 6) && word(&head, 4) == word(&head, 8),
        "Invalid or unsupported {suffix} header"
    );
    let first = word(&head, 4);
    if first < word(primary, 8) {
        return Ok(None);
    }
    ensure!(
        head[20..28] == primary[20..28]
            && head[112..144] == primary[112..144]
            && head[48..112] == primary[48..112]
            && primary[48..144].iter().any(|&v| v != 0),
        "Registry log {suffix} does not match this hive"
    );
    Ok(Some(Log {
        suffix,
        file,
        first,
        head,
    }))
}

fn apply(log: &mut Log, data: &mut Vec<u8>) -> Result<u32> {
    let mut sequence = log.first;
    let mut start = 512;
    let length = log.file.metadata()?.len();
    let mut count = 0;
    while start + 40 <= length {
        let mut head = [0u8; 40];
        log.file.seek(SeekFrom::Start(start))?;
        log.file.read_exact(&mut head)?;
        if &head[..4] != b"HvLE" || word(&head, 12) < sequence {
            break;
        }
        ensure!(
            word(&head, 12) == sequence,
            "Missing transaction inside Registry log"
        );
        let size = word(&head, 4) as usize;
        let span = word(&head, 16) as usize;
        let n = word(&head, 20) as usize;
        ensure!(
            (512..=LIMIT).contains(&size)
                && size.is_multiple_of(512)
                && start + size as u64 <= length
                && (4096..=LIMIT).contains(&span)
                && span.is_multiple_of(4096)
                && n > 0
                && n <= (size - 40) / 520,
            "Invalid Registry log entry size"
        );
        ensure!(
            marvin32_hash(&head[..32], SEED).to_le_bytes() == head[32..40],
            "Invalid HvLE header checksum"
        );
        let mut payload = vec![0; size - 40];
        log.file.read_exact(&mut payload)?;
        ensure!(
            marvin32_hash(&payload, SEED).to_le_bytes() == head[24..32],
            "Invalid HvLE page checksum"
        );
        // Restrict growth to space actually represented by this entry.
        ensure!(
            HEADER + span <= data.len() + size,
            "Registry log expands beyond recorded pages"
        );
        let mut ranges = Vec::with_capacity(n);
        let mut cursor = n * 8;
        for pair in payload[..cursor].as_chunks::<8>().0 {
            let offset = word(pair, 0) as usize;
            let bytes = word(pair, 4) as usize;
            ensure!(
                bytes > 0
                    && bytes.is_multiple_of(512)
                    && offset.is_multiple_of(512)
                    && offset + bytes <= span
                    && cursor + bytes <= payload.len(),
                "Invalid dirty page range"
            );
            ranges.push((offset, offset + bytes, cursor));
            cursor += bytes;
        }
        ranges.sort_unstable();
        ensure!(
            ranges.windows(2).all(|w| w[0].1 <= w[1].0),
            "Overlapping Registry log pages"
        );
        if data.len() < HEADER + span {
            data.resize(HEADER + span, 0)
        }
        for (a, b, p) in ranges {
            data[HEADER + a..HEADER + b].copy_from_slice(&payload[p..p + (b - a)]);
        }
        put(data, 40, span as u32);
        count += 1;
        sequence = sequence
            .checked_add(1)
            .context("Registry sequence wrap is unsupported")?;
        start += size as u64;
    }
    ensure!(count > 0, "No usable records in {}", log.suffix);
    data[12..20].copy_from_slice(&log.head[12..20]);
    data[36..40].copy_from_slice(&log.head[36..40]);
    put(data, 4, sequence - 1);
    put(data, 8, sequence - 1);
    checksum(data);
    Ok(count)
}

fn replay(input: &Path, primary: &[u8]) -> Result<(RegistryHive, String, Vec<u8>)> {
    let mut logs = Vec::new();
    for suffix in [".LOG1", ".LOG2"] {
        if let Some(log) = candidate(input, primary, suffix)? {
            logs.push(log)
        }
    }
    logs.sort_by_key(|l| l.first);
    let first = logs
        .first()
        .context("No matching modern transaction log")?
        .first;
    let mut next = first;
    let mut summary = Vec::new();
    let mut image = primary.to_owned();
    for mut log in logs {
        ensure!(log.first == next, "Gap or overlap between Registry logs");
        let records = apply(&mut log, &mut image)?;
        next = log.first + records;
        summary.push(format!("{} {}–{}", log.suffix, log.first, next - 1));
    }
    let parsed = RegistryHive::from_bytes(image.clone())?;
    parsed.root_key()?;
    let mut msg = format!("Registry log replay in memory ({})", summary.join(", "));
    if first > word(primary, 4) {
        msg.push_str(". Log starts after the hive header sequence. Earlier changes may be missing");
    }
    Ok((parsed, msg, image))
}

pub(super) fn load(input: &Path) -> Result<(RegistryHive, String, Vec<u8>)> {
    let original = fs::read(input)?;
    ensure!(
        original.len() >= HEADER && valid(&original, 0),
        "Invalid primary hive header or checksum"
    );
    if word(&original, 4) == word(&original, 8) {
        return Ok((
            RegistryHive::from_bytes(original.clone())?,
            "Clean hive".into(),
            original,
        ));
    }
    let result = match replay(input, &original) {
        Ok(v) => v,
        Err(e) => (
            RegistryHive::from_bytes(original.clone())?,
            format!("Dirty hive read without replay. Recent changes may be missing ({e})"),
            original,
        ),
    };
    eprintln!("{}", result.1);
    Ok(result)
}

pub(super) fn record(db: &Connection, input: &Path, summary: &str) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS registry_recovery(source_path TEXT PRIMARY KEY, recovery_status TEXT)")?;
    db.execute(
        "INSERT OR REPLACE INTO registry_recovery VALUES(?,?)",
        params![input.to_string_lossy(), summary],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replays_verified_pages_on_a_copy_and_ignores_clean_hive_logs() {
        let dir = tempfile::tempdir().unwrap();
        let hive = dir.path().join("NTUSER.DAT");
        let side = dir.path().join("NTUSER.DAT.LOG2");
        let build = |root: &str| {
            let mut data = regf::HiveBuilder::new_with_name(root).build().unwrap();
            put(&mut data, 4, 5);
            put(&mut data, 8, 4);
            data[48] = 65;
            checksum(&mut data);
            data
        };
        let mut old = build("OldKey");
        let new = build("NewKey");
        let mut log = old[..512].to_vec();
        put(&mut log, 4, 4);
        put(&mut log, 28, 6);
        checksum(&mut log);
        let size = new.len() - HEADER;
        let mut entry = vec![0; size + 512];
        entry[..4].copy_from_slice(b"HvLE");
        put(&mut entry, 4, size as u32 + 512);
        put(&mut entry, 12, 4);
        put(&mut entry, 16, size as u32);
        put(&mut entry, 20, 1);
        put(&mut entry, 44, size as u32);
        entry[48..48 + size].copy_from_slice(&new[HEADER..]);
        let h1 = marvin32_hash(&entry[40..], SEED);
        entry[24..32].copy_from_slice(&h1.to_le_bytes());
        let h2 = marvin32_hash(&entry[..32], SEED);
        entry[32..40].copy_from_slice(&h2.to_le_bytes());
        log.extend(entry);
        fs::write(&hive, &old).unwrap();
        fs::write(&side, &log).unwrap();
        let (recovered, status, _) = load(&hive).unwrap();
        assert!(status.contains(".LOG2"));
        assert_eq!(recovered.root_key().unwrap().name(), "NewKey");
        assert_eq!(fs::read(&hive).unwrap(), old);
        assert_eq!(fs::read(&side).unwrap(), log);
        log[580] ^= 1;
        fs::write(&side, &log).unwrap();
        let (original, status, _) = load(&hive).unwrap();
        assert!(status.contains("page checksum"));
        assert_eq!(original.root_key().unwrap().name(), "OldKey");
        put(&mut old, 8, 5);
        checksum(&mut old);
        fs::write(&hive, &old).unwrap();
        assert_eq!(load(&hive).unwrap().1, "Clean hive");
    }
    #[test]
    fn bad_pages_do_not_override_the_primary() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("NTUSER.DAT");
        let mut data = regf::HiveBuilder::new_with_name("ROOT").build().unwrap();
        put(&mut data, 4, 3);
        put(&mut data, 8, 2);
        data[48] = 65;
        checksum(&mut data);
        fs::write(&path, &data).unwrap();
        let mut log = data[..512].to_vec();
        put(&mut log, 4, 2);
        put(&mut log, 28, 6);
        checksum(&mut log);
        log.resize(1536, 0);
        log[512..516].copy_from_slice(b"HvLE");
        put(&mut log, 516, 1024);
        put(&mut log, 524, 2);
        put(&mut log, 528, 4096);
        put(&mut log, 532, 1);
        put(&mut log, 556, 512);
        fs::write(temp.path().join("NTUSER.DAT.LOG1"), &log).unwrap();
        assert!(load(&path).unwrap().1.contains("checksum"));
        assert_eq!(fs::read(path).unwrap(), data);
    }
}
