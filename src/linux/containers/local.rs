//! Docker's local log driver stores protobuf messages between two equal
//! big-endian lengths. Stop at a broken boundary instead of carving payloads.
use super::*;
use prost::Message;

#[derive(Clone, PartialEq, Message)]
struct LocalEntry {
    #[prost(string, tag = "1")]
    source: String,
    #[prost(int64, optional, tag = "2")]
    time_nano: Option<i64>,
    #[prost(bytes = "vec", tag = "3")]
    line: Vec<u8>,
    #[prost(bool, tag = "4")]
    partial: bool,
    #[prost(message, optional, tag = "5")]
    metadata: Option<Partial>,
}

#[derive(Clone, PartialEq, Message)]
struct Partial {
    #[prost(bool, tag = "1")]
    last: bool,
    #[prost(string, tag = "2")]
    id: String,
    #[prost(int32, tag = "3")]
    ordinal: i32,
}

fn complete(reader: &mut impl Read, buf: &mut [u8]) -> Result<bool> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn read(db: &Connection, path: &Path, r: &LogSource<'_>) -> Result<usize> {
    let mut file = BufReader::new(File::open(path)?);
    let gzip = file.fill_buf()?.starts_with(&[0x1f, 0x8b]);
    ensure!(
        gzip || !input_name(path).ends_with(".gz"),
        "Invalid gzip header"
    );
    let stream: Box<dyn Read> = if gzip {
        Box::new(MultiGzDecoder::new(file))
    } else {
        Box::new(file)
    };
    let mut input = BufReader::with_capacity(128 * 1024, stream);
    db.execute_batch(
        "ALTER TABLE linux_container_logs ADD COLUMN expanded_offset INTEGER;
        ALTER TABLE linux_container_logs ADD COLUMN partial_id TEXT;
        ALTER TABLE linux_container_logs ADD COLUMN ordinal INTEGER;",
    )?;
    let mut insert=db.prepare("INSERT INTO linux_container_logs(source_path,scope,line,kind,container_id,original_time,time_utc,stream,fragment,message,expanded_offset,partial_id,ordinal)
        VALUES(?,?,?,'docker_local_log',?,?,?,?,?,?,?,?,?)")?;
    let (mut count, mut skipped, mut undated, mut parts, mut offset, mut frame) =
        (0, 0, 0, 0, 0u64, 0u64);
    let mut damaged = false;
    let mut payload = vec![];
    while !input.fill_buf()?.is_empty() {
        let mut size = [0u8; 4];
        let mut footer = [0u8; 4];
        frame += 1;
        if !complete(&mut input, &mut size)? {
            damaged = true;
            break;
        }
        let len = u32::from_be_bytes(size) as u64;
        if len == 0 || len > MAX_LINE {
            damaged = true;
            break;
        }
        ensure!(
            offset + len + 8 <= MAX_EXPANDED,
            "Expanded Docker log exceeds 4 GiB"
        );
        payload.resize(len as usize, 0);
        if !complete(&mut input, &mut payload)?
            || !complete(&mut input, &mut footer)?
            || footer != size
        {
            damaged = true;
            break;
        }
        let start = offset;
        offset += len + 8;
        let Ok(entry) = LocalEntry::decode(payload.as_slice()) else {
            skipped += 1;
            continue;
        };
        let Ok(body) = std::str::from_utf8(&entry.line) else {
            skipped += 1;
            continue;
        };
        if !matches!(entry.source.as_str(), "stdout" | "stderr") || body.contains('\0') {
            skipped += 1;
            continue;
        }
        let stamp = entry.time_nano.map(DateTime::<Utc>::from_timestamp_nanos);
        if stamp.is_none() {
            undated += 1
        }
        let metadata = entry.metadata.as_ref();
        let marker = if entry.partial || metadata.is_some() {
            if metadata.is_some_and(|m| m.last) {
                Some("F")
            } else {
                parts += 1;
                Some("P")
            }
        } else {
            None
        };
        count += insert.execute(params![
            path.to_string_lossy(),
            r.scope.to_string_lossy(),
            frame,
            r.id,
            entry.time_nano.map(|t| t.to_string()),
            crate::time::forensic(stamp),
            entry.source,
            marker,
            body,
            start,
            metadata.map(|m| &m.id),
            metadata.map(|m| m.ordinal)
        ])?;
    }
    ensure!(count > 0, "No complete Docker local log entries");
    if damaged {
        ensure!(!gzip, "Damaged compressed Docker log boundary");
        eprintln!("Docker local log stopped at byte {offset}. Later records may be missing.");
        skipped += 1;
    }
    if undated > 0 || skipped > 0 || parts > 0 {
        eprintln!(
            "Docker local log: {undated} unknown times, {skipped} skipped, {parts} partial records"
        )
    }
    db.execute(
        "INSERT INTO linux_log_recovery VALUES(?,0,?,?)",
        params![undated, parts, skipped],
    )?;
    Ok(count)
}
