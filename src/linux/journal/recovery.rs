//! Reconstruct only the top-level entry index in a disposable snapshot.
//! All DATA objects and entries stay at their original byte offsets. The
//! regular reader still has to decode every field before a row is saved.
use super::*;
use std::io::{BufWriter, Seek, SeekFrom, Write};

fn word(bytes: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap())
}

fn candidates(file: File, start: u64, end: u64, compact: bool) -> Result<Vec<(u64, u64)>> {
    let mut reader = BufReader::with_capacity(128 * 1024, file);
    reader.seek(SeekFrom::Start(start))?;
    let mut pos = start;
    let mut found = Vec::new();
    let mut header = [0u8; 16];
    let stride = if compact { 4 } else { 16 };
    let mut payload = [0u8; 48 + 256 * 16];
    while pos + 16 <= end {
        reader.read_exact(&mut header)?;
        let size = word(&header, 8);
        let valid = (1..=7).contains(&header[0])
            && header[2..8] == [0; 6]
            && (16..=end - pos).contains(&size);
        let mut consumed = 16;
        if valid
            && header[0] == 3
            && header[1] == 0
            && (64 + stride..=64 + 256 * stride).contains(&size)
            && (size - 64).is_multiple_of(stride)
        {
            let body = &mut payload[..size as usize - 16];
            reader.read_exact(body)?;
            consumed = size;
            let seq = word(body, 0);
            let time = word(body, 8);
            let mut prev = 0;
            let offsets_ok = body[48..].chunks_exact(stride as usize).all(|item| {
                let off = if compact {
                    u32::from_le_bytes(item.try_into().unwrap()) as u64
                } else {
                    word(item, 0)
                };
                let ok = off >= start && off < pos && off.is_multiple_of(8) && off > prev;
                prev = off;
                ok
            });
            if offsets_ok
                && seq != 0
                && time != 0
                && time <= 253402300799999999
                && body[24..40].iter().any(|b| *b != 0)
            {
                found.push((pos, seq));
            }
        }
        // A torn object can destroy the usual chain of sizes. Resynchronize
        // at an eight-byte boundary instead of trusting a damaged length.
        let next = if valid && (header[0] != 3 || consumed > 16) {
            pos + size.next_multiple_of(8)
        } else {
            pos + 8
        };
        reader.seek_relative((next - pos) as i64 - consumed as i64)?;
        pos = next;
    }
    ensure!(!found.is_empty(), "No intact journal entry objects found");
    Ok(found)
}

fn put(file: &mut File, at: u64, value: u64) -> Result<()> {
    file.seek(SeekFrom::Start(at))?;
    file.write_all(&value.to_le_bytes())?;
    Ok(())
}

pub(super) fn reindex(snapshot: &Path, header: &[u8; 208]) -> Result<Vec<(u64, u64)>> {
    let flags = u32::from_le_bytes(header[12..16].try_into()?);
    ensure!(flags & !31 == 0, "Unsupported journal format");
    let compact = flags & 16 != 0;
    let start = word(header, 88);
    let input = File::open(snapshot)?;
    let len = input.metadata()?.len();
    ensure!(
        start >= 208 && start.is_multiple_of(8) && start < len,
        "Invalid journal header length"
    );
    // Never carve stale objects from the unused space beyond a valid tail.
    let mut end = start.saturating_add(word(header, 96)).min(len);
    let tail = word(header, 136);
    let mut input = input;
    if tail >= start && tail.is_multiple_of(8) && tail.saturating_add(16) <= end {
        input.seek(SeekFrom::Start(tail))?;
        let mut object = [0; 16];
        input.read_exact(&mut object)?;
        let size = word(&object, 8);
        if (1..=7).contains(&object[0]) && (16..=end - tail).contains(&size) {
            end = tail + size;
        }
    }
    let entries = candidates(input, start, end, compact)?;
    let mut file = File::options().write(true).open(snapshot)?;
    let index = len.next_multiple_of(8);
    let width = if compact { 4 } else { 8 };
    let mut tail = index;
    file.seek(SeekFrom::Start(index))?;
    {
        let mut out = BufWriter::new(&mut file);
        let mut remaining = entries.len();
        for chunk in entries.chunks(65536) {
            remaining -= chunk.len();
            let size = 24 + chunk.len() as u64 * width;
            let next = if remaining == 0 { 0 } else { tail + size };
            out.write_all(&6u64.to_le_bytes())?;
            out.write_all(&size.to_le_bytes())?;
            out.write_all(&next.to_le_bytes())?;
            for &(pos, _) in chunk {
                if compact {
                    out.write_all(&u32::try_from(pos)?.to_le_bytes())?;
                } else {
                    out.write_all(&pos.to_le_bytes())?;
                }
            }
            if !size.is_multiple_of(8) {
                out.write_all(&[0; 4])?;
            }
            if next != 0 {
                tail = next;
            }
        }
        out.flush()?;
    }
    let arena = file.metadata()?.len() - start;
    put(&mut file, 96, arena)?;
    put(&mut file, 136, tail)?;
    put(&mut file, 152, entries.len() as u64)?;
    put(&mut file, 176, index)?;
    if start >= 272 {
        put(&mut file, 264, entries.last().unwrap().0)?;
    }
    Ok(entries)
}
