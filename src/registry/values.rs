//! Reassemble segmented Registry data from the same in-memory image that
//! supplied the keys. The underlying reader includes cell padding in big values.
use anyhow::{ensure, Context, Result};
use regf::hive::RegistryValueEntry;

fn word(data: &[u8], pos: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        data.get(pos..pos + 4)
            .context("Missing Registry offset")?
            .try_into()?,
    ))
}
fn cell(image: &[u8], offset: u32) -> Result<&[u8]> {
    let at = 4096 + offset as usize;
    let raw = word(image, at)? as i32;
    ensure!(
        raw <= -4 && raw % 8 == 0,
        "Missing or unallocated Registry cell"
    );
    image
        .get(at + 4..at + raw.unsigned_abs() as usize)
        .context("Truncated Registry cell")
}
const SEGMENT: usize = 16_344;
fn read(image: &[u8], offset: u32, size: usize) -> Result<Vec<u8>> {
    let data = cell(image, offset)?;
    if size <= data.len() {
        return Ok(data[..size].to_vec());
    }
    ensure!(
        size > SEGMENT && size <= image.len() && data.starts_with(b"db") && data.len() >= 8,
        "Truncated Registry value"
    );
    let n = u16::from_le_bytes(data[2..4].try_into()?) as usize;
    ensure!(
        n == size.div_ceil(SEGMENT),
        "Invalid Registry segment count"
    );
    let list = cell(image, word(data, 4)?)?;
    ensure!(list.len() >= 4 * n, "Truncated Registry segment list");
    let mut bytes = Vec::with_capacity(size);
    let mut seen = std::collections::HashSet::new();
    for i in 0..n {
        let pointer = word(list, i * 4)?;
        ensure!(seen.insert(pointer), "Repeated Registry segment");
        let segment = cell(image, pointer)?;
        bytes.extend_from_slice(
            segment
                .get(..SEGMENT.min(size - bytes.len()))
                .context("Truncated Registry data segment")?,
        );
    }
    Ok(bytes)
}

pub(super) fn raw(image: &[u8], v: &RegistryValueEntry<'_>) -> Result<Vec<u8>> {
    let size = v.data_size() as usize;
    if size == 0 || v.raw_value().is_data_resident() {
        return Ok(v.raw_data()?);
    }
    read(image, v.raw_value().data_offset, size)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strips_padding_and_checks_bounds() {
        let mut b = vec![0u8; 4096 + 32 + 16352 + 16];
        let mut put = |at: usize, v: i32| b[4096 + at..4100 + at].copy_from_slice(&v.to_le_bytes());
        put(0, -16);
        put(8, 16);
        put(16, -16);
        put(20, 32);
        put(24, 16384);
        put(32, -16352);
        put(16384, -16);
        b[4100..4104].copy_from_slice(b"db\x02\x00");
        b[4096 + 16380..4096 + 16384].fill(0xff);
        b[4096 + 16388..4096 + 16391].copy_from_slice(b"end");
        let out = read(&b, 0, SEGMENT + 3).unwrap();
        assert_eq!(&out[SEGMENT - 1..], b"\0end");
        assert!(read(&b[..b.len() - 1], 0, SEGMENT + 3).is_err());
        assert!(read(&b, 0, SEGMENT * 3).is_err());
    }
}
