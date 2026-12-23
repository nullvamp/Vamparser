//! Earlier SQLite views are leads. Never replace the live records, interpret
//! uncommitted WAL frames as history or attach a guessed time to a fragment.
use super::{
    columns,
    context::{self, issue, Item},
    copy, has, sidecar, time_utc,
};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OpenFlags};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

fn be(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}
fn short(b: &[u8], at: usize) -> usize {
    u16::from_be_bytes(b[at..at + 2].try_into().unwrap()) as usize
}

fn checksum(b: &[u8], big: bool, mut pair: (u32, u32)) -> (u32, u32) {
    let word = |v: &[u8]| {
        if big {
            be(v, 0)
        } else {
            u32::from_le_bytes(v[..4].try_into().unwrap())
        }
    };
    for part in b.as_chunks::<8>().0 {
        pair.0 = pair.0.wrapping_add(word(part)).wrapping_add(pair.1);
        pair.1 = pair.1.wrapping_add(word(&part[4..])).wrapping_add(pair.0);
    }
    pair
}
fn wal(bytes: &[u8], size: usize) -> Result<Vec<usize>> {
    ensure!(
        bytes.len() >= 32
            && matches!(be(bytes, 0), 0x377f0682 | 0x377f0683)
            && be(bytes, 4) == 3007000
            && be(bytes, 8) as usize == size,
        "Invalid WAL header"
    );
    let big = bytes[3] == 0x83;
    let mut sum = checksum(&bytes[..24], big, (0, 0));
    ensure!(
        sum == (be(bytes, 24), be(bytes, 28)),
        "WAL header checksum failed"
    );
    let mut ends = vec![];
    for (i, frame) in bytes[32..].chunks_exact(size + 24).enumerate() {
        if frame[8..16] != bytes[16..24] || be(frame, 0) == 0 {
            break;
        }
        sum = checksum(&frame[24..], big, checksum(&frame[..8], big, sum));
        if sum != (be(frame, 16), be(frame, 20)) {
            break;
        }
        if be(frame, 4) > 0 {
            ends.push(32 + (i + 1) * (size + 24))
        }
    }
    Ok(ends)
}

fn project(db: &Connection, out: &Connection, input: &Path, view: &str) -> Result<()> {
    let safari = has(db, "history_visits")? && has(db, "history_items")?;
    let firefox = has(db, "moz_places")? && has(db, "moz_historyvisits")?;
    let chrome = has(db, "urls")? && has(db, "visits")?;
    ensure!(
        [safari, firefox, chrome].iter().filter(|v| **v).count() == 1,
        "Unknown history schema"
    );
    let (table, sql) = if safari {
        ("history_visits","SELECT v.id,v.visit_time,u.url FROM history_visits v JOIN history_items u ON u.id=v.history_item")
    } else if firefox {
        ("moz_historyvisits","SELECT v.id,v.visit_date,u.url FROM moz_historyvisits v JOIN moz_places u ON u.id=v.place_id")
    } else {
        (
            "visits",
            "SELECT v.id,v.visit_time,u.url FROM visits v JOIN urls u ON u.id=v.url",
        )
    };
    let mut q = db.prepare(sql)?;
    let mut rows = q.query([])?;
    let mut seen = out.prepare("INSERT OR IGNORE INTO previous_web VALUES(?,?,?,?)")?;
    while let Some(r) = rows.next()? {
        let (Ok(id), Ok(url)) = (r.get::<_, i64>(0), r.get::<_, String>(2)) else {
            continue;
        };
        let (raw, utc) = if safari {
            let Ok(v) = r.get::<_, f64>(1) else { continue };
            (v.to_string(), crate::macos::web::cocoa(Some(v)))
        } else {
            let Ok(v) = r.get::<_, i64>(1) else { continue };
            (v.to_string(), time_utc(Some(v), chrome))
        };
        if url.len() > 65536
            || utc.is_none()
            || seen.execute(params!["visit", id, raw, url])? == 0
            || view.is_empty()
        {
            continue;
        }
        Item{kind:"browser_recovered_visit",locator:format!("{view}, {table}.id={id}"),utc,raw:Some(raw),domain:context::domain(&url),url:Some(url),status:"Recovered",
     detail:"Earlier SQLite view. The visit changed or disappeared. Its removal time and cause are unknown.",..Default::default()}.save(out,input)?;
    }
    if chrome && has(db, "downloads")? {
        let fields = columns(db, "downloads")?;
        let legacy = fields.contains("full_path");
        let path = if legacy { "full_path" } else { "target_path" };
        let src = if fields.contains("url") {
            "url"
        } else if has(db, "downloads_url_chains")? {
            "(SELECT url FROM downloads_url_chains c WHERE c.id=d.id ORDER BY chain_index DESC LIMIT 1)"
        } else {
            "NULL"
        };
        let mut q = db.prepare(&format!(
            "SELECT id,start_time,{path},{src} FROM downloads d"
        ))?;
        let mut rows = q.query([])?;
        while let Some(r) = rows.next()? {
            let (Ok(id), Ok(t), Ok(target)) = (
                r.get::<_, i64>(0),
                r.get::<_, i64>(1),
                r.get::<_, String>(2),
            ) else {
                continue;
            };
            let url: Option<String> = r.get(3)?;
            // Chrome writes redirects after the download row. A later URL
            // or filename for the same transfer is not a second download.
            if seen.execute(params!["download", id, t.to_string(), ""])? == 0 || view.is_empty() {
                continue;
            }
            let utc = if legacy && t > 0 && t < 100_000_000_000 {
                time_utc(t.checked_mul(1_000_000), false)
            } else {
                time_utc(Some(t), true)
            };
            Item {
                kind: "browser_recovered_download",
                locator: format!("{view}, downloads.id={id}"),
                utc,
                raw: Some(t.to_string()),
                domain: url.as_deref().and_then(context::domain),
                url,
                status: "Recovered",
                detail: &target,
                ..Default::default()
            }
            .save(out, input)?;
        }
    }
    Ok(())
}
fn inspect(file: &Path, out: &Connection, input: &Path, label: &str) -> Result<()> {
    let db = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.execute_batch("PRAGMA trusted_schema=OFF;PRAGMA query_only=ON;")?;
    ensure!(
        db.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))? == "ok",
        "Inconsistent database state"
    );
    if !has(&db, "visits")? && !has(&db, "history_visits")? && !has(&db, "moz_historyvisits")? {
        return Ok(());
    }
    project(&db, out, input, label)
}
fn previous(input: &Path, db: &Connection, out: &Connection, page: usize) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let target = tmp.path().join("history");
    let length = input.metadata()?.len() as usize;

    let walfile = sidecar(input, "-wal");
    let journal = sidecar(input, "-journal");
    let relevant = |f: &Path| {
        f.symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.len() > 0)
    };
    if !relevant(&walfile) && !relevant(&journal) {
        return Ok(());
    }
    if length > 1024 * 1024 * 1024 {
        return issue(
            out,
            input,
            "Database exceeds the 1 GiB historical replay limit. Current records remain available.",
        );
    }
    project(db, out, input, "")?;
    copy(input, &target)?;
    if relevant(&walfile) {
        let data = context::sized(&walfile, 128 * 1024 * 1024)?;
        let ends = wal(&data, page)?;
        let budget = (1024 * 1024 * 1024usize / (length + data.len()).max(1)).clamp(1, 64);
        if ends.last().copied() != Some(data.len()) {
            issue(
                out,
                input,
                "WAL tail was incomplete, uncommitted or stale and was skipped",
            )?
        }
        let mut skipped = 0;
        if length > page && inspect(&target, out, input, "Database before WAL").is_err() {
            skipped += 1;
        }
        // SQLite itself already supplied the last committed state. Apply frame
        // images to a separate file in order, stopping at real commit boundaries.
        let mut pos = 32;
        let mut writes = OpenOptions::new().write(true).open(&target)?;
        for (index, end) in ends.iter().take(ends.len().saturating_sub(1)).enumerate() {
            if index >= budget {
                issue(out,input,"Historical WAL scan reached its size or commit limit. Some earlier states were skipped")?;
                break;
            }
            let mut size = 0;
            for frame in data[pos..*end].chunks_exact(24 + page) {
                let n = be(frame, 0) as u64;
                size = be(frame, 4) as u64 * page as u64;
                ensure!(
                    n * page as u64 <= length as u64 + data.len() as u64
                        && size <= length as u64 + data.len() as u64,
                    "Page outside WAL replay limits"
                );
                writes.seek(SeekFrom::Start((n - 1) * page as u64))?;
                writes.write_all(&frame[24..])?;
            }
            writes.set_len(size)?;
            pos = *end;
            if inspect(
                &target,
                out,
                input,
                &format!("WAL commit {} ending at byte {end}", index + 1),
            )
            .is_err()
            {
                skipped += 1
            }
        }
        if skipped > 0 {
            issue(
                out,
                input,
                &format!("{skipped} earlier SQLite views could not be verified"),
            )?
        }
    }
    if relevant(&journal) {
        let bytes = context::sized(&journal, 128 * 1024 * 1024)?;
        copy(input, &target)?;
        rollback(&target, &bytes, page)?;
        inspect(&target, out, input, "Rollback journal pre-image")?;
    }
    Ok(())
}

fn rollback(file: &Path, bytes: &[u8], page: usize) -> Result<()> {
    let mut f = OpenOptions::new().write(true).open(file)?;
    let max = f.metadata()?.len() + bytes.len() as u64;
    let mut pos = 0;
    let mut prior = None;
    while pos < bytes.len() {
        let b = &bytes[pos..];
        ensure!(
            b.len() >= 28 && b[..8] == [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7],
            "Unknown rollback journal header"
        );
        let sector = be(b, 20) as usize;
        let count = be(b, 8);
        let total = be(b, 16) as u64;
        ensure!(
            total > 0
                && total * page as u64 <= max
                && prior.is_none_or(|n| n == total)
                && be(b, 24) as usize == page
                && (32..=65536).contains(&sector)
                && sector.is_power_of_two()
                && sector <= b.len(),
            "Invalid rollback dimensions"
        );
        prior = Some(total);
        let n = if count == u32::MAX {
            (b.len() - sector) / (page + 8)
        } else {
            count as usize
        };
        ensure!(
            n > 0 && n <= (b.len() - sector) / (page + 8),
            "Incomplete rollback segment"
        );
        for r in b[sector..].chunks_exact(page + 8).take(n) {
            let no = be(r, 0) as u64;
            let data = &r[4..4 + page];
            let sum = (1..page)
                .rev()
                .skip(199)
                .step_by(200)
                .fold(be(b, 12), |sum, i| sum.wrapping_add(data[i] as u32));
            ensure!(
                no > 0 && no <= total && sum == be(r, page + 4),
                "Rollback page checksum or number failed"
            );
            f.seek(SeekFrom::Start((no - 1) * page as u64))?;
            f.write_all(data)?;
        }
        pos = (pos + sector + n * (page + 8)).next_multiple_of(sector);
        if count == u32::MAX {
            break;
        }
    }
    f.set_len(prior.context("Empty rollback journal")? * page as u64)?;
    Ok(())
}

fn fragments(input: &Path, out: &Connection, size: usize, header: &[u8]) -> Result<()> {
    let mut f = File::open(input)?;
    let pages = f.metadata()?.len() / size as u64;
    let mut raw = vec![0u8; size];
    let mut leaves = std::collections::HashSet::new();
    let mut trunk = be(header, 32) as u64;
    let mut trunks = std::collections::HashSet::new();
    while trunk > 0 && trunk <= pages && trunks.insert(trunk) && trunks.len() <= 4096 {
        f.seek(SeekFrom::Start((trunk - 1) * size as u64))?;
        f.read_exact(&mut raw)?;
        let count = be(&raw, 4) as usize;
        if count > size / 4 - 2 || leaves.len() + count > 262144 {
            break;
        }
        for i in 0..count {
            leaves.insert(be(&raw, 8 + i * 4) as u64);
        }
        trunk = be(&raw, 0) as u64;
    }
    f.rewind()?;
    let mut seen = std::collections::HashSet::new();
    let max = (256 * 1024 * 1024 / size) as u64;
    let usable = size - header[20] as usize;
    for n in 1..=pages.min(max) {
        f.read_exact(&mut raw)?;
        let mut ranges = Vec::new();
        if leaves.contains(&n) {
            ranges.push((0, usable, "freelist"))
        } else {
            let start = if n == 1 { 100 } else { 0 };
            if raw[start] != 13 {
                continue;
            }
            let first = short(&raw, start + 5);
            let gap = start + 8 + short(&raw, start + 3) * 2;
            if first > usable || first < gap {
                continue;
            }
            ranges.push((gap, first, "unused space"));
            let mut block = short(&raw, start + 1);
            while block >= first && block + 4 <= usable {
                let len = short(&raw, block + 2);
                if len < 4 || block + len > usable {
                    break;
                }
                ranges.push((block + 4, block + len, "free block"));
                let next = short(&raw, block);
                if next < block + len {
                    break;
                }
                block = next;
            }
        }
        for (a, b, area) in ranges {
            for m in context::urls().find_iter(&raw[a..b]) {
                let Some(d) = std::str::from_utf8(m.as_bytes())
                    .ok()
                    .and_then(context::domain)
                else {
                    continue;
                };
                if !d.contains('.') || !seen.insert(d.clone()) {
                    continue;
                }
                Item{kind:"browser_fragment",locator:format!("Page {n}, {area}, byte {}",(n-1)*size as u64+(a+m.start()) as u64),domain:Some(d),status:"Inferred",detail:"Domain fragment in unused SQLite space. It cannot establish a visit or deletion.",..Default::default()}.save(out,input)?;
                if seen.len() >= 2000 {
                    return issue(
                        out,
                        input,
                        "Fragment scan limited to 2,000 distinct domains",
                    );
                }
            }
        }
    }
    if pages > max {
        issue(out, input, "Fragment scan limited to the first 256 MiB")?
    }
    Ok(())
}
pub(crate) fn recover(input: &Path, db: &Connection, out: &Connection) -> Result<usize> {
    context::schema(out)?;
    out.execute_batch("CREATE TEMP TABLE previous_web(kind TEXT,id INTEGER,stamp TEXT,value TEXT,PRIMARY KEY(kind,id,stamp,value)) WITHOUT ROWID;")?;
    let mut header = [0u8; 100];
    File::open(input)?.read_exact(&mut header)?;
    let page = match short(&header, 16) {
        1 => 65536,
        n => n,
    };
    if (512..=65536).contains(&page) && page.is_power_of_two() {
        if let Err(e) = previous(input, db, out, page) {
            issue(out, input, &format!("Incomplete historical recovery. {e}"))?
        }
        fragments(input, out, page, &header)?;
    } else {
        issue(
            out,
            input,
            "Unknown SQLite page size. Historical recovery skipped",
        )?
    }
    if has(db, "history_tombstones")? {
        let cols = columns(db, "history_tombstones")?;
        let select = ["url", "start_time", "end_time"]
            .map(|k| if cols.contains(k) { k } else { "NULL" })
            .join(",");
        let mut q = db.prepare(&format!("SELECT rowid,{select} FROM history_tombstones"))?;
        let mut rows = q.query([])?;
        while let Some(r) = rows.next()? {
            let url = r.get::<_, String>(1).ok();
            let start = r.get::<_, f64>(2).ok();
            let end = r.get::<_, f64>(3).ok();
            let range = serde_json::json!({"start":start,"end":end}).to_string();
            Item{kind:"browser_tombstone",locator:format!("history_tombstones.rowid={}",r.get::<_,i64>(0)?),raw:Some(range),url,
        detail:"Safari history removal marker. The affected range does not identify when or why entries disappeared.",..Default::default()}.save(out,input)?;
        }
    }
    Ok(out.query_row("SELECT count(*) FROM browser_context", [], |r| r.get(0))?)
}
