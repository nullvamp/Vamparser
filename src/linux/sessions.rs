//! Offline glibc login accounting. Never substitute the examiner's clock or ABI.
use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy)]
struct Layout {
    wide: bool,
    big: bool,
}
impl Layout {
    fn size(self, last: bool) -> usize {
        match (last, self.wide) {
            (false, false) => 384,
            (false, true) => 400,
            (true, false) => 292,
            (true, true) => 296,
        }
    }
    fn number(self, b: &[u8]) -> i64 {
        let mut bytes = [0; 8];
        if self.big {
            bytes[8 - b.len()..].copy_from_slice(b);
            i64::from_be_bytes(bytes)
        } else {
            bytes[..b.len()].copy_from_slice(b);
            i64::from_le_bytes(bytes)
        }
    }
    fn time(self, b: &[u8], last: bool) -> Option<(i64, i64)> {
        let at = if last {
            0
        } else if self.wide {
            344
        } else {
            340
        };
        let size = if self.wide { 8 } else { 4 };
        let t = self.number(&b[at..at + size]);
        let us = if last {
            0
        } else {
            self.number(&b[at + size..at + 2 * size])
        };
        // Exclude invalid fractions, negative epochs and implausible future dates.
        if t < 0
            || !(0..1_000_000).contains(&us)
            || t > if self.wide {
                7_258_118_399
            } else {
                i32::MAX as i64
            }
        {
            return None;
        }
        Some((t, us))
    }
}
fn field(s: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(s.split(|&b| b == 0).next()?)
        .ok()?
        .trim();
    (!s.is_empty() && !s.chars().any(char::is_control)).then(|| s.to_owned())
}
fn ip(bytes: &[u8]) -> Option<String> {
    let a: [u8; 16] = bytes.try_into().ok()?;
    if a == [0; 16] {
        None
    } else if a[4..] == [0; 12] {
        Some(Ipv4Addr::new(a[0], a[1], a[2], a[3]).to_string())
    } else {
        Some(Ipv6Addr::from(a).to_string())
    }
}

fn open_log(path: &Path) -> Result<Box<dyn Read>> {
    let mut r = BufReader::with_capacity(128 * 1024, File::open(path)?);
    let gz = r.fill_buf()?.starts_with(&[31, 139]);
    ensure!(
        gz || !input_name(path).ends_with(".gz"),
        "Invalid login log gzip header"
    );
    if gz {
        Ok(Box::new(BufReader::new(MultiGzDecoder::new(r))))
    } else {
        Ok(Box::new(r))
    }
}
fn records(
    path: &Path,
    size: usize,
    mut visit: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<u64> {
    let mut reader = open_log(path)?;
    let mut buf = [0; 400];
    let mut offset = 0;
    loop {
        let mut n = 0;
        while n < size {
            let k = reader.read(&mut buf[n..size])?;
            if k == 0 {
                ensure!(n == 0, "Truncated login record at byte {offset}");
                return Ok(offset);
            }
            n += k;
        }
        ensure!(
            offset + size as u64 <= MAX_EXPANDED,
            "Login file exceeds 4 GiB"
        );
        if buf[..size].iter().any(|&v| v != 0) {
            visit(offset, &buf[..size])?;
        }
        offset += size as u64;
    }
}
fn layout(
    input: &Path,
    last: bool,
    order: Option<&str>,
    bits: Option<&str>,
) -> Result<(Layout, bool)> {
    let len = if input_name(input).ends_with(".gz") {
        std::io::copy(
            &mut open_log(input)?.take(MAX_EXPANDED + 1),
            &mut std::io::sink(),
        )?
    } else {
        input.metadata()?.len()
    };
    ensure!(len <= MAX_EXPANDED, "Login file exceeds 4 GiB");
    let mut options = Vec::new();
    for wide in [false, true] {
        let size = Layout { wide, big: false }.size(last);
        if len % size as u64 != 0 || bits.is_some_and(|s| (s == "64") != wide) {
            continue;
        }
        let mut possible = [true, true];
        let mut seen = false;
        records(input, size, |_, b| {
            // EMPTY utmp slots can retain stale bytes after the type is cleared.
            if !last && b[..2] == [0, 0] {
                return Ok(());
            }
            seen = true;
            for (idx, big) in [false, true].into_iter().enumerate() {
                if !possible[idx] {
                    continue;
                }
                let l = Layout { wide, big };
                let ok = if last {
                    let at = if wide { 8 } else { 4 };
                    l.time(b, true).is_some_and(|(t, _)| t > 0)
                        && (field(&b[at..at + 32]).is_some()
                            || field(&b[at + 32..]).is_some()
                            || b[at..].iter().all(|&c| c == 0))
                } else {
                    (1..=9).contains(&l.number(&b[..2])) && l.time(b, false).is_some()
                };
                possible[idx] = ok;
            }
            Ok(())
        })?;
        if !seen {
            return Ok((Layout { wide, big: false }, false));
        }
        for (idx, big) in [false, true].into_iter().enumerate() {
            if possible[idx] && order.is_none_or(|s| (s == "big") == big) {
                options.push(Layout { wide, big })
            }
        }
    }
    ensure!(!options.is_empty(),"Login file is incomplete, inconsistent with the known byte order, or uses an unsupported layout");
    ensure!(
        options.iter().all(|l| l.wide == options[0].wide),
        "Ambiguous login layout. Specify the known --time-bits value"
    );
    let ambiguous = options.len() > 1;
    if ambiguous {
        eprintln!("Login byte order unresolved. Timestamps left empty.")
    }
    Ok((options[0], ambiguous))
}

pub(super) fn accounting_order(path: &Path) -> Option<&'static str> {
    // Only contribute a host signal for a consistent, bounded binary log.
    let len = path.metadata().ok()?.len();
    if !(384..=64 * 1024 * 1024).contains(&len) || input_name(path).ends_with(".gz") {
        return None;
    }
    let (l, uncertain) = layout(path, false, None, None).ok()?;
    if uncertain {
        return None;
    }
    let mut seen = 0;
    records(path, l.size(false), |_, b| {
        if b[..2] != [0, 0]
            && l.time(b, false).is_some_and(|(sec, _)| sec >= 315532800)
            && field(&b[8..40]).is_some()
        {
            seen += 1
        }
        Ok(())
    })
    .ok()?;
    (seen >= 2).then_some(if l.big { "big" } else { "little" })
}

pub fn sessions(
    input: &Path,
    output: &Path,
    order: Option<&str>,
    bits: Option<&str>,
) -> Result<usize> {
    let name = input_name(input);
    let family = name.split(['.', '-']).next().unwrap_or("");
    ensure!(
        matches!(family, "utmp" | "btmp" | "wtmp" | "lastlog"),
        "Expected utmp, wtmp, btmp or lastlog"
    );
    let last = family == "lastlog";
    let (l, ambiguous) = layout(input, last, order, bits)?;
    let size = l.size(last);
    staged_output(output, |db| {
        db.execute_batch("CREATE TABLE linux_sessions(source_path TEXT,source_offset INTEGER PRIMARY KEY,record_size INTEGER,byte_order TEXT,kind TEXT,record_type INTEGER,pid INTEGER,terminal TEXT,account TEXT,uid INTEGER,remote_host TEXT,remote_ip TEXT,epoch_seconds INTEGER,microseconds INTEGER,time_utc TEXT,login_offset INTEGER,duration_seconds INTEGER,original_account TEXT,original_host TEXT,original_ip TEXT);")?;
        let mut stmt = db.prepare(
            "INSERT INTO linux_sessions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )?;
        let mut count = 0;
        let mut active = BTreeMap::new();
        records(input, size, |offset, b| {
            if !last && b[..2] == [0, 0] {
                return Ok(());
            }
            let at = if last && !l.wide { 4 } else { 8 };
            let terminal = field(&b[at..at + 32]);
            let mut host = if last {
                field(&b[at + 32..])
            } else {
                field(&b[76..332])
            };
            let mut account = (!last).then(|| field(&b[44..76])).flatten();
            let uid = last.then_some(offset / size as u64);
            let typ = (!last).then(|| l.number(&b[..2]));
            let pid = (!last)
                .then(|| l.number(&b[4..8]))
                .filter(|&p| p > 0 && p <= i32::MAX as i64);
            let address_at = if l.wide { 360 } else { 348 };
            let mut addr = if last {
                None
            } else {
                ip(&b[address_at..address_at + 16])
            };
            let (t, us) = l.time(b, last).context("Invalid login timestamp")?;
            let known = !ambiguous && t > 0;
            let utc = crate::time::forensic(if known {
                DateTime::from_timestamp(t, us as u32 * 1000)
            } else {
                None
            });
            let originals = (account.clone(), host.clone(), addr.clone());
            let mut start = None;
            let mut duration = None;
            let kind = match typ {
                None => "last_login",
                Some(6 | 7) if family == "btmp" => "login_failed",
                Some(1) if account.as_deref() == Some("shutdown") => "system_shutdown",
                Some(1) => "run_level",
                Some(2) => "system_boot",
                Some(3) => "clock_new",
                Some(4) => "clock_old",
                Some(5) => "init_process",
                Some(6) => "login_prompt",
                Some(7) if family == "utmp" => "session_snapshot",
                Some(7) if account.is_some() => "login_session",
                Some(7) => "session_record",
                Some(8) => "session_end",
                Some(9) => "accounting",
                _ => bail!("Unsupported login type at byte {offset}"),
            };
            if matches!(
                kind,
                "system_boot" | "system_shutdown" | "clock_old" | "clock_new"
            ) {
                active.clear()
            }
            if family == "wtmp" {
                if matches!(kind, "login_prompt" | "init_process" | "session_record") {
                    if let Some(tty) = terminal.as_ref() {
                        active.remove(tty);
                    }
                }
                if let Some(tty) = terminal.as_ref() {
                    if kind == "login_session" {
                        active.remove(tty);
                        if let Some(id) = pid.filter(|_| known && account.is_some()) {
                            ensure!(active.len() < 100_000, "Too many open session records");
                            active.insert(
                                tty.clone(),
                                (
                                    id,
                                    offset,
                                    t * 1_000_000 + us,
                                    account.clone(),
                                    host.clone(),
                                    addr.clone(),
                                ),
                            );
                        }
                    } else if kind == "session_end" {
                        if let Some((id, off, stime, user, origin, ip)) = active.remove(tty) {
                            let elapsed = t * 1_000_000 + us - stime;
                            if known
                                && Some(id) == pid
                                && elapsed >= 0
                                && account.as_ref().is_none_or(|_| account == user)
                                && host.as_ref().is_none_or(|_| host == origin)
                                && addr.as_ref().is_none_or(|_| addr == ip)
                            {
                                start = Some(off);
                                duration = Some(elapsed / 1_000_000);
                                account = user;
                                host = origin;
                                addr = ip;
                            }
                        }
                    }
                }
            }
            let byte_order = if ambiguous {
                "unresolved"
            } else if l.big {
                "big"
            } else {
                "little"
            };
            stmt.execute(params![
                input.to_string_lossy(),
                offset,
                size,
                byte_order,
                kind,
                typ,
                pid,
                terminal,
                account,
                uid,
                host,
                addr,
                known.then_some(t),
                known.then_some(us),
                utc,
                start,
                duration,
                originals.0,
                originals.1,
                originals.2
            ])?;
            count += 1;
            Ok(())
        })?;
        Ok(count)
    })
}
