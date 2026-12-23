use super::{clean, Record, Source};
use anyhow::{ensure, Result};
use chrono::DateTime;
use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
};

pub(super) fn read(src: &Source, file: File) -> Result<()> {
    let mut reader = BufReader::new(file);
    if reader.fill_buf()?.starts_with(b"utmpx-1.00\0") {
        utmpx(src, &mut reader)
    } else {
        audit(src, &mut reader)
    }
}

fn field(bytes: &[u8]) -> Option<String> {
    clean(std::str::from_utf8(bytes.split(|&b| b == 0).next()?).ok()?)
}

fn utmpx(src: &Source, rd: &mut BufReader<File>) -> Result<()> {
    let mut b = [0u8; 628];
    rd.read_exact(&mut b)?;
    ensure!(
        b[296..298] == 10i16.to_le_bytes(),
        "Bad macOS utmpx signature"
    );
    let mut skipped = 0;
    let mut next_offset = 628u64;
    while !rd.fill_buf()?.is_empty() {
        let offset = next_offset;
        if let Err(e) = rd.read_exact(&mut b) {
            if e.kind() != std::io::ErrorKind::UnexpectedEof {
                return Err(e.into());
            }
            skipped += 1;
            break;
        }
        next_offset += 628;
        let num = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let code = u16::from_le_bytes([b[296], b[297]]);
        let (kind, label) = match code {
            0 => ("macos_empty_session", "Empty utmpx slot"),
            1 => ("macos_runlevel", "Run level"),
            2 => ("macos_boot", "System boot"),
            3 => ("macos_old_time", "Old system time"),
            4 => ("macos_new_time", "New system time"),
            5 => ("macos_init_process", "Init process"),
            6 => ("macos_login_prompt", "Login process"),
            7 => ("macos_session", "Recorded user session"),
            8 => ("macos_session_end", "Ended process"),
            9 => ("macos_accounting", "Accounting record"),
            11 => ("macos_shutdown", "System shutdown"),
            _ => {
                skipped += 1;
                continue;
            }
        };
        let (sec, micro) = (num(300) as i32, num(304));
        if micro >= 1_000_000 {
            skipped += 1;
            continue;
        }
        let mut r = Record {
            kind,
            locator: format!("byte {offset}"),
            event_code: Some(code),
            summary: label.into(),
            ..Default::default()
        };
        if code != 0 {
            r.pid = Some(num(292));
            r.terminal_id = Some(num(256));
            r.account = field(&b[..256]);
            r.terminal = field(&b[260..292]);
            r.remote_host = field(&b[308..564]);
            if let Some(user) = &r.account {
                r.summary.push_str(&format!(" for {user}"))
            }
            if let Some(tty) = &r.terminal {
                r.summary.push_str(&format!(" on {tty}"))
            }
            if sec != 0 {
                r.original = Some(format!("{sec}.{micro:06}"));
                r.time = crate::time::forensic(DateTime::from_timestamp(sec.into(), micro * 1000));
            }
        }
        src.store(&r)?;
    }
    if skipped != 0 {
        eprintln!("Skipped {skipped} unsupported or incomplete session records")
    }
    Ok(())
}
fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap())
}
fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

// OpenBSM records are length framed, big endian, and end with a matching trailer.
// Skip a record on an unknown token. Never scan arbitrary text for a return code.
fn audit(src: &Source, rd: &mut BufReader<File>) -> Result<()> {
    let mut b = Vec::new();
    let (mut valid, mut skipped) = (0, 0);
    let mut next_offset = 0u64;
    while !rd.fill_buf()?.is_empty() {
        let offset = next_offset;
        b.resize(5, 0);
        if let Err(e) = rd.read_exact(&mut b) {
            if e.kind() != std::io::ErrorKind::UnexpectedEof {
                return Err(e.into());
            }
            skipped += 1;
            break;
        }
        if !matches!(b[0], 0x14 | 0x15 | 0x74 | 0x79) {
            skipped += 1;
            break;
        }
        let n = be32(&b, 1) as usize;
        if !(25..=1024 * 1024).contains(&n) {
            skipped += 1;
            break;
        }
        b.resize(n, 0);
        if let Err(e) = rd.read_exact(&mut b[5..]) {
            if e.kind() != std::io::ErrorKind::UnexpectedEof {
                return Err(e.into());
            }
            skipped += 1;
            break;
        }
        next_offset += n as u64;
        if b[n - 7..n - 4] != [0x13, 0xb1, 0x05] || be32(&b, n - 4) as usize != n {
            skipped += 1;
            continue;
        }
        valid += 1;
        let code = be16(&b, 6);
        let (kind, label) = match code {
            4 => ("macos_file_create", "Create or truncate"),
            6 => ("macos_file_unlink", "Remove file"),
            10 => ("macos_file_chmod", "Change permissions"),
            11 => ("macos_file_chown", "Change ownership"),
            42 => ("macos_file_rename", "Rename file"),
            43 | 44 | 74 | 75 | 78 | 79 | 82 | 83 => ("macos_file_truncate", "Truncate file"),
            47 => ("macos_file_mkdir", "Create directory"),
            48 => ("macos_file_rmdir", "Remove directory"),
            // Opening for write does not establish a write.
            76 | 77 | 80 | 81 => ("macos_file_open_write", "Open for writing"),
            6152 => ("macos_login", "Local login"),
            6153 => ("macos_logout", "Local logout"),
            6172 | 32800 => ("macos_ssh_login", "SSH login"),
            6600 | 45021 => ("macos_window_login", "Login window sign-in"),
            6601 | 45022 => ("macos_window_logout", "Login window sign-out"),
            7000 | 45023 => ("macos_authentication", "User authentication"),
            _ => continue,
        };
        let mut r = Record {
            kind,
            locator: format!("byte {offset}"),
            event_code: Some(code),
            ..Default::default()
        };
        if decode(&b[..n - 7], &mut r).is_none() {
            skipped += 1;
            continue;
        }
        let status = match r.status {
            Some(0) => "succeeded",
            Some(_) => "failed",
            None => "outcome unknown",
        };
        r.summary = format!("{label} ({status})");
        if let Some(uid) = r.uid {
            r.summary.push_str(&format!(", audit UID {uid}"))
        }
        if kind.starts_with("macos_file_") {
            if r.file_paths.is_empty() {
                skipped += 1;
                continue;
            }
            r.summary
                .push_str(&format!(" | {}", r.file_paths.join(" | ")));
            if let Some(pid) = r.pid {
                r.summary.push_str(&format!(" | PID {pid}"))
            }
        } else {
            r.file_paths.clear();
            r.file_id = None;
        }
        src.store(&r)?;
    }
    ensure!(valid > 0, "No complete OpenBSM audit records");
    if skipped > 0 {
        eprintln!(
            "Skipped {skipped} unsupported or damaged audit records. Coverage may be incomplete."
        )
    }
    Ok(())
}
fn decode(b: &[u8], r: &mut Record) -> Option<()> {
    let mut pos = 10;
    if matches!(b[0], 0x15 | 0x79) {
        pos += match be32(b, 10) {
            4 => 8,
            16 => 20,
            _ => return None,
        };
    }
    let mut number = || {
        if matches!(b[0], 0x74 | 0x79) {
            let n = u64::from_be_bytes(b.get(pos..pos + 8)?.try_into().ok()?);
            pos += 8;
            Some(n)
        } else {
            b.get(pos..pos + 4)?;
            let n = be32(b, pos) as u64;
            pos += 4;
            Some(n)
        }
    };
    let (sec, ms) = (number()?, number()?);
    if ms >= 1000 {
        return None;
    }
    if sec != 0 {
        r.time = Some(crate::time::forensic(DateTime::from_timestamp(
            sec.try_into().ok()?,
            ms as u32 * 1_000_000,
        ))?);
        r.original = Some(format!("{sec}.{ms:03}"));
    }
    let mut tokens = b.get(pos..)?;
    while let Some(&token) = tokens.first() {
        let len = match token {
            0x24 | 0x75 | 0x7a | 0x7c => {
                let addr = if matches!(token, 0x75 | 0x7c) { 37 } else { 33 };
                tokens.get(..addr + 4)?;
                if r.session_id.is_some() {
                    return None;
                }
                let auid = be32(tokens, 1);
                r.uid = (auid != u32::MAX).then_some(auid as i64);
                r.effective_uid = Some(be32(tokens, 5));
                r.pid = Some(be32(tokens, 21));
                r.session_id = Some(be32(tokens, 25));
                if matches!(token, 0x7a | 0x7c) {
                    addr + match be32(tokens, addr) {
                        4 => 8,
                        16 => 20,
                        _ => return None,
                    }
                } else {
                    addr + 4
                }
            }
            0x27 | 0x72 => {
                if r.status.is_some() {
                    return None;
                }
                r.status = Some(*tokens.get(1)?);
                if token == 0x27 {
                    6
                } else {
                    10
                }
            }
            0x23 if r.kind.starts_with("macos_file_") => {
                tokens.get(2)?;
                let len = 3 + be16(tokens, 1) as usize;
                let bytes = tokens.get(3..len)?.strip_suffix(&[0])?;
                if bytes.contains(&0) || bytes.is_empty() {
                    return None;
                }
                let path = std::str::from_utf8(bytes).ok()?.to_owned();
                if !r.file_paths.contains(&path) {
                    if r.file_paths.len() >= 2 {
                        return None;
                    }
                    r.file_paths.push(path)
                }
                len
            }
            0x3e | 0x73 => {
                let len = if token == 0x3e { 29 } else { 33 };
                let id = u64::from_be_bytes(tokens.get(17..25)?.try_into().ok()?);
                if id != 0 && r.file_id.is_none() {
                    r.file_id = Some(id.to_string())
                }
                len
            }
            0x23 | 0x28 | 0x29 | 0x60 => {
                tokens.get(2)?;
                3 + be16(tokens, 1) as usize
            }
            0x2d | 0x71 => {
                let len = if token == 0x2d { 8 } else { 12 };
                tokens.get(len - 1)?;
                len + be16(tokens, len - 2) as usize
            }
            0x26 => 37,
            0x77 => 41,
            0x2a | 0x2f => 5,
            0x2c => 3,
            0x3b => {
                tokens.get(2)?;
                3 + 4 * be16(tokens, 1) as usize
            }
            _ => return None,
        };
        tokens = tokens.get(len..)?;
    }
    Some(())
}
