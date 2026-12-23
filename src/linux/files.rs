//! Desktop metadata only. Never follow a path or URL recorded in evidence.
use super::*;
use quick_xml::{
    events::{BytesStart, Event},
    Reader, XmlVersion,
};

fn decoded(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 65536 {
        return None;
    }
    let mut bytes = Vec::with_capacity(raw.len());
    let mut it = raw.bytes();
    while let Some(b) = it.next() {
        let b = if b == b'%' {
            let hex = |v: u8| (v as char).to_digit(16).map(|i| i as u8);
            hex(it.next()?)? * 16 + hex(it.next()?)?
        } else {
            b
        };
        if b == 0 {
            return None;
        }
        bytes.push(b)
    }
    String::from_utf8(bytes).ok()
}

fn profile(input: &Path) -> Option<&str> {
    let share = input.ancestors().find(|p| p.ends_with(".local/share"))?;
    let home = share.parent()?.parent()?;
    let name = home.file_name()?.to_str()?;
    (valid_name(name) && (name == "root" || home.parent()?.ends_with("home"))).then_some(name)
}

fn attr(e: &BytesStart, key: &str) -> Result<Option<String>> {
    if let Some(a) = e.try_get_attribute(key)? {
        let v = a.normalized_value(XmlVersion::Implicit1_0)?;
        ensure!(v.len() <= 65536, "Oversized XBEL attribute");
        return Ok(Some(v.into_owned()));
    }
    Ok(None)
}

#[derive(Default)]
struct Bookmark {
    line: u64,
    path: Option<String>,
    added: Option<String>,
    modified: Option<String>,
    visited: Option<String>,
    application: Option<String>,
    mime: Option<String>,
}

fn recent(s: &str, input: &Path, tx: &Connection, ctx: &context::ContextData) -> Result<usize> {
    let mut reader = Reader::from_str(s);
    reader.config_mut().expand_empty_elements = true;
    let (mut depth, mut root, mut count, mut line) = (0, false, 0, 1u64);
    let mut current = None::<Bookmark>;
    let source = input.to_string_lossy();
    let account = profile(input);
    let mut stmt =
        tx.prepare("INSERT INTO linux_files VALUES(?,?,'recent_file',?,?,?,?,?,?,?,?,?,?)")?;
    loop {
        let pos = reader.buffer_position() as usize;
        let event = reader.read_event()?;
        let start = line;
        line += s.as_bytes()[pos..reader.buffer_position() as usize]
            .iter()
            .filter(|b| **b == b'\n')
            .count() as u64;
        match event {
            Event::DocType(_) => bail!("Unsupported XBEL document type"),
            Event::Start(e) => {
                depth += 1;
                ensure!(depth <= 48, "XBEL nesting limit exceeded");
                let tag = e.local_name();
                if depth == 1 {
                    ensure!(!root && tag.as_ref() == b"xbel", "Invalid XBEL root");
                    root = true;
                } else if tag.as_ref() == b"bookmark" {
                    ensure!(current.is_none(), "Nested XBEL bookmark");
                    let path = attr(&e, "href")?.and_then(|url| {
                        let raw = url.strip_prefix("file://")?;
                        let raw = raw
                            .strip_prefix("localhost/")
                            .map(|p| format!("/{p}"))
                            .unwrap_or_else(|| raw.to_string());
                        if !raw.starts_with('/')
                            || raw.starts_with("//")
                            || raw.contains(['?', '#'])
                        {
                            return None;
                        }
                        decoded(&raw)
                    });
                    current = Some(Bookmark {
                        line: start,
                        path,
                        added: attr(&e, "added")?,
                        modified: attr(&e, "modified")?,
                        visited: attr(&e, "visited")?,
                        ..Bookmark::default()
                    });
                } else if let Some(b) = current.as_mut() {
                    match tag.as_ref() {
                        b"application" if b.application.is_none() => {
                            b.application = attr(&e, "name")?
                        }
                        b"mime-type" => b.mime = attr(&e, "type")?,
                        _ => {}
                    }
                }
            }
            Event::End(e) => {
                if e.local_name().as_ref() == b"bookmark" {
                    let b = current.take().context("Unmatched XBEL bookmark")?;
                    if let Some(path) = b.path {
                        // 'modified' describes the bookmark, not the file.
                        let (time, basis) = b
                            .visited
                            .as_deref()
                            .map(|s| ctx.local(s))
                            .unwrap_or_default();
                        stmt.execute(params![
                            source,
                            b.line,
                            account,
                            path,
                            b.visited,
                            time,
                            b.added,
                            b.modified,
                            b.visited,
                            b.application,
                            b.mime,
                            basis
                        ])?;
                        count += 1;
                    }
                }
                depth -= 1;
            }
            Event::Eof => break,
            _ => {}
        }
    }
    ensure!(root && depth == 0, "Incomplete XBEL file");
    Ok(count)
}

fn trash(s: &str, input: &Path, tx: &Connection, ctx: &context::ContextData) -> Result<usize> {
    let mut lines = s.lines().enumerate();
    ensure!(
        lines
            .next()
            .is_some_and(|(_, s)| s.trim() == "[Trash Info]"),
        "Missing Trash Info header"
    );
    let (mut path, mut time, mut line) = (None, None, 0);
    for (i, s) in lines {
        if s.starts_with('[') {
            break;
        }
        if let Some(raw) = s.strip_prefix("Path=") {
            ensure!(path.is_none(), "Duplicate Trash path");
            path = Some(decoded(raw).context("Invalid Trash path")?);
            line = i + 1;
        } else if let Some(stamp) = s.strip_prefix("DeletionDate=") {
            ensure!(time.is_none(), "Duplicate Trash date");
            ensure!(
                NaiveDateTime::parse_from_str(stamp, "%Y-%m-%dT%H:%M:%S").is_ok()
                    || offset_time(stamp).is_some(),
                "Invalid Trash date"
            );
            time = Some(stamp);
        }
    }
    let path = path.context("Missing Trash path")?;
    let time = time.context("Missing Trash date")?;
    let (utc, basis) = ctx.local(time);
    tx.execute("INSERT INTO linux_files(source_path,line,kind,account,path,original_time,time_utc,time_basis) VALUES(?,?,'file_trashed',?,?,?,?,?)",
        params![input.to_string_lossy(),line,profile(input),path,time,utc,basis])?;
    Ok(1)
}

pub fn files(input: &Path, output: &Path, ctx: &context::ContextData) -> Result<usize> {
    let name = input_name(input);
    let limit = if name == "recently-used.xbel" {
        32 * 1024 * 1024
    } else if name.ends_with(".trashinfo") {
        MAX_LINE
    } else {
        bail!("Unsupported desktop file")
    };
    let mut s = String::new();
    File::open(input)?.take(limit + 1).read_to_string(&mut s)?;
    ensure!(
        s.len() as u64 <= limit && !s.contains('\0'),
        "Invalid or oversized desktop file"
    );
    let s = s.trim_start_matches('\u{feff}');
    staged_output(output, |tx| {
        tx.execute_batch("CREATE TABLE linux_files(source_path TEXT,line INTEGER,kind TEXT,account TEXT,path TEXT,
        original_time TEXT,time_utc TEXT,added TEXT,modified TEXT,visited TEXT,application TEXT,mime_type TEXT,time_basis TEXT);")?;
        let count = if name == "recently-used.xbel" {
            recent(s, input, tx, ctx)?
        } else {
            trash(s, input, tx, ctx)?
        };
        Ok(count)
    })
}
