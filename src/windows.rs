use anyhow::{bail, ensure, Context, Result};
use rusqlite::{params, Connection};
use std::{fs, io::Read, path::Path};

pub fn relative_source(root: &Path, path: &Path) -> String {
    let relative = path
        .strip_prefix(root)
        .ok()
        .filter(|p| !p.as_os_str().is_empty());
    relative
        .or_else(|| path.file_name().map(Path::new))
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

// The containing profile is context, not proof of who typed a command.
pub fn profile(path: &Path) -> Option<String> {
    let parts: Vec<_> = path.iter().map(|v| v.to_string_lossy()).collect();
    parts
        .windows(3)
        .rev()
        .find(|p| p[0].eq_ignore_ascii_case("Users") && p[2].eq_ignore_ascii_case("AppData"))
        .map(|p| p[1].to_string())
}

pub fn text(path: &Path, max: u64) -> Result<String> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(max + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= max,
        "Input exceeds the {max} byte text limit"
    );
    let s = if bytes.starts_with(&[0xff, 0xfe])
        || bytes.starts_with(&[0xfe, 0xff])
        || bytes.starts_with(&[b'<', 0])
        || bytes.starts_with(&[0, b'<'])
    {
        let be = bytes[0] == 0xfe || bytes[0] == 0;
        let skip = if matches!(bytes[0], 0xfe | 0xff) {
            2
        } else {
            0
        };
        let (units, tail) = bytes[skip..].as_chunks::<2>();
        ensure!(tail.is_empty(), "Incomplete UTF-16 character");
        char::decode_utf16(units.iter().map(|&x| {
            if be {
                u16::from_be_bytes(x)
            } else {
                u16::from_le_bytes(x)
            }
        }))
        .collect::<Result<String, _>>()?
    } else {
        String::from_utf8(bytes).context("Expected UTF-8 or UTF-16")?
    };
    ensure!(!s.contains('\0'), "Unexpected binary content");
    Ok(s.trim_start_matches('\u{feff}').to_owned())
}

pub fn history(input: &Path, output: &Path) -> Result<usize> {
    ensure!(
        !output.exists(),
        "Choose a new output database for PowerShell history"
    );
    let data = text(input, 64 * 1024 * 1024)?;
    let mut db = Connection::open(output)?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS powershell_history(
        source_path TEXT, profile TEXT, line_start INTEGER, line_end INTEGER,
        command TEXT, complete INTEGER, PRIMARY KEY(source_path,line_start))",
    )?;
    let source = input.to_string_lossy();
    let user = profile(input);
    let mut count = 0;
    let mut cmd = String::new();
    let mut first = 1;
    {
        let mut add =
            tx.prepare("INSERT OR REPLACE INTO powershell_history VALUES(?,?,?,?,?,?)")?;
        let mut lines = data.lines().enumerate().peekable();
        while let Some((i, line)) = lines.next() {
            let continued = line.ends_with(char::from(96));
            if continued && lines.peek().is_some() {
                cmd.push_str(&line[..line.len() - 1]);
                cmd.push('\n');
                continue;
            }
            cmd.push_str(line);
            if !cmd.trim().is_empty() {
                count += add.execute(params![source, user, first, i + 1, cmd, !continued])?;
            }
            first = i + 2;
            cmd.clear();
        }
    }
    if count == 0 {
        bail!("No PSReadLine commands were found")
    }
    tx.commit()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn history_preserves_continuations_duplicates_and_incomplete_end() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("ConsoleHost_history.txt");
        let out = dir.path().join("out.db");
        fs::write(&input, "\u{feff}one\x60\r\ntwo\r\n\r\nsame\nsame\nend\x60").unwrap();
        assert_eq!(history(&input, &out).unwrap(), 4);
        let db = Connection::open(&out).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT command FROM powershell_history WHERE line_start=1 AND line_end=2",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "one\ntwo"
        );
        assert_eq!(
            db.query_row(
                "SELECT complete FROM powershell_history WHERE line_start=6",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            profile(Path::new(
                "case/Users/Ann/AppData/Roaming/PSReadLine/ConsoleHost_history.txt"
            ))
            .as_deref(),
            Some("Ann")
        );
        assert_eq!(profile(Path::new("Users/analyst/Desktop/copied.txt")), None);
    }
    #[test]
    fn same_name_in_two_collections_keeps_separate_sources() {
        let root = Path::new("collection");
        assert_ne!(
            relative_source(root, Path::new("collection/a/Security.evtx")),
            relative_source(root, Path::new("collection/b/Security.evtx"))
        );
        assert_eq!(
            relative_source(Path::new("a/log.evtx"), Path::new("a/log.evtx")),
            "log.evtx"
        );
    }
}
