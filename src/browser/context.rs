//! Site metadata only. Never read cookie values or export storage contents.
mod biome;
use super::{columns, has, snapshot, time_utc};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection};
use std::{fs, io::Read, path::Path};

pub(super) fn schema(out: &Connection) -> Result<()> {
    out.execute_batch(
        "CREATE TABLE browser_context(
 source_path TEXT,source_locator TEXT,kind TEXT,time_utc TEXT,original_time TEXT,
 domain TEXT,url TEXT,bundle_id TEXT,device_id TEXT,origin TEXT,confidence TEXT,detail TEXT);
 CREATE TABLE browser_issues(source_path TEXT,detail TEXT);",
    )?;
    Ok(())
}

pub(super) fn issue(out: &Connection, input: &Path, message: &str) -> Result<()> {
    eprintln!("Browser evidence: {message}");
    out.execute(
        "INSERT INTO browser_issues VALUES(?,?)",
        params![input.to_string_lossy(), message],
    )?;
    Ok(())
}
#[derive(Default)]
pub(super) struct Item<'a> {
    pub kind: &'a str,
    pub locator: String,
    pub utc: Option<String>,
    pub raw: Option<String>,
    pub domain: Option<String>,
    pub url: Option<String>,
    pub app: Option<String>,
    pub device: Option<String>,
    pub origin: &'a str,
    pub status: &'a str,
    pub detail: &'a str,
}
impl Item<'_> {
    pub fn save(&self, out: &Connection, input: &Path) -> Result<()> {
        let mut q =
            out.prepare_cached("INSERT INTO browser_context VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")?;
        q.execute(params![
            input.to_string_lossy(),
            self.locator,
            self.kind,
            self.utc,
            self.raw,
            self.domain,
            self.url,
            self.app,
            self.device,
            if self.origin.is_empty() {
                "Unresolved"
            } else {
                self.origin
            },
            if self.status.is_empty() {
                "Recorded"
            } else {
                self.status
            },
            self.detail
        ])?;
        Ok(())
    }
}
fn leaf(p: &Path) -> &str {
    p.file_name().and_then(|v| v.to_str()).unwrap_or("")
}
pub(crate) fn supported(p: &Path) -> bool {
    p.is_dir()
        || matches!(
            leaf(p),
            "Cookies"
                | "Cookies.binarycookies"
                | "cookies.sqlite"
                | "Cache.db"
                | "webappsstore.sqlite"
                | "localstorage.sqlite"
                | "sessionstore.jsonlz4"
                | "recovery.jsonlz4"
                | "previous.jsonlz4"
                | "sessionstore.js"
                | "LastSession.plist"
                | "sync.db"
                | "Current Session"
                | "Last Session"
                | "Current Tabs"
                | "Last Tabs"
        )
        || ["Session_", "Tabs_"].iter().any(|v| leaf(p).starts_with(v))
        || leaf(p).ends_with("_0")
        || p.ancestors()
            .any(|s| matches!(leaf(s), "App.InFocus" | "App.WebUsage"))
        || (p
            .parent()
            .is_some_and(|v| v.ends_with("Local Storage/leveldb"))
            && matches!(p.extension().and_then(|v| v.to_str()), Some("log" | "ldb")))
}
pub(super) fn host(s: &str) -> Option<String> {
    let h = s
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b)))
    .then_some(h)
}
pub(super) fn domain(url: &str) -> Option<String> {
    let (scheme, tail) = url.split_once("://")?;
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let auth = tail.split(['/', '?', '#']).next()?;
    host(auth.rsplit('@').next()?.split(':').next()?)
}
fn site(db: &Connection, out: &Connection, p: &Path) -> Result<()> {
    let (table, sql, chromium, kind) = match leaf(p) {
        "Cookies" => (
            "cookies",
            "SELECT rowid,host_key,creation_utc FROM cookies",
            true,
            "browser_cookie",
        ),
        "cookies.sqlite" => (
            "moz_cookies",
            "SELECT rowid,host,creationTime FROM moz_cookies",
            false,
            "browser_cookie",
        ),
        "webappsstore.sqlite" => (
            "webappsstore2",
            "SELECT min(rowid),originKey,NULL FROM webappsstore2 GROUP BY originKey",
            false,
            "browser_storage",
        ),
        "localstorage.sqlite" => (
            "database",
            "SELECT rowid,origin,NULL FROM \"database\"",
            false,
            "browser_storage",
        ),
        "Cache.db" => (
            "cfurl_cache_response",
            "SELECT rowid,request_key,time_stamp FROM cfurl_cache_response",
            false,
            "browser_cache",
        ),
        _ => anyhow::bail!("Unknown browser site store"),
    };
    ensure!(has(db, table)?, "Missing browser metadata table {table}");
    let mut q = db.prepare(sql)?;
    let mut rows = q.query([])?;
    while let Some(r) = rows.next()? {
        let Ok(key) = r.get::<_, String>(1) else {
            continue;
        };
        let d = match table {
            "webappsstore2" => host(
                &key.split(':')
                    .next()
                    .unwrap_or("")
                    .chars()
                    .rev()
                    .collect::<String>(),
            ),
            "cfurl_cache_response" | "database" => domain(&key),
            _ => host(&key),
        };
        if d.is_none() {
            continue;
        }
        let time = r.get::<_, i64>(2).ok();
        let utc = if table == "cfurl_cache_response" {
            r.get::<_, String>(2)
                .ok()
                .and_then(|s| {
                    chrono::NaiveDateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S%.f").ok()
                })
                .and_then(|t| crate::time::forensic(Some(t.and_utc())))
        } else {
            time_utc(time, chromium)
        };
        Item {
            kind,
            locator: format!("{table}.rowid={}", r.get::<_, i64>(0)?),
            domain: d,
            utc,
            raw: time.map(|n| n.to_string()).or_else(|| r.get(2).ok()),
            detail: "Site metadata. A background request can create this record.",
            ..Default::default()
        }
        .save(out, p)?;
    }
    Ok(())
}
pub(crate) fn sized(p: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    fs::File::open(p)?.take(limit + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() <= limit as usize,
        "File exceeds the browser record size limit"
    );
    Ok(data)
}
fn sessions(out: &Connection, p: &Path, b: &[u8]) -> Result<()> {
    let record = |s: &str, locator: String| -> Result<()> {
        if let Some(domain) = domain(s) {
            Item {
                kind: "browser_session",
                locator,
                domain: Some(domain),
                detail: "Saved tab or session entry. Loading the page is unconfirmed.",
                ..Default::default()
            }
            .save(out, p)?;
        }
        Ok(())
    };
    if b.starts_with(b"SNSS") {
        ensure!(b.len() >= 8, "Truncated session header");
        let mut pos = 8;
        while pos < b.len() {
            let size = u16::from_le_bytes(
                b.get(pos..pos + 2)
                    .context("Truncated command")?
                    .try_into()?,
            ) as usize;
            let cmd = b
                .get(pos + 2..pos + 2 + size)
                .context("Truncated session record")?;
            if matches!(cmd.first(), Some(6 | 1)) {
                for m in urls().find_iter(cmd) {
                    if let Ok(s) = std::str::from_utf8(m.as_bytes()) {
                        record(
                            s,
                            format!("SNSS command at byte {pos}, URL at {}", pos + 2 + m.start()),
                        )?;
                    }
                }
            }
            pos += 2 + size;
        }
    } else if leaf(p) == "LastSession.plist" {
        let val = plist::Value::from_reader(std::io::Cursor::new(b))?;
        for (i, w) in val
            .as_dictionary()
            .and_then(|v| v.get("SessionWindows"))
            .and_then(|a| a.as_array())
            .context("Missing Safari windows")?
            .iter()
            .enumerate()
        {
            if let Some(tabs) = w
                .as_dictionary()
                .and_then(|v| v.get("TabStates"))
                .and_then(|a| a.as_array())
            {
                for (j, t) in tabs.iter().enumerate() {
                    if let Some(url) = t
                        .as_dictionary()
                        .and_then(|v| v.get("TabURL"))
                        .and_then(|v| v.as_string())
                    {
                        record(url, format!("SessionWindows[{i}].TabStates[{j}]"))?;
                    }
                }
            }
        }
    } else {
        let data;
        let json = if let Some(z) = b.strip_prefix(b"mozLz40\0") {
            ensure!(le(z, 0)? <= 64 * 1024 * 1024, "Session data exceeds 64 MiB");
            data = lz4_flex::block::decompress_size_prepended(z)?;
            data.as_slice()
        } else {
            b
        };
        let val: serde_json::Value = serde_json::from_slice(json)?;
        for (a, w) in val["windows"]
            .as_array()
            .context("Missing Firefox windows")?
            .iter()
            .enumerate()
        {
            for (i, t) in w["tabs"].as_array().into_iter().flatten().enumerate() {
                for (j, e) in t["entries"].as_array().into_iter().flatten().enumerate() {
                    if let Some(url) = e["url"].as_str() {
                        record(url, format!("windows[{a}].tabs[{i}].entries[{j}]"))?
                    }
                }
            }
        }
    }
    Ok(())
}
pub(super) fn urls() -> &'static regex::bytes::Regex {
    static R: std::sync::LazyLock<regex::bytes::Regex> = std::sync::LazyLock::new(|| {
        regex::bytes::Regex::new(r"(?-u)https?://[a-zA-Z0-9_.-]{1,253}").unwrap()
    });
    &R
}
fn le(b: &[u8], i: usize) -> Result<usize> {
    Ok(u32::from_le_bytes(b.get(i..i + 4).context("Short record")?.try_into()?) as usize)
}
fn binary_cookies(out: &Connection, p: &Path, b: &[u8]) -> Result<()> {
    ensure!(b.starts_with(b"cook"), "Invalid cookie file");
    let be = |i: usize| -> Result<usize> {
        Ok(u32::from_be_bytes(b.get(i..i + 4).context("Short page")?.try_into()?) as usize)
    };
    let count = be(4)?;
    ensure!(count <= b.len() / 4, "Invalid cookie page count");
    let mut offset = 8 + 4 * count;
    for i in 0..count {
        let size = be(8 + 4 * i)?;
        let page = b.get(offset..offset + size).context("Short cookie page")?;
        offset += size;
        for j in 0..le(page, 4)? {
            let pos = le(page, 8 + 4 * j)?;
            let rec = page
                .get(pos..pos + le(page, pos)?)
                .context("Short cookie entry")?;
            let Some(bytes) = rec.get(le(rec, 16)?..) else {
                continue;
            };
            let Some(d) = bytes
                .split(|&x| x == 0)
                .next()
                .and_then(|v| std::str::from_utf8(v).ok())
                .and_then(host)
            else {
                continue;
            };
            let raw = f64::from_le_bytes(
                rec.get(48..56)
                    .context("Missing cookie creation time")?
                    .try_into()?,
            );
            Item {
                kind: "browser_cookie",
                locator: format!("Page {i}, cookie {j}"),
                utc: crate::macos::web::cocoa(Some(raw)),
                raw: Some(raw.to_string()),
                domain: Some(d),
                detail: "Safari cookie creation metadata.",
                ..Default::default()
            }
            .save(out, p)?;
        }
    }
    Ok(())
}

fn binary_context(out: &Connection, p: &Path) -> Result<()> {
    let name = leaf(p);
    if name.ends_with("_0") {
        let mut raw = [0u8; 24];
        let mut f = fs::File::open(p)?;
        f.read_exact(&mut raw)?;
        ensure!(
            raw.starts_with(&0xfcfb6d1ba7725c30u64.to_le_bytes()),
            "Invalid Chromium cache entry"
        );
        let len = le(&raw, 12)?;
        ensure!(len <= 65536, "Invalid cache key length");
        let mut key = vec![0; len];
        f.read_exact(&mut key)?;
        let s = std::str::from_utf8(&key)?;
        let url = s.split_whitespace().last().unwrap_or(s);
        if let Some(i) = url
            .find("http://")
            .into_iter()
            .chain(url.find("https://"))
            .min()
        {
            if let Some(d) = domain(&url[i..]) {
                Item {
                    kind: "browser_cache",
                    locator: "Cache key at byte 24".into(),
                    domain: Some(d),
                    detail: "Chromium cache key. The request may be a page resource.",
                    ..Default::default()
                }
                .save(out, p)?;
            }
        }
        return Ok(());
    }
    let b = sized(p, 64 * 1024 * 1024)?;
    if matches!(p.extension().and_then(|s| s.to_str()), Some("log" | "ldb")) {
        let mut seen = std::collections::HashSet::new();
        for m in urls().find_iter(&b) {
            let before = &b[..m.start()];
            if !before.ends_with(b"META:")
                && !(before.ends_with(b"_") && b.get(m.end()) == Some(&0))
            {
                continue;
            }
            if let Some(d) = std::str::from_utf8(m.as_bytes()).ok().and_then(domain) {
                if seen.insert(d.clone()) {
                    Item {
                        kind: "browser_storage",
                        locator: format!("LevelDB marker at byte {}", m.start()),
                        domain: Some(d),
                        status: "Inferred",
                        detail: "Uncompressed storage origin marker. The record may be stale.",
                        ..Default::default()
                    }
                    .save(out, p)?;
                }
            }
        }
    } else if name == "Cookies.binarycookies" {
        binary_cookies(out, p, &b)?
    } else if p
        .ancestors()
        .any(|a| matches!(leaf(a), "App.InFocus" | "App.WebUsage"))
    {
        biome::read(out, p, &b)?
    } else {
        sessions(out, p, &b)?
    }
    Ok(())
}

pub(crate) fn read(input: &Path, out: &Connection) -> Result<usize> {
    let meta = input.symlink_metadata()?;
    ensure!(
        meta.is_dir() || meta.is_file(),
        "Expected an ordinary file or directory"
    );
    schema(out)?;
    capture(out, input)?;
    if meta.is_dir() {
        let cache = leaf(input) == "Cache_Data" || leaf(input) == "Cache";
        let storage = input.ends_with("Local Storage/leveldb");
        let stream = input
            .ancestors()
            .any(|a| matches!(leaf(a), "App.InFocus" | "App.WebUsage"));
        ensure!(
            cache || storage || stream,
            "Expected a cache, storage or Biome stream folder"
        );
        let mut failed = 0;
        for entry in walkdir::WalkDir::new(input)
            .max_depth(1)
            .sort_by_file_name()
        {
            let entry = entry?;
            let p = entry.path();
            if !entry.file_type().is_file()
                || leaf(p).starts_with('.')
                || !(cache && leaf(p).ends_with("_0")
                    || storage
                        && matches!(p.extension().and_then(|s| s.to_str()), Some("log" | "ldb"))
                    || stream)
            {
                continue;
            }
            if let Err(e) = binary_context(out, p) {
                if e.is::<rusqlite::Error>() {
                    return Err(e);
                }
                failed += 1;
                if failed <= 10 {
                    issue(
                        out,
                        p,
                        "Malformed or unsupported file in the browser activity folder",
                    )?
                }
            }
        }
        if failed > 10 {
            issue(
                out,
                input,
                &format!("{failed} files skipped. Only the first ten paths are listed."),
            )?
        }
    } else if matches!(
        leaf(input),
        "sync.db"
            | "Cookies"
            | "cookies.sqlite"
            | "Cache.db"
            | "webappsstore.sqlite"
            | "localstorage.sqlite"
    ) {
        let tmp = tempfile::tempdir()?;
        let db = snapshot(input, tmp.path())?;
        if leaf(input) == "sync.db" {
            biome::devices(&db, out, input)?
        } else {
            site(&db, out, input)?
        }
    } else {
        binary_context(out, input)?
    }
    Ok(out.query_row("SELECT count(*) FROM browser_context", [], |r| r.get(0))?)
}

// A comparison group requires a named user under a captured home tree. Never
// pair two loose profiles just because they share a profile name.
pub(crate) fn capture(out: &Connection, input: &Path) -> Result<()> {
    let full = input.canonicalize()?;
    let mut root = full.as_path();
    let mut user = None;
    for home in full.ancestors() {
        let Some(base) = home.parent() else { continue };
        if ((base.ends_with("Users") || base.ends_with("var"))
            && (full.starts_with(home.join("Library")) || full.starts_with(home.join("AppData")))
            && (!base.ends_with("var") || home.ends_with("root")))
            || (base.ends_with("home")
                && [".config", ".mozilla", ".cache"]
                    .iter()
                    .any(|d| full.starts_with(home.join(d))))
        {
            root = base.parent().context("No capture root")?;
            if base.ends_with("var") && root.ends_with("private") {
                root = root.parent().context("Missing root")?
            }
            user = Some(leaf(home).to_owned());
            break;
        }
    }
    let relative = full
        .strip_prefix(root)?
        .to_string_lossy()
        .replace('\\', "/");
    if root.ends_with("System/Volumes/Data") {
        root = root.ancestors().nth(3).context("Missing volume root")?;
    }
    let scope = crate::macos::collection(root, "")?;
    let mut group = scope.clone();
    let mut snapshot = None;
    if let Some(parent) = root.parent() {
        if ["Snapshots", "Backups", "Time Machine", "ShadowCopies"].contains(&leaf(parent)) {
            group = crate::macos::collection(parent.parent().context("Missing collection")?, "")?;
            snapshot = Some(leaf(root).to_owned());
        } else if root.ends_with("Live") {
            group = crate::macos::collection(parent, "")?;
        } else if let Some(machine) = parent
            .parent()
            .filter(|p| p.parent().is_some_and(|a| a.ends_with("Backups.backupdb")))
        {
            group = crate::macos::collection(&machine.join(leaf(root)), "")?;
            snapshot = Some(leaf(parent).to_owned());
        }
    }
    out.execute_batch("CREATE TABLE browser_capture(scope TEXT,account TEXT,group_root TEXT,snapshot TEXT,relative_path TEXT);")?;
    out.execute(
        "INSERT INTO browser_capture VALUES(?,?,?,?,?)",
        params![scope, user, group, snapshot, relative],
    )?;
    Ok(())
}
