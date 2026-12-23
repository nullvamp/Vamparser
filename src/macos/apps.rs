//! Installation, application policy and privacy decisions from collected files.
mod bom;
mod installer;
mod security;
use super::{clean, collection, name, number, plist, startup::local_path, text};
use crate::{browser, output::staged_output, time::forensic};
use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use plist::{Dictionary, Value};
use rusqlite::{params, Connection};
pub(super) use security::unified;
use std::{fs::File, path::Path};

#[derive(Default)]
struct Item {
    kind: &'static str,
    summary: String,
    locator: String,
    stamp: Option<String>,
    raw: Option<String>,
    package: Option<String>,
    packages: Option<String>,
    version: Option<String>,
    bundle: Option<String>,
    path: Option<String>,
    agent: Option<String>,
    status: Option<String>,
    service: Option<String>,
    code: Option<i64>,
    reason: Option<i64>,
    target: Option<String>,
    team: Option<String>,
    hash: Option<String>,
    detail: Option<String>,
    transaction: Option<String>,
    filename: Option<String>,
}
struct Source<'a> {
    db: &'a Connection,
    path: String,
    scope: String,
    account: Option<String>,
}
impl Source<'_> {
    fn save(&self, r: &Item) -> Result<()> {
        self.db
            .prepare_cached(
                "INSERT INTO macos_apps VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            )?
            .execute(params![
                self.scope,
                self.path,
                r.locator,
                r.kind,
                r.summary,
                r.stamp,
                r.raw,
                self.account,
                r.package,
                r.version,
                r.bundle,
                r.path,
                r.agent,
                r.status,
                r.service,
                r.code,
                r.reason,
                r.target,
                r.team,
                r.hash,
                r.detail,
                r.transaction,
                r.filename,
                r.packages
            ])?;
        Ok(())
    }
    fn warn(&self, msg: &str) -> Result<()> {
        self.db.execute(
            "INSERT INTO app_issues VALUES(?,?)",
            params![self.path, msg],
        )?;
        Ok(())
    }
}
fn unix(v: i64) -> Option<String> {
    forensic(DateTime::<Utc>::from_timestamp(v, 0).filter(|_| v > 0 && v < 253402300800))
}
fn timestamp(s: &str) -> Option<String> {
    let t = DateTime::parse_from_rfc3339(s)
        .or_else(|_| DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f%z"))
        .or_else(|_| DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f %z"))
        .ok()?;
    forensic(Some(t.to_utc()))
}
fn date(d: &Dictionary, k: &str, r: &mut Item) {
    if let Some(t) = d.get(k).and_then(Value::as_date) {
        let t: std::time::SystemTime = t.into();
        let t: DateTime<Utc> = t.into();
        r.raw = Some(t.to_rfc3339());
        r.stamp = forensic(Some(t))
    } else if let Some(t) = text(d, k) {
        r.stamp = timestamp(&t);
        r.raw = Some(t)
    } else if let Some(t) = d
        .get(k)
        .and_then(Value::as_real)
        .or_else(|| number(d, k).map(|n| n as f64))
    {
        r.raw = Some(t.to_string());
        r.stamp = super::web::cocoa(Some(t));
    }
}
fn root(p: &Path) -> Result<(String, Option<String>)> {
    let leaf = name(p)?;
    let dir = p.parent().context("No source directory")?;
    let suffix = match leaf {
        "InstallHistory.plist" => "Library/Receipts",
        "TCC.db" => "Library/Application Support/com.apple.TCC",
        "XPdb" if dir.ends_with("xprotect/db") => "var/protected/xprotect/db",
        "XPdb" => "var/protected/xprotect",
        ".LastGKReject" if dir.ends_with("var/db") => "var/db",
        "ExecPolicy" | ".LastGKReject" => "var/db/SystemPolicyConfiguration",
        _ if leaf.starts_with("XProtect_") && leaf.ends_with(".diag") => {
            "Library/Logs/DiagnosticReports"
        }
        _ if leaf.starts_with("install.log") => "var/log",
        _ if dir.ends_with("Library/Receipts") => "Library/Receipts",
        _ => "var/db/receipts",
    };
    let mut base = if leaf == "Info.plist" {
        dir.ancestors()
            .find(|d| d.ends_with("Applications"))
            .and_then(Path::parent)
    } else if dir.ends_with(suffix) {
        dir.ancestors().nth(Path::new(suffix).components().count())
    } else {
        None
    };
    let mut account = None;
    if let Some(home) = base {
        if home.parent().is_some_and(|v| v.ends_with("Users")) || home.ends_with("var/root") {
            account = Some(name(home)?.to_owned());
            base = home.ancestors().nth(2)
        }
    }
    let mut base = base.unwrap_or(p);
    if base.ends_with("private") {
        base = base.parent().context("Missing collection")?
    }
    if base.ends_with("System/Volumes/Data") {
        base = base.ancestors().nth(3).context("Missing volume")?
    }
    Ok((collection(base, "")?, account))
}
fn metadata(src: &Source, p: &Path) -> Result<()> {
    let d = plist(File::open(p)?)?;
    let app = p
        .parent()
        .filter(|v| v.ends_with("Contents"))
        .and_then(Path::parent)
        .filter(|v| v.extension().is_some_and(|s| s == "app"))
        .context("Expected App.app/Contents/Info.plist")?;
    let bundle = text(&d, "CFBundleIdentifier").context("Missing bundle identifier")?;
    let path = app
        .ancestors()
        .find(|v| v.ends_with("Applications"))
        .and_then(Path::parent)
        .and_then(|a| app.strip_prefix(a).ok())
        .map(|s| {
            let rel = s.to_string_lossy().replace('\\', "/");
            match src.account.as_deref() {
                Some("root") => format!("/var/root/{rel}"),
                Some(u) => format!("/Users/{u}/{rel}"),
                None => format!("/{rel}"),
            }
        });
    let target = text(&d, "CFBundleExecutable")
        .filter(|s| !s.contains(['/', '\\']) && !matches!(s.as_str(), "." | ".."))
        .and_then(|s| Some(format!("{}/Contents/MacOS/{s}", path.as_ref()?)));
    src.save(&Item {
        kind: "macos_app_bundle",
        summary: format!("Application bundle - {bundle}"),
        bundle: Some(bundle),
        version: text(&d, "CFBundleShortVersionString").or_else(|| text(&d, "CFBundleVersion")),
        path,
        target,
        locator: "CFBundleIdentifier".into(),
        ..Default::default()
    })
}
fn read(db: &Connection, p: &Path) -> Result<()> {
    let (scope, account) = root(p)?;
    let src = Source {
        db,
        path: collection(p, "")?,
        scope,
        account,
    };
    match name(p)? {
        "InstallHistory.plist" => installer::history(&src, p),
        "Info.plist" => metadata(&src, p),
        "ExecPolicy" | "XPdb" | "TCC.db" => security::database(&src, p),
        ".LastGKReject" => security::reject(&src, p),
        n if n.starts_with("XProtect_") && n.ends_with(".diag") => security::diagnostic(&src, p),
        n if n.starts_with("install.log") => installer::logs(&src, p),
        n if n.ends_with(".plist") => installer::receipt(&src, p),
        n if n.ends_with(".bom") => bom::paths(&src, p),
        _ => bail!("Unsupported Mac application input"),
    }
}
pub fn parse(input: &Path, output: &Path) -> Result<usize> {
    let m = input.symlink_metadata()?;
    ensure!(m.is_file() || m.is_dir(), "Expected regular evidence");
    let p = input.canonicalize()?;
    staged_output(output, |db| {
        db.execute_batch("CREATE TABLE macos_apps(scope TEXT,source_path TEXT,source_locator TEXT,kind TEXT,summary TEXT,time_utc TEXT,original_time TEXT,account TEXT,
 package_id TEXT,version TEXT,bundle_id TEXT,file_path TEXT,agent TEXT,status TEXT,service TEXT,status_code INTEGER,auth_reason INTEGER,
 target TEXT,team_id TEXT,code_hash TEXT,detail TEXT,transaction_id TEXT,package_filename TEXT,package_ids TEXT);
 CREATE INDEX app_receipts ON macos_apps(source_path) WHERE kind='macos_app_receipt';
 CREATE TABLE app_issues(source_path TEXT,issue TEXT);")?;
        if m.is_dir() {
            ensure!(
                p.ends_with("var/db/receipts") || p.ends_with("Library/Receipts"),
                "Select an extracted receipts folder"
            );
            let mut entries = Vec::new();
            for item in walkdir::WalkDir::new(&p)
                .min_depth(1)
                .max_depth(1)
                .sort_by_file_name()
            {
                let entry = item?;
                if !entry.file_type().is_file() {
                    continue;
                }
                let n = name(entry.path())?;
                if !n.starts_with('.') && (n.ends_with(".plist") || n.ends_with(".bom")) {
                    entries.push(entry.into_path())
                }
            }
            ensure!(!entries.is_empty(), "No receipts in selected folder");
            // Read the plist first, so BOM members can use its package ID and install prefix.
            entries.sort_by_key(|f| f.extension().is_some_and(|s| s == "bom"));
            let mut ok = 0;
            for f in &entries {
                db.execute_batch("SAVEPOINT receipt")?;
                if let Err(e) = read(db, f) {
                    if e.is::<rusqlite::Error>() {
                        return Err(e);
                    }
                    db.execute_batch("ROLLBACK TO receipt")?;
                    db.execute(
                        "INSERT INTO app_issues VALUES(?,?)",
                        params![collection(f, "")?, e.to_string()],
                    )?;
                } else {
                    ok += 1
                }
                db.execute_batch("RELEASE receipt")?;
            }
            ensure!(ok > 0, "No readable receipts or package file lists");
        } else {
            read(db, &p)?
        }
        let issues: i64 = db.query_row("SELECT count(*) FROM app_issues", [], |r| r.get(0))?;
        if issues > 0 {
            eprintln!("{issues} Mac application evidence warnings. See app_issues.")
        }
        Ok(db.query_row("SELECT count(*) FROM macos_apps", [], |r| r.get(0))?)
    })
}
