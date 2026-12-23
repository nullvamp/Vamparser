//! Offline logs. Store native ticks and event numbers separately from wall time.
mod fse;
mod launchd;
mod logs;
mod recovery;
use super::collection;
use anyhow::{ensure, Result};
use rusqlite::{params, Connection};
use std::path::{Path, PathBuf};

#[derive(Default)]
struct Activity {
    kind: String,
    summary: String,
    locator: String,
    time: Option<String>,
    original: Option<String>,
    path: Option<String>,
    process: Option<String>,
    uid: Option<u32>,
    pid: Option<String>,
    thread: Option<String>,
    boot: Option<String>,
    ticks: Option<String>,
    level: Option<String>,
    subsystem: Option<String>,
    category: Option<String>,
    message: Option<String>,
    missing: Option<String>,
    activity: Option<String>,
    sender: Option<String>,
    process_uuid: Option<String>,
    event_id: Option<String>,
    file_id: Option<String>,
    flags: Option<String>,
    actions: Option<String>,
    object: Option<String>,
    version: Option<u8>,
    extra: Option<i32>,
    path_hex: Option<String>,
    estimate: Option<String>,
    time_basis: Option<String>,
    clock_files: Option<String>,
}
struct Output<'a> {
    db: &'a Connection,
    scope: String,
    path: String,
    rows: usize,
    missing_time: usize,
    missing_message: usize,
    issues: Vec<String>,
    warnings: usize,
}
impl Output<'_> {
    fn warn(&mut self, note: impl Into<String>) {
        self.warnings += 1;
        if self.issues.len() < 5 {
            self.issues.push(note.into())
        }
    }
    fn save(&mut self, r: Activity) -> Result<()> {
        if r.time.is_none() {
            self.missing_time += 1
        }
        if r.missing.is_some() {
            self.missing_message += 1
        }
        self.db
            .prepare_cached(
                "INSERT INTO macos_activity VALUES(
         ?,?,?,?,?,?,?,?,?,?, ?,?,?,?,?,?,?,?,?,?, ?,?,?,?,?,?,?,?,?,?, ?,?,?,?,?,NULL)",
            )?
            .execute(params![
                self.scope,
                self.path,
                r.locator,
                r.kind,
                r.summary,
                r.time,
                r.original,
                r.path,
                r.process,
                r.uid,
                r.pid,
                r.thread,
                r.boot,
                r.ticks,
                r.level,
                r.subsystem,
                r.category,
                r.message,
                r.missing,
                r.activity,
                r.sender,
                r.process_uuid,
                r.event_id,
                r.file_id,
                r.flags,
                r.actions,
                r.object,
                r.version,
                r.extra,
                r.path_hex,
                r.time.is_none(),
                r.missing.is_some(),
                r.estimate,
                r.time_basis,
                r.clock_files
            ])?;
        self.rows += 1;
        Ok(())
    }
    fn finish(&self) -> Result<()> {
        let reason = self.issues.join(" / ");
        if self.warnings != 0 || (self.missing_time > 0 && self.path.ends_with(".tracev3")) {
            eprintln!(
                "{} records, {} warnings, {} without UTC. {}",
                self.rows, self.warnings, self.missing_time, reason
            )
        }
        self.db.execute(
            "INSERT INTO macos_activity_files VALUES(?,?,?,?,?,?,?)",
            params![
                self.scope,
                self.path,
                self.rows,
                self.missing_time,
                self.missing_message,
                self.warnings,
                reason
            ],
        )?;
        Ok(())
    }
}
fn schema(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE macos_activity(
        scope TEXT NOT NULL,source_path TEXT NOT NULL,source_locator TEXT NOT NULL,kind TEXT NOT NULL,
        summary TEXT NOT NULL,time_utc TEXT,original_time TEXT,path TEXT,process TEXT,uid INTEGER,
        pid TEXT,thread_id TEXT,boot_uuid TEXT,continuous_time TEXT,level TEXT,subsystem TEXT,
        category TEXT,message TEXT,missing TEXT,activity_id TEXT,sender TEXT,process_uuid TEXT,
        event_id TEXT,file_id TEXT,flags TEXT,actions TEXT,item_type TEXT,format_version INTEGER,
        extra_value INTEGER,path_hex TEXT,undated INTEGER,unresolved INTEGER,
        estimated_utc TEXT,time_basis TEXT,clock_sources TEXT,message_source TEXT);
        CREATE TABLE macos_clock_files(boot_uuid TEXT,path TEXT,sha256 TEXT,local INTEGER,PRIMARY KEY(boot_uuid,path));
        CREATE TABLE macos_activity_files(scope TEXT,source_path TEXT,records INTEGER,
        undated INTEGER,unresolved INTEGER,warnings INTEGER,details TEXT);")?;
    Ok(())
}

pub fn unified(input: &Path, output: &Path, collection: Option<&Path>) -> Result<usize> {
    run(input, output, false, collection)
}
pub fn fsevents(input: &Path, output: &Path) -> Result<usize> {
    run(input, output, true, None)
}

fn run(input: &Path, output: &Path, fslog: bool, search: Option<&Path>) -> Result<usize> {
    let info = input.symlink_metadata()?;
    ensure!(
        info.is_dir() || info.is_file(),
        "Select a regular file or folder"
    );
    let input = input.canonicalize()?;
    let mut files = Vec::new();
    let mut companions = logs::Companions::default();
    if info.is_file() {
        files.push(input.clone());
    } else {
        let depth = if fslog { 1 } else { 3 };
        for entry in walkdir::WalkDir::new(&input)
            .max_depth(depth)
            .follow_links(false)
        {
            let entry = entry?;
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let rel = path.strip_prefix(&input)?;
            ensure!(
                path.canonicalize()?.starts_with(&input),
                "Companion outside the selected folder"
            );
            if fslog {
                if fse::journal_name(rel) {
                    files.push(path.to_path_buf())
                }
            } else if companions.add(&input, rel)? {
                files.push(path.to_path_buf())
            }
        }
    }
    ensure!(
        !files.is_empty(),
        "No supported Mac log files in this folder"
    );
    files.sort();
    companions.times.sort();
    let mut recovery = recovery::Recovery::new(search, &input, &companions.times)?;
    let suffix = if fslog {
        if info.is_dir() {
            ".fseventsd".to_owned()
        } else {
            format!(".fseventsd/{}", super::name(&input)?)
        }
    } else if info.is_dir() && input.ends_with("var/db") {
        "var/db".into()
    } else if info.is_dir() && input.ends_with("var/db/diagnostics") {
        "var/db/diagnostics".into()
    } else {
        String::new()
    };
    let scope = collection(&input, &suffix)?;
    crate::output::staged_output(output, |db| {
        schema(db)?;
        let mut count = 0;
        let mut failed = 0;
        for path in &files {
            ensure!(
                path.canonicalize()?.starts_with(&input),
                "Invalid file outside selected collection"
            );
            let mut out = Output {
                db,
                scope: scope.clone(),
                path: collection(path, "")?,
                rows: 0,
                missing_time: 0,
                missing_message: 0,
                issues: vec![],
                warnings: 0,
            };
            let result = if fslog {
                fse::read(&mut out, path)
            } else if info.is_file()
                && matches!(
                    path.extension().and_then(|s| s.to_str()),
                    Some("json" | "jsonl" | "ndjson")
                )
            {
                logs::export(&mut out, path)
            } else {
                logs::native(&mut out, path, &companions, &mut recovery)
            };
            if let Err(error) = result {
                // A bad rotation must not erase valid records in the other files.
                if error.downcast_ref::<rusqlite::Error>().is_some()
                    || files.len() == 1 && out.rows == 0
                {
                    return Err(error);
                }
                failed += 1;
                out.warn(error.to_string());
            }
            out.finish()?;
            count += out.rows;
        }
        ensure!(
            count > 0 || failed == 0,
            "No readable records in the selected Mac files"
        );
        recovery.retry(db, &companions)?;
        if !fslog {
            launchd::extract(db)?;
            super::apps::unified(db)?;
            super::access::unified(db)?;
        }
        super::network::activity(db,fslog)?;
        let unresolved: i64 = db.query_row(
            "SELECT coalesce(sum(unresolved),0) FROM macos_activity_files",
            [],
            |r| r.get(0),
        )?;
        if unresolved > 0 {
            eprintln!("{unresolved} unresolved messages after checking related traces.")
        }
        Ok(count)
    })
}
pub(super) fn bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    ensure!(
        path.symlink_metadata()?.is_file(),
        "Expected a regular file"
    );
    let file = std::fs::File::open(path)?;
    ensure!(
        file.metadata()?.len() <= max,
        "File exceeds {} MiB",
        max >> 20
    );
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= max, "File grew during read");
    Ok(bytes)
}
