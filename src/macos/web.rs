//! Offline browser and Launch Services records. Keep the user, profile and
//! source row with every event, including activity copied from other devices.
use super::{collection, name, number, plist, startup::local_path, text};
use crate::{browser, output::staged_output, time::forensic};
use anyhow::{ensure, Context, Result};
use plist::{Dictionary, Value};
use rusqlite::{params, Connection};
use std::{fs::File, path::Path, time::SystemTime};

struct Capture {
    scope: String,
    path: String,
    account: Option<String>,
    profile: Option<String>,
}

impl Capture {
    fn new(input: &Path) -> Result<Self> {
        let full = input.canonicalize()?;
        let mut account = None;
        let mut suffix = String::new();
        for lib in full.ancestors().filter(|p| p.ends_with("Library")) {
            let Some(home) = lib.parent() else { continue };
            if home.parent().is_some_and(|p| p.ends_with("Users")) || home.ends_with("var/root") {
                let root = home.ancestors().nth(2).context("Missing capture root")?;
                suffix = full
                    .strip_prefix(root)?
                    .to_string_lossy()
                    .replace('\\', "/");
                account = Some(name(home)?.to_owned());
                break;
            }
        }
        if suffix.is_empty()
            && full.ends_with("Library/Application Support/Knowledge/knowledgeC.db")
        {
            suffix = "Library/Application Support/Knowledge/knowledgeC.db".into();
        }
        let profile = match name(input)? {
            "History" | "places.sqlite" | "History.db" | "Downloads.plist" => input
                .parent()
                .and_then(|p| p.file_name())
                .map(|v| v.to_string_lossy().into_owned()),
            _ => None,
        };
        Ok(Self {
            scope: collection(&full, &suffix)?,
            path: input.display().to_string(),
            profile,
            account,
        })
    }
    fn target(&self, raw: &str) -> Option<String> {
        if let Some(rel) = raw.strip_prefix("~/") {
            let user = self.account.as_deref()?;
            return if user == "root" {
                Some(format!("/var/root/{rel}"))
            } else {
                Some(format!("/Users/{user}/{rel}"))
            };
        }
        local_path(&Value::String(raw.into()))
    }
}

pub(crate) fn cocoa(seconds: Option<f64>) -> Option<String> {
    let micros = (seconds? * 1_000_000.).round();
    if !micros.is_finite() {
        return None;
    }
    forensic(chrono::DateTime::from_timestamp_micros(
        (micros as i64).checked_add(978_307_200_000_000)?,
    ))
}

pub(super) fn date(d: &Dictionary, k: &str) -> (Option<String>, Option<String>) {
    let v = d.get(k);
    if let Some(t) = v.and_then(Value::as_date) {
        let instant: SystemTime = t.into();
        let dt: chrono::DateTime<chrono::Utc> = instant.into();
        // A binary plist stores fractional seconds. Round once at the timeline
        // precision, retaining the finer source conversion separately.
        use chrono::SubsecRound;
        return (forensic(Some(dt.round_subsecs(6))), Some(dt.to_rfc3339()));
    }
    let seconds = v.and_then(|v| {
        v.as_real()
            .or_else(|| v.as_signed_integer().map(|n| n as f64))
    });
    (cocoa(seconds), seconds.map(|v| v.to_string()))
}

fn safari_downloads(out: &Connection, c: &Capture, input: &Path) -> Result<()> {
    let p = plist(File::open(input)?)?;
    let items = p
        .get("DownloadHistory")
        .and_then(Value::as_array)
        .context("Missing Safari DownloadHistory array")?;
    let mut save=out.prepare("INSERT INTO macos_web(scope,source_path,account,profile,source_locator,kind,summary,browser,
    time_utc,original_time,end_utc,original_end,url,recorded_path,target_path,post_path,identifier,received_bytes,total_bytes)
    VALUES(?,?,?,?,?,'macos_web_download','Safari download','Safari',?,?,?,?,?,?,?,?,?,?,?)")?;
    for (idx, item) in items.iter().enumerate() {
        let Some(d) = item.as_dictionary() else {
            continue;
        };
        let (start, raw) = date(d, "DownloadEntryDateAddedKey");
        let (end, finish) = date(d, "DownloadEntryDateFinishedKey");
        let get = |key| d.get(key).and_then(Value::as_string);
        let path = get("DownloadEntryPath");
        let url = get("DownloadEntryURL");
        if url.is_none() && path.is_none() {
            continue;
        }
        save.execute(params![
            c.scope,
            c.path,
            c.account,
            c.profile,
            format!("DownloadHistory[{idx}]"),
            start,
            raw,
            end,
            finish,
            url,
            path,
            path.and_then(|p| c.target(p)),
            get("DownloadEntryPostPath"),
            text(d, "DownloadEntryIdentifier"),
            number(d, "DownloadEntryProgressBytesSoFar"),
            number(d, "DownloadEntryProgressTotalToLoad")
        ])?;
    }
    Ok(())
}

// Optional columns vary across system versions. Only project fixed identifiers.
fn optional(db: &Connection, table: &str, fields: &[&str]) -> Result<String> {
    let cols = browser::columns(db, table)?;
    Ok(fields
        .iter()
        .map(|n| {
            if cols.contains(&n.to_ascii_lowercase()) {
                format!("v.{n}")
            } else {
                "NULL".into()
            }
        })
        .collect::<Vec<_>>()
        .join(","))
}

fn safari(db: &Connection, out: &Connection, c: &Capture) -> Result<()> {
    ensure!(
        browser::has(db, "history_visits")? && browser::has(db, "history_items")?,
        "Missing Safari history tables"
    );
    let fields = optional(
        db,
        "history_visits",
        &[
            "title",
            "load_successful",
            "redirect_source",
            "redirect_destination",
            "origin",
            "http_non_get",
            "synthesized",
        ],
    )?;
    let mut q=db.prepare(&format!("SELECT v.id,v.visit_time,i.url,v.history_item,{fields} FROM history_visits v LEFT JOIN history_items i ON i.id=v.history_item"))?;
    let mut rows = q.query([])?;
    let mut save=out.prepare("INSERT INTO macos_web(scope,source_path,account,profile,source_locator,kind,summary,browser,
 time_utc,original_time,url,url_id,title,load_successful,redirect_source,redirect_destination,origin,http_non_get,synthesized)
 VALUES(?,?,?,?,?,'macos_web_visit','Safari history visit','Safari',?,?,?,?,?,?,?,?,?,?,?)")?;
    while let Some(r) = rows.next()? {
        let t: Option<f64> = r.get(1)?;
        save.execute(params![
            c.scope,
            c.path,
            c.account,
            c.profile,
            format!("history_visits.id={}", r.get::<_, i64>(0)?),
            cocoa(t),
            t.map(|v| v.to_string()),
            r.get::<_, rusqlite::types::Value>(2)?,
            r.get::<_, rusqlite::types::Value>(3)?,
            r.get::<_, rusqlite::types::Value>(4)?,
            r.get::<_, rusqlite::types::Value>(5)?,
            r.get::<_, rusqlite::types::Value>(6)?,
            r.get::<_, rusqlite::types::Value>(7)?,
            r.get::<_, rusqlite::types::Value>(8)?,
            r.get::<_, rusqlite::types::Value>(9)?,
            r.get::<_, rusqlite::types::Value>(10)?
        ])?;
    }
    Ok(())
}

fn quarantine(db: &Connection, out: &Connection, c: &Capture) -> Result<()> {
    ensure!(
        browser::has(db, "LSQuarantineEvent")?,
        "Missing quarantine events"
    );
    let fields = optional(
        db,
        "LSQuarantineEvent",
        &[
            "LSQuarantineEventIdentifier",
            "LSQuarantineAgentBundleIdentifier",
            "LSQuarantineAgentName",
            "LSQuarantineDataURLString",
            "LSQuarantineOriginURLString",
            "LSQuarantineTypeNumber",
            "LSQuarantineOriginTitle",
        ],
    )?;
    let mut q = db.prepare(&format!(
        "SELECT v.rowid,v.LSQuarantineTimeStamp,{fields} FROM LSQuarantineEvent v"
    ))?;
    let mut rows = q.query([])?;
    let mut save = out.prepare(
        "INSERT INTO macos_web(scope,source_path,account,source_locator,kind,summary,
 time_utc,original_time,identifier,bundle_id,agent,url,referrer,quarantine_type,title)
 VALUES(?,?,?,?,'macos_web_quarantine','Launch Services quarantine event',?,?,?,?,?,?,?,?,?)",
    )?;
    while let Some(r) = rows.next()? {
        let t: Option<f64> = r.get(1)?;
        save.execute(params![
            c.scope,
            c.path,
            c.account,
            format!("LSQuarantineEvent.rowid={}", r.get::<_, i64>(0)?),
            cocoa(t),
            t.map(|v| v.to_string()),
            r.get::<_, rusqlite::types::Value>(2)?,
            r.get::<_, rusqlite::types::Value>(3)?,
            r.get::<_, rusqlite::types::Value>(4)?,
            r.get::<_, rusqlite::types::Value>(5)?,
            r.get::<_, rusqlite::types::Value>(6)?,
            r.get::<_, rusqlite::types::Value>(7)?,
            r.get::<_, rusqlite::types::Value>(8)?
        ])?;
    }
    Ok(())
}

fn knowledge(db: &Connection, out: &Connection, c: &Capture) -> Result<()> {
    ensure!(browser::has(db, "ZOBJECT")?, "Missing KnowledgeC objects");
    let device = browser::has(db, "ZSOURCE")?
        && browser::columns(db, "ZSOURCE")?.contains("zdeviceid")
        && browser::columns(db, "ZOBJECT")?.contains("zsource");
    let (source, join) = if device {
        ("s.ZDEVICEID", "LEFT JOIN ZSOURCE s ON s.Z_PK=v.ZSOURCE")
    } else {
        ("NULL", "")
    };
    let end = optional(db, "ZOBJECT", &["ZENDDATE"])?;
    let mut q=db.prepare(&format!("SELECT v.Z_PK,v.ZSTREAMNAME,v.ZSTARTDATE,{end},v.ZVALUESTRING,{source} FROM ZOBJECT v {join}
 WHERE v.ZSTREAMNAME IN ('/app/usage','/app/inFocus') AND length(v.ZVALUESTRING)>0"))?;
    let mut rows = q.query([])?;
    let mut save=out.prepare("INSERT INTO macos_web(scope,source_path,account,source_locator,kind,summary,
 time_utc,original_time,end_utc,original_end,bundle_id,device_id,stream) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
    while let Some(r) = rows.next()? {
        let stream: String = r.get(1)?;
        let (kind, label) = if stream == "/app/usage" {
            ("macos_web_app_usage", "Application usage")
        } else {
            ("macos_web_app_focus", "Application focus")
        };
        let start: Option<f64> = r.get(2)?;
        let end: Option<f64> = r.get(3)?;
        let bundle: String = r.get(4)?;
        save.execute(params![
            c.scope,
            c.path,
            c.account,
            format!("ZOBJECT.Z_PK={}", r.get::<_, i64>(0)?),
            kind,
            format!("{label} - {bundle}"),
            cocoa(start),
            start.map(|v| v.to_string()),
            cocoa(end),
            end.map(|v| v.to_string()),
            bundle,
            r.get::<_, rusqlite::types::Value>(5)?,
            stream
        ])?;
    }
    Ok(())
}

fn history(db: &Connection, out: &Connection, c: &Capture, input: &Path) -> Result<()> {
    browser::read(db, out, input, true)?;
    let args = params![c.scope, c.account, c.profile];
    out.execute("INSERT INTO macos_web(scope,account,profile,source_path,browser,source_locator,kind,summary,time_utc,original_time,url,title,from_visit,transition,duration_us,visit_source,device_id)
 SELECT ?1,?2,?3,source_path,browser,(CASE browser WHEN 'Firefox' THEN 'moz_historyvisits' ELSE 'visits' END)||'.id='||visit_id,
 'macos_web_visit',browser||' history visit',visited_utc,raw_time,url,title,from_visit,transition,duration_us,visit_source,originator_guid FROM browser_visits",args)?;
    out.execute("INSERT INTO macos_web(scope,account,profile,source_path,browser,source_locator,kind,summary,time_utc,original_time,end_utc,original_end,recorded_path,received_bytes,total_bytes,state,url,annotation_utc,metadata_id,metadata,url_chain,opened,referrer,tab_url,mime_type,interrupt_reason,identifier)
 SELECT ?1,?2,?3,source_path,browser,(CASE browser WHEN 'Firefox' THEN 'moz_annos' ELSE 'downloads' END)||'.id='||download_id,
 'macos_web_download',browser||' download',started_utc,raw_start,ended_utc,raw_end,target_path,received_bytes,total_bytes,state,final_url,annotation_utc,metadata_id,metadata,url_chain,opened,referrer,tab_url,mime_type,interrupt_reason,guid FROM browser_downloads",args)?;
    out.execute("INSERT INTO macos_web(scope,account,profile,source_path,browser,source_locator,kind,summary,time_utc,url,title,url_id,keyword_or_parent_id)
 SELECT ?1,?2,?3,source_path,browser,(CASE kind WHEN 'search' THEN 'keyword_search_terms.rowid=' ELSE 'moz_bookmarks.id=' END)||item_id,
 'macos_web_'||kind,browser||' '||kind,added_utc,url,label,url_id,keyword_or_parent_id FROM browser_items",args)?;
    let mut paths =
        out.prepare("SELECT rowid,recorded_path FROM macos_web WHERE recorded_path IS NOT NULL")?;
    let mut rows = paths.query([])?;
    let mut update = out.prepare("UPDATE macos_web SET target_path=?1 WHERE rowid=?2")?;
    while let Some(row) = rows.next()? {
        let raw: String = row.get(1)?;
        if let Some(path) = c.target(&raw) {
            update.execute(params![path, row.get::<_, rusqlite::types::Value>(0)?])?;
        }
    }
    Ok(())
}

pub fn parse(input: &Path, output: &Path) -> Result<usize> {
    if browser::context::supported(input) {
        return staged_output(output, |out| browser::context::read(input, out));
    }
    ensure!(
        input.symlink_metadata()?.is_file(),
        "Expected a collected file"
    );
    let c = Capture::new(input)?;
    staged_output(output, |out| {
        out.execute_batch("CREATE TABLE macos_web(
    scope TEXT NOT NULL,source_path TEXT NOT NULL,source_locator TEXT NOT NULL,account TEXT,
    kind TEXT NOT NULL,summary TEXT NOT NULL,time_utc TEXT,original_time TEXT,end_utc TEXT,original_end TEXT,
    browser TEXT,profile TEXT,url TEXT,title TEXT,target_path TEXT,recorded_path TEXT,post_path TEXT,
    url_chain TEXT,referrer TEXT,tab_url TEXT,opened INTEGER,state INTEGER,received_bytes INTEGER,total_bytes INTEGER,
    identifier TEXT,agent TEXT,bundle_id TEXT,device_id TEXT,stream TEXT,quarantine_type INTEGER,
    from_visit INTEGER,transition INTEGER,duration_us INTEGER,visit_source INTEGER,url_id INTEGER,keyword_or_parent_id INTEGER,
    load_successful INTEGER,redirect_source INTEGER,redirect_destination INTEGER,origin INTEGER,http_non_get INTEGER,
    synthesized INTEGER,annotation_utc TEXT,metadata_id INTEGER,metadata TEXT,mime_type TEXT,interrupt_reason INTEGER);")?;
        browser::context::capture(out, input)?;
        let file = name(input)?;
        let mut extra = 0;
        if file == "Downloads.plist" {
            safari_downloads(out, &c, input)?;
        } else {
            let tmp = tempfile::tempdir()?;
            let db = browser::snapshot(input, tmp.path())?;
            match file {
                "History.db" => safari(&db, out, &c)?,
                "com.apple.LaunchServices.QuarantineEventsV2" => quarantine(&db, out, &c)?,
                "knowledgeC.db" => knowledge(&db, out, &c)?,
                _ => history(&db, out, &c, input)?,
            }
            if matches!(file, "History.db" | "History" | "places.sqlite") {
                extra = browser::recovery::recover(input, &db, out)?;
            }
        }
        Ok(extra
            + out.query_row("SELECT count(*) FROM macos_web", [], |r| {
                r.get::<_, usize>(0)
            })?)
    })
}
