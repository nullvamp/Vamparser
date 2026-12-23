use super::*;
use rusqlite::{types::ValueRef, Row};

fn string(row: &Row<'_>, k: &str) -> Option<String> {
    match row.get_ref(k).ok()? {
        ValueRef::Integer(i) => Some(i.to_string()),
        ValueRef::Text(v) => clean(std::str::from_utf8(v).ok()?),
        ValueRef::Blob(v)
            if v.len() <= 64 && matches!(k, "cdhash" | "exec_cdhash" | "exec_sha256") =>
        {
            Some(v.iter().map(|v| format!("{v:02x}")).collect())
        }
        _ => None,
    }
}
fn read(
    src: &Source,
    db: &Connection,
    table: &str,
    required: &[&str],
    keys: &str,
    mut record: impl FnMut(&Row<'_>, &mut Item) -> Result<()>,
) -> Result<()> {
    let cols = browser::columns(db, table)?;
    ensure!(
        required.iter().all(|k| cols.contains(*k)),
        "Unsupported {table} columns"
    );
    let fields = keys
        .split_whitespace()
        .filter(|k| cols.contains(*k))
        .map(|k| format!("\"{k}\" AS \"{k}\""))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("SELECT rowid AS loc,{fields} FROM \"{table}\"");
    let mut q = db.prepare(&sql)?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let mut item = Item {
            locator: format!("{table}.rowid={}", row.get::<_, i64>(0)?),
            ..Default::default()
        };
        record(row, &mut item)?;
        src.save(&item)?
    }
    Ok(())
}
fn epoch(row: &Row<'_>, r: &mut Item, key: &str) {
    r.raw = string(row, key);
    r.stamp = r.raw.as_ref().and_then(|s| unix(s.parse().ok()?))
}
pub(super) fn database(s: &Source, p: &Path) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let db = browser::snapshot(p, tmp.path())?;
    match name(p)?{
 "TCC.db"=>{
 let cols=browser::columns(&db,"access")?;
 let modern=cols.contains("auth_value");
 ensure!(modern||cols.contains("allowed"),"Unsupported privacy database");
 read(s,&db,"access",&["service","client"],"service client client_type auth_value auth_reason allowed last_modified indirect_object_identifier",|row,r|{
 r.kind="macos_app_permission";
 let client=string(row,"client");
 match row.get::<_,i64>("client_type").ok(){
 Some(0)=>r.bundle=client,
 Some(1) if client.as_ref().is_some_and(|v|v.starts_with('/'))=>r.path=client,
 _=>r.detail=client.map(|s|format!("Unresolved client type - {s}"))
 }
 r.service=string(row,"service");
 r.code=row.get(if modern{"auth_value"}else{"allowed"}).ok();
 r.reason=row.get("auth_reason").ok();
 r.target=string(row,"indirect_object_identifier").filter(|t|t!="UNUSED");
 epoch(row,r,"last_modified");
 let status=match (modern,r.code){
 (_,Some(0))=>"Denied",(true,Some(2))|(false,Some(1))=>"Allowed",(true,Some(3))=>"Limited",_=>"Unknown"};
 r.status=Some(status.into());
 r.summary=format!("Privacy permission - {status} - {}",r.service.as_deref().unwrap_or("Unknown service"));
 Ok(())
 })
 }
 "XPdb"=>read(s,&db,"events",&["violated_rule","exec_path"],"id dt violated_rule exec_path exec_team_id exec_signing_id exec_cdhash exec_sha256 responsible_path reported",|row,r|{
 r.kind="macos_app_xprotect_behavior";
 r.raw=string(row,"dt");r.stamp=r.raw.as_deref().and_then(timestamp);
 r.path=string(row,"exec_path");r.target=string(row,"responsible_path");r.team=string(row,"exec_team_id");
 r.hash=string(row,"exec_cdhash");r.agent=string(row,"exec_signing_id");
 r.service=string(row,"violated_rule");r.code=row.get("reported").ok();
 r.detail=string(row,"exec_sha256").map(|v|format!("Executable SHA-256 {v}"));
 r.summary=format!("XProtect behavior rule - {}",r.service.as_deref().unwrap_or("Unknown"));
 Ok(())
 }),
 "ExecPolicy"=>{
 let mut found=false;
 for (table,kind,label) in [("policy_scan_cache","macos_app_assessment","Gatekeeper assessment cache"),("provenance_tracking","macos_app_provenance","Gatekeeper provenance")]{
 if !browser::has(&db,table)?{continue}
 let cols=browser::columns(&db,table)?;
 if !["cdhash","bundle_id","object_id","url"].iter().any(|k|cols.contains(*k)){
 s.warn(&format!("Unsupported {table} columns"))?;continue
 }
 read(s,&db,table,&[],"timestamp bundle_id cdhash team_identifier signing_identifier policy_match malware_result object_id volume_uuid url flags",|row,r|{
 r.kind=kind;r.summary=label.into();
 epoch(row,r,"timestamp");
 r.bundle=string(row,"bundle_id").filter(|v|v!="NOT_A_BUNDLE");
 r.agent=string(row,"signing_identifier");r.team=string(row,"team_identifier");r.hash=string(row,"cdhash");
 r.code=row.get("policy_match").ok();
 r.path=string(row,"url").and_then(|v|local_path(&Value::String(v)));
 r.detail=Some(["volume_uuid","object_id","malware_result","flags"].iter().filter_map(|k|Some(format!("{} = {}",k.replace('_'," "),string(row,k)?))).collect::<Vec<_>>().join(", "));
 Ok(())
 })?;
 found=true;
 }
 ensure!(found,"Unsupported ExecPolicy database");Ok(())
 }
 _=>bail!("Unknown security database")
 }
}
pub(super) fn reject(s: &Source, p: &Path) -> Result<()> {
    let d = plist(File::open(p)?)?;
    if d.is_empty() {
        return Ok(());
    }
    ensure!(
        d.contains_key("TimeStamp") || d.contains_key("BookmarkData"),
        "Unrecognized Gatekeeper record"
    );
    let mut r = Item {
        kind: "macos_app_reject",
        summary: "Gatekeeper rejection".into(),
        locator: ".LastGKReject".into(),
        service: text(&d, "XProtectMalwareType"),
        status: Some("Rejected".into()),
        path: d.get("BookmarkData").and_then(local_path),
        ..Default::default()
    };
    date(&d, "TimeStamp", &mut r);
    s.save(&r)
}
pub(super) fn diagnostic(s: &Source, p: &Path) -> Result<()> {
    let b = browser::context::sized(p, 16 * 1024 * 1024)?;
    let plist = Value::from_reader(std::io::Cursor::new(b))?;
    let items = plist.as_array().context("Expected a diagnostic array")?;
    for (i, d) in items.iter().enumerate() {
        let Some(d) = d.as_dictionary() else { continue };
        let Some(sig) = text(d, "XProtectSignatureName") else {
            continue;
        };
        let raw = name(p)?
            .strip_prefix("XProtect_")
            .and_then(|j| j.split_once('_'))
            .map(|(raw, _)| raw.to_owned());
        let url = text(d, "LSQuarantineDataURL")
            .map(|u| u.split(['?', '#']).next().unwrap_or("").to_string())
            .filter(|u| !u.contains('@'));
        s.save(&Item {
            kind: "macos_app_xprotect_signature",
            summary: format!("XProtect signature - {sig}"),
            locator: format!("Diagnostic[{i}]"),
            service: Some(sig),
            agent: text(d, "LSQuarantineAgentBundleIdentifier"),
            status: text(d, "UserAction")
                .or_else(|| number(d, "UserAction").map(|n| n.to_string())),
            target: url,
            raw,
            ..Default::default()
        })?
    }
    Ok(())
}

// Keep security observations attached to their original log rows. Never
// turn a numeric assessment or a routine scanner message into a detection.
pub(in crate::macos) fn unified(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE macos_security_log(activity_row INTEGER PRIMARY KEY,security_type TEXT,security_path TEXT,security_status TEXT,security_code INTEGER);")?;
    let mut q=db.prepare("SELECT rowid,process,subsystem,category,message FROM macos_activity WHERE kind='macos_unified_log' AND unresolved=0 AND length(message)<=65536
 AND (category='XPEvent.structured' OR process LIKE '%/syspolicyd' OR process='syspolicyd')")?;
    let mut rows = q.query([])?;
    let mut add = db.prepare("INSERT INTO macos_security_log VALUES(?,?,?,?,?)")?;
    while let Some(row) = rows.next()? {
        let field = |i| {
            row.get_ref(i)
                .ok()
                .and_then(|s| s.as_str().ok())
                .unwrap_or("")
        };
        let process = field(1).rsplit('/').next().unwrap_or("");
        let msg = field(4);
        let id: i64 = row.get(0)?;
        if field(2) == "com.apple.XProtectFramework.PluginAPI"
            && field(3) == "XPEvent.structured"
            && process.starts_with("XProtectRemediator")
        {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(msg) else {
                continue;
            };
            let Some(status) = v["status_message"].as_str().and_then(clean) else {
                continue;
            };
            add.execute(params![
                id,
                "macos_app_remediator",
                None::<String>,
                status,
                v["status_code"].as_i64()
            ])?;
        } else if process == "syspolicyd" {
            let Some((code, rest)) = msg
                .strip_prefix("GK evaluateScanResult: ")
                .and_then(|v| v.split_once(", PST: (path: "))
            else {
                continue;
            };
            let (Some(code), Some((path, _))) =
                (code.parse::<i64>().ok(), rest.split_once("), (team:"))
            else {
                continue;
            };
            let path = clean(path).filter(|v| v.starts_with('/') && !v.contains("<private>"));
            add.execute(params![id, "macos_app_scan", path, "Scan result", code])?;
        }
    }
    Ok(())
}
