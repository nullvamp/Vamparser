use anyhow::Result;
use evtx::EvtxParser;
use rusqlite::{params, Connection};
use serde_json::Value;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

fn files(p: &Path) -> Vec<PathBuf> {
    if p.is_file() {
        vec![p.to_owned()]
    } else {
        let mut v: Vec<_> = WalkDir::new(p)
            .into_iter()
            .filter_map(|x| x.ok())
            .filter(|x| {
                x.file_type().is_file()
                    && x.path()
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("evtx"))
            })
            .map(|x| x.into_path())
            .collect();
        v.sort();
        v
    }
}
fn text(v: Option<&Value>) -> Option<String> {
    v.map(|x| match x {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => x.to_string(),
    })
}
// Work from named payload fields only. Event IDs repeat between providers.
fn activity(
    provider: &str,
    channel: &str,
    id: i64,
    data: &Value,
) -> Option<(&'static str, Option<String>, String)> {
    let field = |name: &str| {
        data.get(name).and_then(|v| match v {
            Value::Number(n) => Some(n.to_string()),
            Value::String(s) if !s.is_empty() && s != "-" => Some(s.clone()),
            _ => None,
        })
    };
    let security = provider.eq_ignore_ascii_case("Microsoft-Windows-Security-Auditing")
        && channel.eq_ignore_ascii_case("Security");
    let sysmon = provider.eq_ignore_ascii_case("Microsoft-Windows-Sysmon")
        && channel.eq_ignore_ascii_case("Microsoft-Windows-Sysmon/Operational");
    let wlan = provider.eq_ignore_ascii_case("Microsoft-Windows-WLAN-AutoConfig")
        && channel.eq_ignore_ascii_case("Microsoft-Windows-WLAN-AutoConfig/Operational");
    let mut account = None;
    let (kind, label, keys): (&str, &str, &[&str]) = match id {
        4688 if security => {
            account = field("TargetUserName").or_else(|| field("SubjectUserName"));
            (
                "process_created",
                "Process created",
                &[
                    "NewProcessName",
                    "NewProcessId",
                    "ParentProcessName",
                    "ProcessId",
                    "CommandLine",
                ],
            )
        }
        1 if sysmon => {
            account = field("User");
            (
                "process_created",
                "Process created",
                &["Image", "ProcessId", "ParentImage", "CommandLine"],
            )
        }
        3 if sysmon => {
            account = field("User");
            (
                "network_connection",
                "Network connection",
                &[
                    "Image",
                    "SourceIp",
                    "SourcePort",
                    "DestinationIp",
                    "DestinationPort",
                    "Protocol",
                    "DestinationHostname",
                ],
            )
        }
        7 if sysmon => (
            "image_loaded",
            "Module loaded",
            &["Image", "ImageLoaded", "Signature", "SignatureStatus"],
        ),
        11 if sysmon => ("file_created", "File created", &["Image", "TargetFilename"]),
        23 | 26 if sysmon => (
            "file_deleted",
            "File deleted",
            &["Image", "TargetFilename", "Hashes"],
        ),
        22 if sysmon => (
            "dns_query",
            "DNS query",
            &["Image", "QueryName", "QueryResults"],
        ),
        12..=14 if sysmon => (
            "registry_change",
            "Registry change",
            &["Image", "EventType", "TargetObject", "Details"],
        ),
        4104 if (provider.eq_ignore_ascii_case("Microsoft-Windows-PowerShell")
            && channel.eq_ignore_ascii_case("Microsoft-Windows-PowerShell/Operational"))
            || (provider.eq_ignore_ascii_case("PowerShellCore")
                && channel.eq_ignore_ascii_case("PowerShellCore/Operational")) =>
        {
            (
                "script_block",
                "PowerShell script block",
                &["Path", "ScriptBlockId", "MessageNumber", "MessageTotal"],
            )
        }
        4648 if security => {
            account = field("SubjectUserName");
            (
                "explicit_credentials",
                "Logon attempted with explicit credentials",
                &[
                    "SubjectLogonId",
                    "TargetUserName",
                    "TargetServerName",
                    "ProcessName",
                    "IpAddress",
                ],
            )
        }
        5154 if security => (
            "listener_allowed",
            "Windows permitted a listener",
            &["Application", "SourceAddress", "SourcePort", "Protocol"],
        ),
        24 if sysmon => {
            account = field("User");
            (
                "clipboard_change",
                "Clipboard changed",
                &["Image", "ProcessId", "Hashes"],
            )
        }
        4624 | 4625 if security => {
            account = field("TargetUserName")
                .map(|name| {
                    field("TargetDomainName")
                        .map_or_else(|| name.clone(), |d| format!(r"{d}\{name}"))
                })
                .or_else(|| field("TargetUserSid"));
            let remote = field("LogonType").as_deref() == Some("10");
            let (kind, label) = match (id, remote) {
                (4624, true) => ("remote_logon", "Remote interactive logon"),
                (4625, true) => ("remote_logon_failed", "Failed remote interactive logon"),
                (4624, _) => ("logon_success", "Successful logon"),
                _ => ("logon_failed", "Failed logon"),
            };
            (
                kind,
                label,
                &[
                    "LogonType",
                    "IpAddress",
                    "WorkstationName",
                    "TargetLogonId",
                    "Status",
                ],
            )
        }
        4672 if security => (
            "special_privileges",
            "Special privileges assigned",
            &["SubjectUserName", "SubjectLogonId"],
        ),
        4697 if security => (
            "service_installed",
            "Service installed",
            &["ServiceName", "ServiceFileName", "ServiceAccount"],
        ),
        6416 if security => (
            "external_device",
            "External device recognized",
            &["DeviceId", "DeviceDescription", "ClassName"],
        ),
        7045 if provider.eq_ignore_ascii_case("Service Control Manager")
            && channel.eq_ignore_ascii_case("System") =>
        {
            (
                "service_installed",
                "Service installed",
                &["ServiceName", "ImagePath", "AccountName"],
            )
        }
        19 if sysmon => (
            "wmi_filter",
            "WMI event filter",
            &["Operation", "Name", "EventNamespace", "Query"],
        ),
        20 if sysmon => (
            "wmi_consumer",
            "WMI event consumer",
            &["Operation", "Name", "Type", "Destination"],
        ),
        21 if sysmon => (
            "wmi_binding",
            "WMI subscription binding",
            &["Operation", "Filter", "Consumer"],
        ),
        8001 if wlan => (
            "wlan_connected",
            "Wireless network connected",
            &["ProfileName", "SSID", "InterfaceGuid"],
        ),
        8003 if wlan => (
            "wlan_disconnected",
            "Wireless network disconnected",
            &["ProfileName", "SSID", "InterfaceGuid"],
        ),
        _ => return None,
    };
    let mut summary = label.to_owned();
    if let Some(name) = &account {
        summary.push_str(&format!(" · {name}"))
    }
    for key in keys {
        if let Some(value) = field(key) {
            summary.push_str(&format!(
                " · {key} {}",
                value.chars().take(512).collect::<String>()
            ))
        }
    }
    Some((kind, account, summary))
}
fn schema(c: &Connection) -> Result<()> {
    c.execute_batch("PRAGMA journal_mode=WAL;CREATE TABLE IF NOT EXISTS evtx_events(SourceFile TEXT,RecordID INTEGER,EventID INTEGER,Provider TEXT,Channel TEXT,Computer TEXT,UserID TEXT,Level TEXT,Task TEXT,Opcode TEXT,Keywords TEXT,EventTimestampUTC TEXT,EventData TEXT,RawJSON TEXT,PRIMARY KEY(SourceFile,RecordID));CREATE INDEX IF NOT EXISTS idx_evtx_eventid ON evtx_events(EventID);CREATE INDEX IF NOT EXISTS idx_evtx_time ON evtx_events(EventTimestampUTC);")?;
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS evtx_activity(
        source_file TEXT,record_id INTEGER,kind TEXT,account TEXT,summary TEXT,
        PRIMARY KEY(source_file,record_id)) WITHOUT ROWID",
    )?;
    Ok(())
}
pub fn run(input: &Path, output: &Path) -> Result<usize> {
    let mut db = Connection::open(output)?;
    schema(&db)?;
    let tx = db.transaction()?;
    let mut count = 0;
    let mut opened = false;
    let mut damaged = 0usize;
    for p in files(input) {
        let source = crate::windows::relative_source(input, &p);
        let mut parser = match EvtxParser::from_path(&p) {
            Ok(x) => x,
            Err(e) => {
                if input.is_file() {
                    return Err(e.into());
                }
                eprintln!("Skipped {}: {e}", p.display());
                continue;
            }
        };
        opened = true;
        for item in parser.records_json_value() {
            let Ok(r) = item else {
                damaged += 1;
                continue;
            };
            let sys = r.data.pointer("/Event/System").unwrap_or(&Value::Null);
            let event_id = text(
                sys.get("EventID")
                    .and_then(|x| x.get("#text"))
                    .or_else(|| sys.get("EventID")),
            )
            .and_then(|x| x.parse::<i64>().ok());
            let provider = text(
                sys.pointer("/Provider/#attributes/Name")
                    .or_else(|| sys.pointer("/Provider/Name")),
            );
            let channel = text(sys.get("Channel"));
            let computer = text(sys.get("Computer"));
            let user = text(sys.pointer("/Security/#attributes/UserID"));
            let level = text(sys.get("Level"));
            let task = text(sys.get("Task"));
            let opcode = text(sys.get("Opcode"));
            let keywords = text(sys.get("Keywords"));
            let payload = r
                .data
                .pointer("/Event/EventData")
                .or_else(|| r.data.pointer("/Event/UserData"));
            let event_data = payload.map(Value::to_string);
            if let (Some(provider), Some(channel), Some(id), Some(data)) =
                (&provider, &channel, event_id, payload)
            {
                if let Some((kind, account, summary)) = activity(provider, channel, id, data) {
                    tx.prepare_cached("INSERT OR REPLACE INTO evtx_activity VALUES(?,?,?,?,?)")?
                        .execute(params![source, r.event_record_id, kind, account, summary])?;
                }
            }
            tx.execute("INSERT OR REPLACE INTO evtx_events VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",params![source,r.event_record_id,event_id,provider,channel,computer,user,level,task,opcode,keywords,r.timestamp.to_string(),event_data,r.data.to_string()])?;
            count += 1
        }
    }
    if damaged > 0 {
        eprintln!("Skipped {damaged} unreadable event records");
    }
    anyhow::ensure!(
        opened && (count > 0 || damaged == 0),
        "No readable event logs were found"
    );
    tx.commit()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn network_and_script_events_respect_the_provider_and_channel() {
        let data = serde_json::json!({"DestinationIp":"192.0.2.1","DestinationPort":"443"});
        let sysmon = "Microsoft-Windows-Sysmon";
        let channel = "Microsoft-Windows-Sysmon/Operational";
        assert!(activity(sysmon, channel, 3, &data)
            .unwrap()
            .2
            .contains("192.0.2.1"));
        assert!(activity("Other", channel, 3, &data).is_none());
        assert!(activity(sysmon, channel, 4104, &data).is_none());
    }
    #[test]
    fn distinguishes_remote_success_failure_and_unrelated_providers() {
        let fields = serde_json::json!({"TargetUserName":"Mira","TargetDomainName":"EXAMPLE","IpAddress":"192.0.2.1","LogonType":10});
        let provider = "Microsoft-Windows-Security-Auditing";
        let (kind, user, summary) = activity(provider, "Security", 4624, &fields).unwrap();
        assert_eq!(kind, "remote_logon");
        assert_eq!(user.as_deref(), Some(r"EXAMPLE\Mira"));
        assert!(summary.contains("192.0.2.1"));
        assert_eq!(
            activity(provider, "Security", 4625, &fields).unwrap().0,
            "remote_logon_failed"
        );
        assert!(activity("Other", "Security", 4624, &fields).is_none());
        assert!(activity(provider, "System", 4624, &fields).is_none());
        assert!(activity(provider, "Security", 21, &fields).is_none());
        assert_eq!(
            activity(
                "Microsoft-Windows-Sysmon",
                "Microsoft-Windows-Sysmon/Operational",
                21,
                &fields
            )
            .unwrap()
            .0,
            "wmi_binding"
        );
    }
    #[test]
    fn process_and_clipboard_require_known_channels() {
        let data = serde_json::json!({"SubjectUserName":"Mira","NewProcessName":"Review.exe","Image":"Review.exe","Content":"private"});
        let sec = "Microsoft-Windows-Security-Auditing";
        let sys = "Microsoft-Windows-Sysmon";
        let op = "Microsoft-Windows-Sysmon/Operational";
        assert_eq!(
            activity(sec, "Security", 4688, &data).unwrap().1.as_deref(),
            Some("Mira")
        );
        assert_eq!(activity(sys, op, 1, &data).unwrap().0, "process_created");
        assert!(!activity(sys, op, 24, &data).unwrap().2.contains("private"));
        assert!(activity(sys, "Security", 24, &data).is_none());
        assert!(activity("Other", op, 1, &data).is_none());
    }
    #[test]
    fn skips_invalid_evtx_without_inventing_rows() {
        let root = std::env::temp_dir().join(format!("vamparser-evtx-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::write(root.join("broken.evtx"), b"not an event log").unwrap();
        let output = root.join("events.db");
        assert!(run(&root, &output).is_err());
        let db = Connection::open(output).unwrap();
        let count: i64 = db
            .query_row("SELECT count(*) FROM evtx_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        drop(db);
        fs::remove_dir_all(root).unwrap();
    }
}
