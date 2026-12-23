//! Only the launch manager can supply an identified job. A proxy spawn
//! and a request to start a service do not establish that the job ran.
use rusqlite::{params, Connection, Result};

#[derive(Debug, PartialEq)]
struct Launch<'a> {
    domain: &'a str,
    user: Option<u32>,
    label: &'a str,
    pid: u32,
    state: &'static str,
    executable: Option<&'a str>,
    reason: Option<&'a str>,
}
fn decode<'a>(identity: &'a str, message: &'a str) -> Option<Launch<'a>> {
    let (job, child) = identity.strip_suffix(']')?.rsplit_once(" [")?;
    let pid = child.parse::<u32>().ok()?;
    if pid <= 1 || pid > i32::MAX as u32 || child != pid.to_string() {
        return None;
    }
    let (domain, rest) = job.split_once('/')?;
    let (user, label) = match domain {
        "system" => (None, rest),
        "gui" | "user" => {
            let (s, label) = rest.split_once('/')?;
            let uid = s.parse::<u32>().ok()?;
            if s != uid.to_string() || uid == u32::MAX {
                return None;
            }
            (Some(uid), label)
        }
        _ => return None,
    };
    if label.is_empty()
        || label.len() > 512
        || label.trim() != label
        || label.contains(['[', ']', '/', '<', '>'])
        || label.chars().any(char::is_control)
    {
        return None;
    }
    let mut launch = Launch {
        domain,
        user,
        label,
        pid,
        state: "running",
        executable: None,
        reason: None,
    };
    if message == "service state: running" {
        return Some(launch);
    }
    let message = message.strip_prefix("Successfully spawned ")?;
    let (prefix, reason) = match message.split_once("] because ") {
        Some((s, r)) if !r.is_empty() && r.len() <= 512 && !r.chars().any(char::is_control) => {
            (s, Some(r))
        }
        _ => (message.strip_suffix(']')?, None),
    };
    let (program, inner) = prefix.rsplit_once('[')?;
    if child != inner
        || program.len() > 1024
        || program.is_empty()
        || program.trim() != program
        || program.contains(['[', ']', '<', '>'])
        || program.chars().any(char::is_control)
        || program.rsplit('/').next() == Some("xpcproxy")
    {
        return None;
    }
    launch.state = "spawned";
    launch.executable = Some(program);
    launch.reason = reason;
    Some(launch)
}

pub(super) fn extract(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE macos_launchd(activity_row INTEGER PRIMARY KEY,domain TEXT,
        domain_uid INTEGER,job_label TEXT,child_pid INTEGER,launch_state TEXT,child_name TEXT,launch_reason TEXT);")?;
    let mut q = db.prepare(
        "SELECT rowid,subsystem,message FROM macos_activity
        WHERE process='/sbin/launchd' AND pid='1' AND unresolved=0
        AND kind IN ('macos_unified_log','macos_unified_simpledump')
        AND subsystem IS NOT NULL AND message IS NOT NULL AND length(message)<=2048
        AND length(subsystem)<=640",
    )?;
    let mut insert = db.prepare("INSERT INTO macos_launchd VALUES(?,?,?,?,?,?,?,?)")?;
    let mut rows = q.query([])?;
    while let Some(r) = rows.next()? {
        let Some(e) = decode(
            r.get_ref(1)?.as_str().unwrap_or_default(),
            r.get_ref(2)?.as_str().unwrap_or_default(),
        ) else {
            continue;
        };
        insert.execute(params![
            r.get::<_, i64>(0)?,
            e.domain,
            e.user,
            e.label,
            e.pid,
            e.state,
            e.executable,
            e.reason
        ])?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_specific_child_and_job_are_accepted() {
        let key = "gui/501/org.example.demo [375]";
        let ok = "Successfully spawned Example Tool[375] because ipc (mach)";
        let item = decode(key, ok).unwrap();
        assert_eq!(item.user, Some(501));
        assert_eq!(item.reason, Some("ipc (mach)"));
        assert_eq!(item.executable, Some("Example Tool"));
        assert_eq!(
            decode("system/a [3]", "service state: running")
                .unwrap()
                .state,
            "running"
        );
        for msg in [
            "service state: not running",
            "xpcproxy spawned with pid 375",
            "internal event: SPAWNED, code = 0",
            "Successfully spawned Example Tool[374]",
            "Successfully spawned <private>[375]",
            "service state: running later",
            "launching: ipc (mach)",
            "Successfully spawned Example Tool[375] failed",
        ] {
            assert!(decode(key, msg).is_none(), "{msg}");
        }
        for id in [
            "gui/502/org.example.demo",
            "system/a/b [375]",
            "loginwindow/501/com.example.demo [375]",
            "user/501/<private> [375]",
            "foo [375]",
        ] {
            assert!(decode(id, ok).is_none(), "{id}");
        }
    }
}
