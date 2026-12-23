//! Read task definitions as data. A registration date is not a run time.
use crate::windows;
use anyhow::{bail, ensure, Context, Result};
use quick_xml::{events::Event, name::ResolveResult, NsReader, XmlVersion};
use rusqlite::{params, Connection};
use std::{fs, io::Read, path::Path};
use walkdir::WalkDir;

const NS: &str = "http://schemas.microsoft.com/windows/2004/02/mit/task";

#[derive(Default)]
struct Action {
    kind: String,
    command: String,
    arguments: String,
    directory: String,
    class_id: String,
}
#[derive(Default)]
struct Task {
    uri: String,
    author: String,
    date: String,
    description: String,
    principal: String,
    run_level: String,
    enabled: String,
    hidden: String,
    triggers: Vec<String>,
    actions: Vec<Action>,
}
fn parse(xml: &str) -> Result<Task> {
    let mut reader = NsReader::from_str(xml);
    reader.config_mut().expand_empty_elements = true;
    let mut task = Task::default();
    let mut names = Vec::<String>::new();
    let mut content = String::new();
    let mut seen = false;
    let mut principals = Vec::<(String, String, String)>::new();
    let mut context = String::new();
    loop {
        let (ns, event) = reader.read_resolved_event()?;
        match event {
            Event::Start(e) => {
                ensure!(names.len() < 48, "Task nesting limit exceeded");
                let name = String::from_utf8(e.local_name().as_ref().to_vec())?;
                let native =
                    matches!(ns,ResolveResult::Bound(ref uri) if uri.as_ref()==NS.as_bytes());
                if names.is_empty() {
                    ensure!(
                        !seen && native && name == "Task",
                        "Expected Windows Task Scheduler XML"
                    );
                    seen = true;
                }
                names.push(if native { name } else { "#foreign".into() });
                let key = names.join("/");
                if key == "Task/Actions" || key == "Task/Principals/Principal" {
                    let mut id = String::new();
                    for attr in e.attributes() {
                        let a = attr?;
                        if a.key.as_ref()
                            == if key == "Task/Actions" {
                                b"Context".as_slice()
                            } else {
                                b"id".as_slice()
                            }
                        {
                            id = a.normalized_value(XmlVersion::Implicit1_0)?.into_owned();
                        }
                    }
                    if key == "Task/Actions" {
                        context = id
                    } else {
                        principals.push((id, String::new(), String::new()));
                    }
                }
                if names.len() == 3 && names[1] == "Actions" && native {
                    ensure!(task.actions.len() < 32, "Too many task actions");
                    task.actions.push(Action {
                        kind: names[2].clone(),
                        ..Default::default()
                    });
                }
                if names.len() == 3 && names[1] == "Triggers" && native {
                    ensure!(task.triggers.len() < 128, "Too many task triggers");
                    task.triggers.push(names[2].clone());
                }
                content.clear();
            }
            Event::Text(t) => content.push_str(&t.decode()?),
            Event::CData(t) => content.push_str(&t.decode()?),
            Event::GeneralRef(r) => {
                if let Some(c) = r.resolve_char_ref()? {
                    content.push(c)
                } else {
                    content.push_str(
                        quick_xml::escape::resolve_xml_entity(&r.decode()?)
                            .context("Unsupported task XML entity")?,
                    );
                }
            }
            Event::DocType(_) => bail!("Task XML document types are not supported"),
            Event::End(_) => {
                let value = content.trim();
                match names.join("/").as_str() {
                    "Task/RegistrationInfo/URI" => task.uri = value.into(),
                    "Task/RegistrationInfo/Date" => task.date = value.into(),
                    "Task/RegistrationInfo/Author" => task.author = value.into(),
                    "Task/RegistrationInfo/Description" => task.description = value.into(),
                    "Task/Settings/Enabled" => task.enabled = value.into(),
                    "Task/Settings/Hidden" => task.hidden = value.into(),
                    "Task/Principals/Principal/UserId" | "Task/Principals/Principal/GroupId" => {
                        principals.last_mut().context("Missing principal")?.1 = value.into()
                    }
                    "Task/Principals/Principal/RunLevel" => {
                        principals.last_mut().context("Missing principal")?.2 = value.into()
                    }
                    "Task/Actions/Exec/Command" => {
                        task.actions.last_mut().context("Missing action")?.command = value.into()
                    }
                    "Task/Actions/Exec/Arguments" => {
                        task.actions.last_mut().context("Missing action")?.arguments = value.into()
                    }
                    "Task/Actions/Exec/WorkingDirectory" => {
                        task.actions.last_mut().context("Missing action")?.directory = value.into()
                    }
                    "Task/Actions/ComHandler/ClassId" => {
                        task.actions.last_mut().context("Missing action")?.class_id = value.into()
                    }
                    _ => {}
                }
                names.pop();
                content.clear();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    ensure!(
        names.is_empty() && !task.actions.is_empty() && content.trim().is_empty(),
        "Incomplete task definition"
    );
    ensure!(
        task.actions
            .iter()
            .all(|a| a.kind != "Exec" || !a.command.is_empty()),
        "Task Exec action has no command"
    );
    if let Some((_, user, level)) = principals.iter().find(|(id, _, _)| {
        if context.is_empty() {
            principals.len() == 1
        } else {
            id == &context
        }
    }) {
        task.principal = user.clone();
        task.run_level = level.clone();
    }
    Ok(task)
}

fn candidate(path: &Path) -> bool {
    let mut header = [0; 512];
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let Ok(n) = file.read(&mut header) else {
        return false;
    };
    let prefix: String = header[..n]
        .iter()
        .filter(|b| **b != 0)
        .map(|b| char::from(*b))
        .collect();
    prefix.contains(NS) && (prefix.contains("<Task") || prefix.contains(":Task"))
}
pub fn run(input: &Path, output: &Path) -> Result<usize> {
    ensure!(
        !output.exists(),
        "Choose a new output database for task definitions"
    );
    let mut paths = Vec::new();
    if input.is_file() {
        paths.push(input.to_owned());
    } else {
        for entry in WalkDir::new(input).follow_links(false) {
            let e = entry?;
            if e.file_type().is_file() && candidate(e.path()) {
                paths.push(e.into_path())
            }
        }
        paths.sort();
    }
    let mut out = Connection::open(output)?;
    let tx = out.transaction()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS scheduled_tasks(source_path TEXT, action_number INTEGER,
        uri TEXT, author TEXT, description TEXT, registration_date TEXT, registered_utc TEXT,
        principal TEXT, run_level TEXT, enabled TEXT, hidden TEXT, triggers TEXT, action_type TEXT,
        command TEXT, arguments TEXT, working_directory TEXT, class_id TEXT, executable TEXT,
        PRIMARY KEY(source_path,action_number))",
    )?;
    let mut count = 0;
    let mut failed = 0;
    for path in paths {
        let result = windows::text(&path, 4 * 1024 * 1024).and_then(|s| parse(&s));
        let task = match result {
            Ok(t) => t,
            Err(e) if input.is_dir() => {
                failed += 1;
                if failed <= 10 {
                    eprintln!("Skipped {}: {e}", path.display());
                }
                continue;
            }
            Err(e) => return Err(e),
        };
        let utc = chrono::DateTime::parse_from_rfc3339(&task.date)
            .ok()
            .and_then(|d| crate::time::forensic(Some(d.to_utc())));
        let source = windows::relative_source(input, &path);
        for (i, action) in task.actions.iter().enumerate() {
            let exe = action
                .command
                .trim_matches('"')
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or("");
            count+=tx.execute("INSERT OR REPLACE INTO scheduled_tasks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                params![source,i+1,task.uri,task.author,task.description,task.date,utc,task.principal,task.run_level,
                  task.enabled,task.hidden,task.triggers.join(", "),action.kind,action.command,action.arguments,action.directory,action.class_id,exe])?;
        }
    }
    if failed > 0 {
        eprintln!("Skipped {failed} unreadable task definitions.")
    }
    ensure!(count > 0, "No readable Windows task actions found");
    tx.commit()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_utf16_task_multiple_actions_and_preserves_local_date() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("Morning");
        let out = dir.path().join("out.db");
        let xml = format!(
            r#"<Task xmlns="{NS}"><RegistrationInfo><Date>2026-01-01T12:00:00</Date></RegistrationInfo>
            <Principals><Principal id="u"><UserId>S-1-5-18</UserId></Principal></Principals>
            <Triggers><LogonTrigger/></Triggers><Actions Context="u">
            <Exec><Command>C:\Tools\demo.exe</Command><Arguments>A &amp; B &#60; C</Arguments></Exec>
            <ComHandler><ClassId>{{test}}</ClassId></ComHandler></Actions></Task>"#
        );
        let bytes = format!("\u{feff}{xml}")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        fs::write(src, bytes).unwrap();
        assert_eq!(run(dir.path(), &out).unwrap(), 2);
        let db = Connection::open(out).unwrap();
        let args:String=db.query_row("SELECT arguments FROM scheduled_tasks WHERE registered_utc IS NULL AND principal='S-1-5-18' AND triggers='LogonTrigger' AND executable='demo.exe'",[],|r|r.get(0)).unwrap();
        assert_eq!(args, "A & B < C");
        assert_eq!(
            db.query_row(
                "SELECT class_id FROM scheduled_tasks WHERE action_number=2",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "{test}"
        );
    }
    #[test]
    fn rejects_non_tasks_unfinished_xml_and_dtd() {
        assert!(parse("<Task><Actions><Exec/></Actions></Task>").is_err());
        assert!(parse(&format!(
            r#"<Task xmlns="{NS}"><Actions><Exec><Command>a</Command></Exec>"#
        ))
        .is_err());
        assert!(parse(&format!(r#"<!DOCTYPE Task><Task xmlns="{NS}"><Actions><Exec><Command>a</Command></Exec></Actions></Task>"#)).is_err());
    }
}
