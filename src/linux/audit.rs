use super::*;
use serde_json::json;
use std::path::PathBuf;

static HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"^(?:node=(\S+)\s+)?type=([A-Z0-9_]{1,64}|UNKNOWN\[[0-9]{1,10}\])\s+msg=audit\(([0-9]{1,12}(?:\.[0-9]{1,9})?):([0-9]{1,20})\):(?:\s+|$)(.*)$"
).unwrap()
});
static FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?:^|\s)([a-zA-Z0-9_]+)=("[^"]*"|'[^']*'|[^\s"']+)"#).unwrap());

type Fields = BTreeMap<String, String>;

fn timestamp(stamp: &str) -> Option<String> {
    let (seconds, fraction) = stamp.split_once('.').unwrap_or((stamp, ""));
    let nanos = format!("{fraction:0<9}").parse().ok()?;
    crate::time::forensic(DateTime::from_timestamp(seconds.parse().ok()?, nanos))
}

fn decode(key: &str, raw: &str) -> String {
    if raw.starts_with(['"', '\'']) {
        return raw[1..raw.len() - 1].to_owned();
    }
    if matches!(key, "name" | "cwd" | "comm" | "exe" | "acct" | "key")
        && raw.len().is_multiple_of(2)
        && raw.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let bytes = (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
            .collect();
        if let Ok(value) = String::from_utf8(bytes) {
            if !value.chars().any(char::is_control) {
                return value;
            }
        }
    }
    raw.to_owned()
}

fn fields(body: &str, nested: bool) -> Fields {
    let mut out = Fields::new();
    // Discard the interpreted suffix of ENRICHED records. Keep original IDs.
    let body = body.split('\x1d').next().unwrap_or_default();
    if body
        .strip_prefix("avc:")
        .is_some_and(|s| s.trim_start().starts_with("denied "))
    {
        out.insert("avc_denied".into(), "yes".into());
    }
    for m in FIELD.captures_iter(body) {
        let (k, v) = (&m[1], &m[2]);
        if k == "msg" && !nested && v.starts_with('\'') {
            for (key, value) in fields(&v[1..v.len() - 1], true) {
                out.entry(key).or_insert(value);
            }
        } else if matches!(
            k,
            "arch"
                | "syscall"
                | "success"
                | "exit"
                | "pid"
                | "ppid"
                | "uid"
                | "auid"
                | "euid"
                | "ses"
                | "comm"
                | "exe"
                | "key"
                | "name"
                | "nametype"
                | "item"
                | "inode"
                | "cwd"
                | "acct"
                | "res"
                | "op"
                | "addr"
                | "terminal"
                | "argc"
                | "tclass"
                | "scontext"
                | "tcontext"
        ) {
            out.insert(k.to_string(), decode(k, v));
        }
    }
    out
}

#[derive(Default)]
struct Event {
    first_file: usize,
    last_file: usize,
    types: Vec<String>,
    lines: Vec<serde_json::Value>,
    syscall: Option<Fields>,
    subject: Option<Fields>,
    path: Option<String>,
    created: bool,
    deleted: bool,
    cwd: Option<String>,
    first: u64,
    last: u64,
    bytes: usize,
    denied: bool,
    ambiguous: bool,
}
impl Event {
    fn add(&mut self, file: usize, name: &str, line: u64, ty: &str, data: &str) -> Result<()> {
        if self.lines.is_empty() {
            self.first_file = file;
            self.first = line;
        }
        self.last_file = file;
        self.last = line;
        self.bytes += data.len();
        ensure!(
            self.lines.len() < 4096 && self.bytes <= 8 * 1024 * 1024,
            "Oversized audit event at line {}",
            self.first
        );
        let f: Fields = serde_json::from_str(data)?;
        if !self.types.iter().any(|t| t == ty) {
            self.types.push(ty.to_owned())
        }
        match ty {
            "SYSCALL" => self.ambiguous = self.syscall.replace(f.clone()).is_some(),
            "CWD" => self.cwd = f.get("cwd").cloned(),
            "PATH" => {
                if let Some(path) = f.get("name").filter(|v| !v.is_empty() && *v != "(null)") {
                    let role = f.get("nametype").map(String::as_str);
                    if matches!(role, Some("CREATE" | "DELETE")) && !(self.created || self.deleted)
                    {
                        self.path = Some(path.clone());
                    }
                    self.created |= role == Some("CREATE");
                    self.deleted |= role == Some("DELETE");
                    if role != Some("PARENT") {
                        self.path.get_or_insert_with(|| path.clone());
                    }
                }
            }
            "AVC" | "USER_AVC" => {
                self.denied |= f.contains_key("avc_denied");
                self.subject.get_or_insert_with(|| f.clone());
            }
            _ if ty.starts_with("USER_") || ty.starts_with("CRED_") || ty == "CONFIG_CHANGE" => {
                self.subject = Some(f.clone())
            }
            _ => {}
        }
        self.lines
            .push(json!({"file":name,"line":line,"type":ty,"fields":f}));
        Ok(())
    }

    fn write(
        &self,
        stmt: &mut rusqlite::Statement,
        inputs: &[PathBuf],
        key: &(String, String, String),
    ) -> Result<()> {
        let (node, stamp, serial) = key;
        let has = |ty: &str| self.types.iter().any(|t| t == ty);
        let get = |name: &str| {
            self.syscall
                .as_ref()
                .and_then(|s| s.get(name))
                .or_else(|| self.subject.as_ref().and_then(|s| s.get(name)))
                .map(String::as_str)
                .filter(|s| !matches!(*s, "" | "?" | "(null)"))
        };
        let num = |name: &str| get(name).and_then(|v| v.parse::<u32>().ok());
        let outcome = if self.ambiguous {
            None
        } else if let Some(s) = &self.syscall {
            s.get("success").map(String::as_str)
        } else {
            get("res")
        };
        let result = match outcome {
            Some("yes" | "success") => Some("success"),
            Some("no" | "failed" | "failure") => Some("failed"),
            _ => None,
        };
        let kind = if has("EXECVE") {
            match (self.syscall.is_some(), result) {
                (true, Some("success")) => "audit_exec_success",
                (true, Some("failed")) => "audit_exec_failed",
                _ => "audit_exec_unknown",
            }
        } else if self.denied {
            "audit_avc_denied"
        } else if has("USER_LOGIN") {
            "audit_login"
        } else if has("USER_AUTH") {
            "audit_auth"
        } else if has("USER_START") {
            "audit_session_start"
        } else if has("USER_END") {
            "audit_session_end"
        } else if has("CONFIG_CHANGE") {
            "audit_config_change"
        } else if has("SYSCALL") && result == Some("success") && (self.created || self.deleted) {
            if self.created && self.deleted {
                "audit_path_change"
            } else if self.created {
                "audit_path_create"
            } else {
                "audit_path_delete"
            }
        } else if has("SYSCALL") {
            "audit_syscall"
        } else {
            "audit_record"
        };
        let exe = if let Some(sys) = &self.syscall {
            sys.get("exe").map(String::as_str)
        } else {
            get("exe")
        };
        // Keep the source line as the low bits. Each rotation has its own
        // line numbering, so two unrelated first lines cannot collide.
        let id = self.first_file as u64 * MAX_EXPANDED + self.first;
        stmt.execute(params![
            id,
            inputs[self.first_file].to_string_lossy(),
            self.first,
            self.last,
            (!node.is_empty()).then_some(node),
            stamp,
            serial,
            timestamp(stamp),
            kind,
            self.types.join(", "),
            result,
            num("pid"),
            num("ppid"),
            num("uid"),
            num("auid").filter(|v| *v != u32::MAX),
            get("acct"),
            get("addr")
                .and_then(|s| s.parse::<IpAddr>().ok())
                .map(|ip| ip.to_string()),
            get("comm"),
            exe,
            self.cwd,
            self.path,
            get("syscall"),
            get("key"),
            serde_json::to_string(&self.lines)?,
            self.first_file != self.last_file
        ])?;
        Ok(())
    }
}

fn rotation_order(file: &Path) -> (u8, u64) {
    let name = file
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let name = name.strip_suffix(".gz").unwrap_or(&name);
    if let Some(s) = name.strip_prefix("audit.log-") {
        return (0, s.replace('-', "").parse().unwrap_or(0));
    }
    if let Some(s) = name.strip_prefix("audit.log.") {
        return (1, u64::MAX - s.parse::<u64>().unwrap_or(0));
    }
    (2, 0)
}

pub fn audit(input: &Path, rotations: &[PathBuf], output: &Path) -> Result<usize> {
    ensure!(
        input.symlink_metadata()?.is_file(),
        "Audit input must be a regular file"
    );
    let mut inputs = vec![input.canonicalize()?];
    let mut seen = std::collections::HashSet::from([inputs[0].clone()]);
    for file in rotations {
        ensure!(
            file.symlink_metadata()?.is_file(),
            "Audit rotation must be a regular file"
        );
        let path = file.canonicalize()?;
        ensure!(
            path.parent() == inputs[0].parent(),
            "Audit rotations must belong to one directory"
        );
        ensure!(seen.insert(path.clone()), "Duplicate audit input");
        inputs.push(path);
    }
    inputs.sort_by(|a, b| rotation_order(a).cmp(&rotation_order(b)).then(a.cmp(b)));
    let names: Vec<_> = inputs
        .iter()
        .map(|p| p.file_name().unwrap_or_default().to_string_lossy())
        .collect();
    let mut db = output_db(output)?;
    let tx = db.transaction()?;
    // Spill interleaved records to SQLite. Memory usage is bounded by a single
    // event even if a collection is missing every end-of-event marker.
    tx.execute_batch("CREATE TEMP TABLE parts(node TEXT,stamp TEXT,serial TEXT,file_id INTEGER,line INTEGER,ty TEXT,data TEXT,
            PRIMARY KEY(node,stamp,serial,file_id,line)) WITHOUT ROWID;
        CREATE TABLE linux_audit_files(file_id INTEGER PRIMARY KEY,source_path TEXT,records INTEGER);
        CREATE TABLE linux_audit(event_id INTEGER PRIMARY KEY,source_path TEXT,line_start INTEGER,line_end INTEGER,host TEXT,
            original_time TEXT,serial TEXT,time_utc TEXT,kind TEXT,record_types TEXT,result TEXT,
            pid INTEGER,ppid INTEGER,uid INTEGER,auid INTEGER,account TEXT,remote_ip TEXT,process TEXT,
            executable TEXT,cwd TEXT,path TEXT,syscall TEXT,audit_key TEXT,records TEXT,spans_files INTEGER)")?;
    let mut part = tx.prepare("INSERT INTO parts VALUES(?,?,?,?,?,?,?)")?;
    for (i, file) in inputs.iter().enumerate() {
        let parsed = read_lines(file, |line, text| {
            let Some(m) = HEADER.captures(text) else {
                return Ok(false);
            };
            if timestamp(&m[3]).is_none() {
                return Ok(false);
            }
            let mut f = fields(&m[5], false);
            // Only the argument count is useful here. Never retain command text.
            if matches!(&m[2], "EXECVE" | "PROCTITLE") {
                f.retain(|name, _| name == "argc");
            }
            part.execute(params![
                m.get(1).map_or("", |s| s.as_str()),
                &m[3],
                &m[4],
                i,
                line,
                &m[2],
                serde_json::to_string(&f)?
            ])?;
            Ok(true)
        })
        .with_context(|| format!("Reading audit file {}", names[i]))?;
        if parsed == 0 {
            eprintln!("No supported records in {}", names[i]);
        }
        tx.execute(
            "INSERT INTO linux_audit_files VALUES(?,?,?)",
            params![i, file.to_string_lossy(), parsed],
        )?;
    }
    drop(part);
    let mut count = 0;
    {
        let mut insert = tx.prepare(
            "INSERT INTO linux_audit VALUES(?,?,?,?,?,?,?,?,?,?, ?,?,?,?,?,?,?,?,?,?, ?,?,?,?,?)",
        )?;
        let mut q = tx.prepare("SELECT * FROM parts ORDER BY node,stamp,serial,file_id,line")?;
        let mut rows = q.query([])?;
        let mut current = None;
        let mut event = Event::default();
        while let Some(r) = rows.next()? {
            let key = (r.get(0)?, r.get(1)?, r.get(2)?);
            if current.as_ref() != Some(&key) {
                if let Some(old) = current.replace(key) {
                    event.write(&mut insert, &inputs, &old)?;
                    count += 1;
                    event = Event::default();
                }
            }
            let index: usize = r.get(3)?;
            event.add(
                index,
                &names[index],
                r.get(4)?,
                r.get_ref(5)?.as_str()?,
                r.get_ref(6)?.as_str()?,
            )?;
        }
        if let Some(last) = current {
            event.write(&mut insert, &inputs, &last)?;
            count += 1;
        }
    }
    ensure!(count > 0, "No supported audit events found");
    tx.commit()?;
    Ok(count)
}
