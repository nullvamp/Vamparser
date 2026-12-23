use super::*;

const MAX_PARTS: usize = 256;

#[derive(Default)]
struct Chain {
    message: String,
    lines: Vec<u64>,
    last: Option<DateTime<chrono::FixedOffset>>,
    interrupted: bool,
}

impl Chain {
    // Keep both stdout and stderr independent. On a gap the next final
    // record cannot establish that all the earlier parts were collected.
    fn add(
        &mut self,
        line: u64,
        time: Option<DateTime<chrono::FixedOffset>>,
        message: &str,
        last: bool,
    ) -> Option<(String, String)> {
        if time.is_none()
            || time < self.last
            || self.message.len() + message.len() > MAX_LINE as usize
            || self.lines.len() >= MAX_PARTS
        {
            self.interrupted = true;
        }
        if !self.interrupted && (!last || !self.lines.is_empty()) {
            self.lines.push(line);
            self.last = time;
            self.message.push_str(message);
        }
        if !last {
            return None;
        }
        let finished = std::mem::take(self);
        if finished.interrupted || finished.lines.len() < 2 {
            return None;
        }
        Some((
            finished.message,
            finished
                .lines
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        ))
    }
}

pub fn container_log(input: &Path, output: &Path) -> Result<usize> {
    let path = input.canonicalize()?;
    let r = log_source(&path)?;
    let podman = path.parent().is_some_and(|dir| dir.ends_with("userdata")) && !r.docker;
    staged_output(output, |db| {
        db.execute_batch("CREATE TABLE linux_container_logs(source_path TEXT,scope TEXT,line INTEGER,kind TEXT,container_id TEXT,namespace TEXT,pod TEXT,pod_uid TEXT,container TEXT,original_time TEXT,time_utc TEXT,stream TEXT,fragment TEXT,message TEXT,assembled_message TEXT,source_lines TEXT);
        CREATE TABLE linux_log_recovery(undated INTEGER,assembled INTEGER,unmatched_parts INTEGER,skipped INTEGER);")?;
        db.execute_batch("CREATE TABLE linux_log_signature(signature TEXT);")?;
        if r.docker
            && path.parent().is_some_and(|p| p.ends_with("local-logs"))
            && input_name(&path).starts_with("container.log")
        {
            return local::read(db, &path, &r);
        }
        let mut insert =
            db.prepare("INSERT INTO linux_container_logs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
        let mut chains = [Chain::default(), Chain::default()];
        // Compare like-for-like Kubernetes file copies without reading the file twice.
        // Hash the entire validated line sequence. Never match by message text alone.
        use sha2::{Digest, Sha256};
        let mut fingerprint = Sha256::new();
        let (mut previous, mut undated, mut assembled, mut parts) = (0, 0, 0, 0i64);
        let (count, skipped) = counted_lines(&path, true, |line, s| {
            if r.namespace.is_some() {
                fingerprint.update((s.len() as u64).to_be_bytes());
                fingerprint.update(s.as_bytes());
            }
            let json: Value;
            let (stamp, stream, fragment, message, kind) = if s.trim_start().starts_with('{') {
                let Ok(v) = serde_json::from_str::<Value>(s) else {
                    return Ok(false);
                };
                json = v;
                let (Some(stream), Some(body)) = (field(&json, "stream"), json["log"].as_str())
                else {
                    return Ok(false);
                };
                (field(&json, "time"), stream, None, body, "docker_log")
            } else {
                if r.docker {
                    return Ok(false);
                }
                let (stamp, rest) = if s.starts_with("stdout ") || s.starts_with("stderr ") {
                    (None, s)
                } else if let Some((t, payload)) = s.split_once(' ') {
                    (Some(t), payload)
                } else {
                    return Ok(false);
                };
                let mut fields = rest.splitn(3, ' ');
                let (Some(stream), Some(flag), Some(body)) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    return Ok(false);
                };
                let Some(part @ ("F" | "P")) = flag.split(':').next() else {
                    return Ok(false);
                };
                (
                    stamp,
                    stream,
                    Some(part),
                    body,
                    if podman { "podman_log" } else { "cri_log" },
                )
            };
            if !matches!(stream, "stdout" | "stderr") || message.contains('\0') {
                return Ok(false);
            }
            let parsed = stamp
                .filter(|v| !v.ends_with("-00:00") && !v.starts_with("0001-"))
                .and_then(|v| DateTime::parse_from_rfc3339(v).ok());
            let time =
                parsed.and_then(|date| crate::time::forensic(Some(date.with_timezone(&Utc))));
            if time.is_none() {
                undated += 1
            }
            if previous + 1 != line || fragment.is_none() {
                for c in &mut chains {
                    if !c.lines.is_empty() {
                        c.interrupted = true;
                    }
                }
            }
            previous = line;
            let joined = fragment.and_then(|flag| {
                if flag == "P" {
                    parts += 1
                }
                chains[usize::from(stream == "stderr")].add(line, parsed, message, flag == "F")
            });
            if let Some((_, ref lines)) = joined {
                assembled += 1;
                parts -= lines.matches(',').count() as i64;
            }
            let (assembled_message, source_lines) = joined.unzip();
            insert.execute(params![
                path.to_string_lossy(),
                r.scope.to_string_lossy(),
                line,
                kind,
                r.id,
                r.namespace,
                r.pod,
                r.uid,
                r.container,
                stamp,
                time,
                stream,
                fragment,
                message,
                assembled_message,
                source_lines
            ])?;
            Ok(true)
        })?;
        ensure!(count > 0, "No readable container log records");
        if skipped == 0 && r.namespace.is_some() && undated == 0 && parts == 0 && count >= 2 {
            db.execute(
                "INSERT INTO linux_log_signature VALUES(?)",
                [format!("{:x}", fingerprint.finalize())],
            )?;
        }
        if undated > 0 || parts > 0 {
            eprintln!("Container log: {undated} unknown times, {parts} unjoined partial records")
        }
        db.execute(
            "INSERT INTO linux_log_recovery VALUES(?,?,?,?)",
            params![undated, assembled, parts, skipped],
        )?;
        Ok(count)
    })
}
