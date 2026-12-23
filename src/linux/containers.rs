//! Only saved files. Never connect to a runtime or resolve its mount paths.
use super::*;
use serde_json::Value;

pub(super) fn full_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)?
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control))
}

fn folder(input: &Path) -> Result<&Path> {
    input.parent().context("Missing container source folder")
}

fn docker_scope(dir: &Path) -> &Path {
    if let Some(containers) = dir
        .parent()
        .filter(|p| p.ends_with("var/lib/docker/containers"))
    {
        containers.ancestors().nth(4).unwrap_or(dir)
    } else {
        dir
    }
}

// Keep host settings as a separate source. A missing hostconfig is unknown,
// never evidence of an unprivileged container. Ignore Env, Args and labels.
pub fn container(input: &Path, output: &Path) -> Result<usize> {
    let path = input.canonicalize()?;
    let name = input_name(&path);
    let dir = folder(&path)?;
    let inspect = name == "docker-inspect.json";
    let host_only = name == "hostconfig.json";
    ensure!(
        inspect || host_only || name == "config.v2.json",
        "Expected a saved Docker configuration"
    );
    let parent = input_name(dir);
    ensure!(
        inspect || full_id(&parent),
        "Docker metadata needs its full container ID directory"
    );
    let scope = if inspect { dir } else { docker_scope(dir) };
    let mut data = Vec::new();
    const LIMIT: u64 = 32 * 1024 * 1024;
    File::open(&path)?.take(LIMIT + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= LIMIT,
        "Docker configuration exceeds 32 MiB"
    );
    let (objects, truncated) = metadata_objects(&data, inspect)?;
    staged_output(output, |db| {
        db.execute_batch("CREATE TABLE linux_containers(source_path TEXT,scope TEXT,record INTEGER,kind TEXT,container_id TEXT,name TEXT,image TEXT,image_id TEXT,run_as TEXT,created TEXT,time_utc TEXT,started TEXT,finished TEXT,running INTEGER,exit_code INTEGER,privileged INTEGER,network_mode TEXT,pid_mode TEXT,identity_basis TEXT,incomplete TEXT);
        CREATE TABLE linux_mounts(source_path TEXT,scope TEXT,record INTEGER,container_id TEXT,origin TEXT,host_path TEXT,destination TEXT,writable INTEGER);")?;
        let mut row = db.prepare(
            "INSERT INTO linux_containers VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )?;
        let mut mount = db.prepare("INSERT INTO linux_mounts VALUES (?,?,?,?,?,?,?,?)")?;
        let mut count = 0;
        let mut partial = 0;
        let mut skipped = 0;
        for (i, v) in objects.iter().enumerate() {
            let Some(meta) = metadata(v, host_only, inspect, &parent) else {
                skipped += 1;
                if skipped <= 10 {
                    eprintln!(
                        "Skipped unrecognized or conflicting Docker record {}",
                        i + 1
                    )
                }
                continue;
            };
            let id = meta.id;
            if !meta.issues.is_empty() {
                partial += 1
            }
            let state = &v["State"];
            let config = &v["Config"];
            let host = if host_only { v } else { &v["HostConfig"] };
            let privileged = host["Privileged"].as_bool();
            let pid = field(host, "PidMode");
            let network = field(host, "NetworkMode");
            let created = field(v, "Created").filter(|s| !s.starts_with("0001-"));
            let running = state["Running"].as_bool();
            let finished = field(state, "FinishedAt").filter(|s| !s.starts_with("0001-"));
            let exit = state["ExitCode"]
                .as_i64()
                .filter(|_| running == Some(false) && finished.is_some());
            count += row.execute(params![
                path.to_string_lossy(),
                scope.to_string_lossy(),
                i + 1,
                if host_only {
                    "docker_host_config"
                } else {
                    "docker_container"
                },
                id,
                field(v, "Name").map(|s| s.trim_start_matches('/')),
                field(config, "Image"),
                field(v, "Image"),
                field(config, "User"),
                created,
                created.and_then(offset_time),
                field(state, "StartedAt").filter(|s| !s.starts_with("0001-")),
                finished,
                running,
                exit,
                privileged,
                network,
                pid,
                meta.basis,
                (!meta.issues.is_empty()).then(|| meta.issues.join(", "))
            ])?;
            let mut add = |origin: &str, src: &str, dest: &str, rw: Option<bool>| -> Result<()> {
                if src.starts_with('/')
                    && dest.starts_with('/')
                    && src.len() <= 4096
                    && dest.len() <= 4096
                    && !src.chars().chain(dest.chars()).any(char::is_control)
                {
                    count += mount.execute(params![
                        path.to_string_lossy(),
                        scope.to_string_lossy(),
                        i + 1,
                        id,
                        origin,
                        src,
                        dest,
                        rw
                    ])?;
                }
                Ok(())
            };
            if let Some(binds) = host["Binds"].as_array() {
                for item in binds.iter().filter_map(Value::as_str) {
                    let mut parts = item.split(':');
                    if let (Some(src), Some(dest), mode, None) =
                        (parts.next(), parts.next(), parts.next(), parts.next())
                    {
                        let mode = mode.unwrap_or("").split(',').collect::<Vec<_>>();
                        let rw = match (mode.contains(&"ro"), mode.contains(&"rw")) {
                            (true, true) => None,
                            (true, false) => Some(false),
                            _ => Some(true),
                        };
                        add("Binds", src, dest, rw)?;
                    }
                }
            }
            // Keep the origin of each entry. Requested and resolved mounts can differ.
            for (origin, list) in [
                ("HostConfig.Mounts", &host["Mounts"]),
                (
                    "Mounts",
                    if host_only {
                        &Value::Null
                    } else {
                        &v["Mounts"]
                    },
                ),
                ("MountPoints", &v["MountPoints"]),
            ] {
                let entries: Box<dyn Iterator<Item = &Value>> = match list {
                    Value::Array(a) => Box::new(a.iter()),
                    Value::Object(o) => Box::new(o.values()),
                    _ => continue,
                };
                for item in entries {
                    if field(item, "Type").is_some_and(|t| t != "bind") {
                        continue;
                    }
                    if let (Some(src), Some(dest)) = (
                        field(item, "Source"),
                        field(item, "Destination").or_else(|| field(item, "Target")),
                    ) {
                        add(
                            origin,
                            src,
                            dest,
                            item["RW"]
                                .as_bool()
                                .or_else(|| item["ReadOnly"].as_bool().map(|b| !b)),
                        )?;
                    }
                }
            }
        }
        ensure!(
            count > 0,
            "No usable Docker metadata. Verify the full ID and collection path"
        );
        if partial > 0 || skipped > 0 || truncated {
            eprintln!("Docker metadata: {partial} incomplete, {skipped} skipped, truncated or damaged tail: {truncated}");
        }
        db.execute_batch("CREATE TABLE linux_container_recovery(partial INTEGER,skipped INTEGER,damaged_tail INTEGER);")?;
        db.execute(
            "INSERT INTO linux_container_recovery VALUES (?,?,?)",
            params![partial, skipped, truncated],
        )?;
        Ok(count)
    })
}

struct LogSource<'a> {
    scope: &'a Path,
    id: Option<String>,
    namespace: Option<&'a str>,
    pod: Option<&'a str>,
    uid: Option<&'a str>,
    container: Option<&'a str>,
    docker: bool,
}

fn log_source(path: &Path) -> Result<LogSource<'_>> {
    let dir = folder(path)?;
    let leaf = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("Invalid log filename")?;
    let mut r = LogSource {
        scope: dir,
        id: None,
        namespace: None,
        pod: None,
        uid: None,
        container: None,
        docker: false,
    };
    if dir.ends_with("local-logs") && leaf.starts_with("container.log") {
        let instance = folder(dir)?;
        let id = input_name(instance);
        ensure!(full_id(&id), "Missing Docker local log ID");
        r.scope = docker_scope(instance);
        r.id = Some(id);
        r.docker = true;
    } else if let Some((id, _)) = leaf.split_once("-json.log").filter(|(id, _)| full_id(id)) {
        let parent = input_name(dir);
        ensure!(
            !full_id(&parent) || id.eq_ignore_ascii_case(&parent),
            "Docker log ID disagrees with its directory"
        );
        r.scope = if full_id(&parent) {
            docker_scope(dir)
        } else {
            dir
        };
        r.id = Some(id.to_ascii_lowercase());
        r.docker = true;
    } else if leaf.starts_with("ctr.log") && dir.ends_with("userdata") {
        let instance = folder(dir)?;
        let parent = folder(instance)?;
        let id = input_name(instance);
        ensure!(
            full_id(&id)
                && (parent.ends_with("overlay-containers") || parent.ends_with("vfs-containers")),
            "Unrecognized saved container storage path"
        );
        r.id = Some(id);
        r.scope = match parent.parent() {
            Some(storage) if storage.ends_with("var/lib/containers/storage") => {
                storage.ancestors().nth(4).unwrap_or(storage)
            }
            _ => parent,
        };
    } else if dir.ends_with("var/log/containers") {
        let stem = leaf
            .rsplit_once(".log")
            .context("Invalid Kubernetes log name")?
            .0;
        let (label, id) = stem
            .rsplit_once('-')
            .context("Missing Kubernetes container ID")?;
        let mut fields = label.split('_');
        r.pod = fields.next();
        r.namespace = fields.next();
        r.container = fields.next();
        ensure!(
            full_id(id) && fields.next().is_none(),
            "Invalid Kubernetes container log name"
        );
        r.id = Some(id.to_ascii_lowercase());
        r.scope = dir
            .ancestors()
            .nth(3)
            .context("Missing collection folder")?;
    } else {
        let location = folder(dir)?;
        let pods = folder(location)?;
        ensure!(
            pods.ends_with("var/log/pods"),
            "Expected a Docker JSON or Kubernetes CRI log path"
        );
        let mut fields = location
            .file_name()
            .and_then(|v| v.to_str())
            .context("Invalid pod directory")?
            .split('_');
        r.namespace = fields.next();
        r.pod = fields.next();
        r.uid = fields.next();
        r.container = dir.file_name().and_then(|s| s.to_str());
        ensure!(
            fields.next().is_none() && r.uid.is_some_and(|s| !s.is_empty()),
            "Invalid pod UID"
        );
        r.scope = pods
            .ancestors()
            .nth(3)
            .context("Missing collection folder")?;
    }
    ensure!(
        r.docker
            || (r.id.is_some() && dir.ends_with("userdata"))
            || [r.namespace, r.pod, r.container]
                .iter()
                .all(|s| s.is_some_and(|s| !s.is_empty())),
        "Incomplete Kubernetes identity"
    );
    Ok(r)
}

mod local;
mod logs;
pub use logs::container_log;
mod journal_ids;
pub(super) use journal_ids::{create_journal_index, JournalIdentity};

// A damaged array can still have a prefix of intact objects. Never resynchronize
// by scanning for braces inside an untrusted string or nested object.
fn metadata_objects(data: &[u8], inspect: bool) -> Result<(Vec<Value>, bool)> {
    let data = data
        .strip_prefix(&[0xef, 0xbb, 0xbf])
        .unwrap_or(data)
        .trim_ascii_start();
    if !inspect || !data.starts_with(b"[") {
        let v: Value = serde_json::from_slice(data).context("Invalid Docker JSON")?;
        ensure!(v.is_object(), "Expected a Docker metadata object");
        return Ok((vec![v], false));
    }
    let mut rest = data[1..].trim_ascii_start();
    let mut values = vec![];
    loop {
        ensure!(values.len() < 100_000, "Too many Docker records");
        let mut stream = serde_json::Deserializer::from_slice(rest).into_iter::<Value>();
        let Some(Ok(item)) = stream.next() else { break };
        rest = rest[stream.byte_offset()..].trim_ascii_start();
        if !item.is_object() && !matches!(rest.first(), Some(b',' | b']')) {
            break;
        }
        values.push(item);
        if rest.starts_with(b"]") {
            return Ok((values, !rest[1..].trim_ascii().is_empty()));
        }
        let Some(next) = rest.strip_prefix(b",") else {
            break;
        };
        rest = next.trim_ascii_start();
    }
    ensure!(
        !values.is_empty(),
        "No complete Docker records in this export"
    );
    Ok((values, true))
}

struct Metadata {
    id: Option<String>,
    basis: &'static str,
    issues: Vec<&'static str>,
}

fn metadata(v: &Value, host_only: bool, inspect: bool, parent: &str) -> Option<Metadata> {
    if !v.is_object() {
        return None;
    }
    let mut issues = Vec::new();
    // A present ID that disagrees with the on-disk location is never repaired.
    let mut known: Option<String> = None;
    for key in ["ID", "Id"] {
        if let Some(raw) = v.get(key).filter(|v| !v.is_null()) {
            let id = raw.as_str()?.to_ascii_lowercase();
            if !full_id(&id)
                || (!inspect && id != parent)
                || known.as_ref().is_some_and(|s| *s != id)
            {
                return None;
            }
            known = Some(id);
        }
    }
    let host = if host_only { v } else { &v["HostConfig"] };
    let settings = host["Privileged"].is_boolean()
        || field(host, "PidMode").is_some()
        || field(host, "NetworkMode").is_some()
        || host["Binds"].is_array()
        || host["Mounts"].is_array();
    if host_only {
        if !settings {
            return None;
        }
    } else {
        let config = v["Config"].is_object();
        let state = v["State"].is_object();
        if !config
            && !state
            && !settings
            && !v["MountPoints"].is_object()
            && !v["Mounts"].is_array()
        {
            return None;
        }
        if !config {
            issues.push("Missing Config")
        }
        if !state {
            issues.push("Missing State")
        }
        if known.is_none() {
            issues.push("Missing ID")
        }
    }
    let (id, basis) = if let Some(id) = known {
        (Some(id), "Record ID")
    } else if inspect {
        (None, "Unresolved")
    } else {
        (Some(parent.to_owned()), "Directory ID")
    };
    Some(Metadata { id, basis, issues })
}
