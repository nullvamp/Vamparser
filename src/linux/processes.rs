//! Parse saved procfs files, never the live filesystem or symlink targets.
use super::*;
use std::path::PathBuf;

#[derive(Default)]
struct Process {
    source: PathBuf,
    name: String,
    ppid: Option<u32>,
    state: String,
    uid: Option<u32>,
    euid: Option<u32>,
    ticks: Option<i64>,
    exe: Option<String>,
    exe_path: Option<PathBuf>,
    stat_path: Option<PathBuf>,
}
fn text(p: &Path, limit: u64) -> Result<String> {
    let mut buf = String::new();
    File::open(p)?.take(limit + 1).read_to_string(&mut buf)?;
    ensure!(
        buf.len() as u64 <= limit && !buf.contains('\0'),
        "Invalid or oversized process field"
    );
    Ok(if p.ends_with("cgroup") {
        buf
    } else {
        buf.trim().to_owned()
    })
}
fn status(path: &Path, pid: u32) -> Option<Process> {
    let data = text(path, 1024 * 1024).ok()?;
    let mut map = BTreeMap::new();
    for line in data.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if matches!(k, "Name" | "Pid" | "PPid" | "Uid" | "State")
            && map.insert(k, v.trim()).is_some()
        {
            return None;
        }
    }
    if map.get("Pid")?.parse::<u32>().ok()? != pid {
        return None;
    }
    let name = map.get("Name")?.to_string();
    if name.is_empty() || name.len() > 512 || name.chars().any(char::is_control) {
        return None;
    }
    let mut uid = map
        .get("Uid")
        .copied()
        .unwrap_or_default()
        .split_whitespace();
    Some(Process {
        source: path.into(),
        name,
        state: map
            .get("State")
            .and_then(|v| v.split_whitespace().next())
            .unwrap_or("")
            .to_owned(),
        ppid: map.get("PPid").and_then(|v| v.parse().ok()),
        uid: uid.next().and_then(|s| s.parse().ok()),
        euid: uid.next().and_then(|s| s.parse().ok()),
        ..Default::default()
    })
}
fn stat(path: &Path, pid: u32) -> Option<Process> {
    let data = text(path, 65536).ok()?;
    let (id, rest) = data.split_once(" (")?;
    if id.parse::<u32>().ok()? != pid {
        return None;
    }
    let (name, tail) = rest.rsplit_once(") ")?;
    if name.is_empty() || name.len() > 512 || name.chars().any(char::is_control) {
        return None;
    }
    let mut fields = tail.split_whitespace();
    let state = fields.next()?.to_string();
    let ppid = Some(fields.next()?.parse().ok()?);
    let ticks = fields.nth(17)?.parse::<i64>().ok().filter(|n| *n >= 0)?;
    Some(Process {
        source: path.into(),
        stat_path: Some(path.into()),
        name: name.into(),
        ppid,
        state,
        ticks: Some(ticks),
        ..Default::default()
    })
}
fn process(pid: u32, files: &BTreeMap<String, PathBuf>) -> Option<Process> {
    let st = match files.get("stat") {
        Some(path) => Some(stat(path, pid)?),
        None => None,
    };
    let mut result = match files.get("status") {
        Some(path) => status(path, pid)?,
        None => Process::default(),
    };
    if let Some(s) = st {
        if result.name.is_empty() {
            result = s
        } else {
            if result.name != s.name || result.ppid.is_some_and(|p| Some(p) != s.ppid) {
                return None;
            }
            result.ppid = s.ppid;
            result.ticks = s.ticks;
            result.stat_path = s.stat_path;
        }
    } else if result.name.is_empty() {
        return None;
    }
    if let Some(p) = files.get("exe") {
        if let Ok(s) = text(p, 4096) {
            if s.starts_with('/') && !s.chars().any(char::is_control) {
                result.exe = Some(s);
                result.exe_path = Some(p.clone());
            }
        }
    }
    Some(result)
}
fn number(s: &str) -> bool {
    s.parse::<u32>().is_ok_and(|n| n.to_string() == s)
}
// Require agreement across controllers. Never join on a prefix or pod name.
fn membership(data: &str) -> Result<Option<(&'static str, String, usize)>> {
    let mut result = None;
    for (n, s) in data.lines().enumerate() {
        let mut parts = s.splitn(3, ':');
        ensure!(
            parts.next().and_then(|v| v.parse::<u32>().ok()).is_some(),
            "Invalid hierarchy"
        );
        parts.next().context("Missing controller")?;
        let path = parts
            .next()
            .filter(|p| p.starts_with('/'))
            .context("Missing group")?;
        let mut previous = "";
        for segment in path.split('/') {
            let candidate = if previous == "docker" {
                Some(("docker", segment))
            } else if let Some(name) = segment.strip_suffix(".scope") {
                [
                    ("docker-", "docker"),
                    ("cri-containerd-", "containerd"),
                    ("crio-", "cri-o"),
                    ("libpod-", "podman"),
                ]
                .iter()
                .find_map(|(prefix, runtime)| name.strip_prefix(prefix).map(|id| (*runtime, id)))
            } else {
                None
            };
            previous = segment;
            if let Some((runtime, id)) = candidate {
                ensure!(containers::full_id(id), "Short or invalid container ID");
                let id = id.to_ascii_lowercase();
                if let Some((known, key, _)) = &result {
                    ensure!(*known == runtime && *key == id, "Conflicting group IDs");
                } else {
                    result = Some((runtime, id, n + 1));
                }
            }
        }
    }
    Ok(result)
}

pub fn processes(input: &Path, output: &Path, order: Option<&str>) -> Result<usize> {
    ensure!(
        input_name(input) == "proc" && input.symlink_metadata()?.is_dir(),
        "Select an extracted proc directory"
    );
    let root = input.canonicalize()?;
    #[cfg(unix)]
    ensure!(
        root != Path::new("/proc"),
        "Use an extracted proc directory"
    );
    let mut files = BTreeMap::<u32, BTreeMap<String, PathBuf>>::new();
    let mut tables = Vec::new();
    let mut total = 0;
    for entry in walkdir::WalkDir::new(&root)
        .max_depth(3)
        .follow_links(false)
    {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        ensure!(
            entry.path().canonicalize()? == entry.path(),
            "Unexpected redirected proc file"
        );
        let rel = entry
            .path()
            .strip_prefix(&root)?
            .to_string_lossy()
            .replace('\\', "/");
        let parts: Vec<_> = rel.split('/').collect();
        let key = match parts.as_slice() {
            ["net", "tcp" | "tcp6" | "udp" | "udp6"] => {
                tables.push(entry.into_path());
                continue;
            }
            [p, "stat" | "status" | "exe" | "cgroup"] if number(p) => parts[1].to_string(),
            [p, "fd", fd] if number(p) && number(fd) => format!("fd/{fd}"),
            _ => continue,
        };
        let pid = parts[0].parse::<u32>()?;
        if pid == 0 {
            continue;
        }
        total += 1;
        ensure!(total <= 1_000_000, "Too many saved process files");
        files.entry(pid).or_default().insert(key, entry.into_path());
    }
    let mut missing = 0;
    let mut procs = BTreeMap::new();
    for (&pid, paths) in &files {
        if let Some(p) = process(pid, paths) {
            procs.insert(pid, p);
        } else {
            missing += 1
        }
    }
    if missing > 0 {
        eprintln!("{missing} incomplete or inconsistent process directories skipped")
    }
    ensure!(
        !procs.is_empty(),
        "No consistent saved process status or stat records"
    );
    staged_output(output, |db| {
        db.execute_batch("CREATE TABLE linux_processes(snapshot TEXT,source_path TEXT,pid INTEGER PRIMARY KEY,process TEXT,parent_pid INTEGER,parent_name TEXT,parent_source TEXT,state TEXT,uid INTEGER,effective_uid INTEGER,start_ticks INTEGER,executable TEXT,executable_source TEXT,stat_source TEXT);
        CREATE TABLE linux_sockets(snapshot TEXT,source_path TEXT,line INTEGER,kind TEXT,pid INTEGER,process TEXT,executable TEXT,process_source TEXT,descriptor TEXT,descriptor_source TEXT,inode TEXT,protocol TEXT,state TEXT,src_address TEXT,src_port INTEGER,dst_address TEXT,dst_port INTEGER,byte_order TEXT,address_interpretations TEXT);
        CREATE TABLE linux_cgroups(source_path TEXT,line INTEGER,scope TEXT,snapshot TEXT,pid INTEGER,process TEXT,runtime TEXT,container_id TEXT,process_source TEXT);
        CREATE TEMP TABLE holders(inode TEXT,pid INTEGER,fd TEXT,path TEXT);
        CREATE INDEX holder_inode ON holders(inode);
        CREATE TEMP TABLE endpoints(inode TEXT PRIMARY KEY,source_path TEXT,line INTEGER,protocol TEXT,state TEXT,src_address TEXT,src_port INTEGER,dst_address TEXT,dst_port INTEGER,readings TEXT,occurrences INTEGER);")?;
        let scope = root.to_string_lossy();
        let mut insert =
            db.prepare("INSERT INTO linux_processes VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
        let mut groups = 0;
        let mut holder = db.prepare("INSERT INTO holders VALUES(?,?,?,?)")?;
        for (&pid, p) in &procs {
            let parent = p
                .ppid
                .filter(|id| *id != pid)
                .and_then(|id| procs.get(&id))
                .filter(|q| {
                    q.ppid != Some(pid) && !matches!((q.ticks,p.ticks),(Some(a),Some(b)) if a>b)
                });
            insert.execute(params![
                scope,
                p.source.to_string_lossy(),
                pid,
                p.name,
                p.ppid,
                parent.map(|q| &q.name),
                parent.map(|q| q.source.to_string_lossy()),
                p.state,
                p.uid,
                p.euid,
                p.ticks,
                p.exe,
                p.exe_path.as_ref().map(|v| v.to_string_lossy()),
                p.stat_path.as_ref().map(|v| v.to_string_lossy())
            ])?;
            if let Some(file) = files[&pid].get("cgroup") {
                match text(file, 1024 * 1024).and_then(|s| membership(&s)) {
                    Ok(Some((runtime, id, line))) => {
                        groups += db.execute(
                            "INSERT INTO linux_cgroups VALUES(?,?,?,?,?,?,?,?,?)",
                            params![
                                file.to_string_lossy(),
                                line,
                                root.parent().unwrap_or(&root).to_string_lossy(),
                                scope,
                                pid,
                                p.name,
                                runtime,
                                id,
                                p.source.to_string_lossy()
                            ],
                        )?;
                    }
                    Ok(None) => (),
                    Err(_) => eprintln!("Skipped ambiguous or unreadable cgroup for PID {pid}"),
                }
            }
            for (key, file) in &files[&pid] {
                let Some(fd) = key.strip_prefix("fd/") else {
                    continue;
                };
                let Ok(data) = text(file, 128) else { continue };
                let Some(inode) = data
                    .strip_prefix("socket:[")
                    .and_then(|v| v.strip_suffix(']'))
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|v| *v != 0)
                else {
                    continue;
                };
                holder.execute(params![inode.to_string(), pid, fd, file.to_string_lossy()])?;
            }
        }
        let mut endpoint=db.prepare("INSERT INTO endpoints VALUES(?,?,?,?,?,?,?,?,?,?,1) ON CONFLICT(inode) DO UPDATE SET occurrences=occurrences+1")?;
        let mut needed = db.prepare("SELECT EXISTS (SELECT 1 FROM holders WHERE inode=?)")?;
        tables.sort();
        for path in tables {
            let name = input_name(&path);
            read_lines(&path, |line, s| {
                if s.contains("local_address") {
                    return Ok(true);
                }
                let Some(r) = network::socket(s, &name, order) else {
                    return Ok(false);
                };
                if !needed.query_row([&r.inode], |r| r.get::<_, bool>(0))? {
                    return Ok(true);
                }
                endpoint.execute(params![
                    r.inode,
                    path.to_string_lossy(),
                    line,
                    r.proto,
                    r.state,
                    r.src,
                    r.sport,
                    r.dst,
                    r.dport,
                    r.candidates
                ])?;
                Ok(true)
            })?;
        }
        let conflicts = db.query_row(
            "SELECT count(*) FROM endpoints WHERE occurrences>1",
            [],
            |r| r.get::<_, usize>(0),
        )?;
        if conflicts > 0 {
            eprintln!("{conflicts} ambiguous socket inodes excluded")
        }
        let links=db.execute("INSERT INTO linux_sockets SELECT p.snapshot,e.source_path,e.line,'socket_holder',p.pid,p.process,p.executable,p.source_path,h.fd,h.path,h.inode,e.protocol,e.state,e.src_address,e.src_port,e.dst_address,e.dst_port,?1,e.readings
            FROM holders h JOIN endpoints e ON e.inode=h.inode JOIN linux_processes p ON p.pid=h.pid WHERE e.occurrences=1 ORDER BY p.pid,h.fd",[order.unwrap_or("unresolved")])?;
        Ok(procs.len() + links + groups)
    })
}
