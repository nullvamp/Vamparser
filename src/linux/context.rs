//! Conservative, host-scoped context for offline Linux sources.
mod clocks;
mod sockets;
use super::*;
use chrono::{Datelike, Duration, NaiveDate};
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    path::{Component, PathBuf},
};

#[derive(Default, Serialize, Deserialize, Debug)]
pub struct Assessment {
    pub root: String,
    pub host: Option<String>,
    pub timezone: Option<String>,
    pub time_status: String,
    pub byte_order: Option<String>,
    pub order_status: String,
    pub time_checks: Vec<String>,
    pub order_checks: Vec<String>,
    pub matches: usize,
    pub mixed_hosts: bool,
    pub warnings: Vec<String>,
    // A numeric offset is only valid for the interval observed.
    pub windows: Vec<Window>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tzif: Vec<u8>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub anchors: BTreeMap<String, String>,
}
#[derive(Serialize, Deserialize, Debug)]
pub struct Window {
    pub from: NaiveDateTime,
    pub to: NaiveDateTime,
    pub seconds: i32,
}
#[derive(Default)]
pub struct ContextData {
    assessment: Assessment,
    zone: Option<TimeZone>,
}
fn named_zone(name: &str) -> Option<TimeZone> {
    let (name, bytes) = jiff_tzdb::get(name)?;
    TimeZone::tzif(name, bytes).ok()
}
fn zone_time(zone: &TimeZone, local: NaiveDateTime) -> Option<DateTime<Utc>> {
    let dt = local
        .format("%Y-%m-%dT%H:%M:%S%.f")
        .to_string()
        .parse()
        .ok()?;
    let t = zone.to_ambiguous_timestamp(dt).unambiguous().ok()?;
    DateTime::from_timestamp_micros(t.as_microsecond())
}
fn local_stamp(raw: &str) -> Option<NaiveDateTime> {
    [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M",
    ]
    .iter()
    .find_map(|fmt| NaiveDateTime::parse_from_str(raw, fmt).ok())
}
fn applied(status: &str) -> bool {
    matches!(status, "Confirmed" | "Inferred")
}
impl ContextData {
    pub fn load(stdin: bool) -> Result<Self> {
        if !stdin {
            return Ok(Self::default());
        }
        let a: Assessment =
            serde_json::from_reader(std::io::stdin().lock().take(16 * 1024 * 1024))?;
        Self::from_assessment(a)
    }
    fn from_assessment(a: Assessment) -> Result<Self> {
        let zone = if !applied(&a.time_status) {
            None
        } else if !a.tzif.is_empty() {
            Some(TimeZone::tzif("collected", &a.tzif).context("Invalid saved time zone")?)
        } else {
            a.timezone.as_deref().and_then(named_zone)
        };
        Ok(Self {
            assessment: a,
            zone,
        })
    }
    pub(crate) fn order(&self) -> Option<&str> {
        let a = &self.assessment;
        if applied(&a.order_status) {
            a.byte_order
                .as_deref()
                .filter(|v| matches!(*v, "little" | "big"))
        } else {
            None
        }
    }
    pub(super) fn resolve(
        &self,
        raw: &str,
        host: Option<&str>,
        key: Option<String>,
    ) -> (Option<String>, Option<&'static str>) {
        let a = &self.assessment;
        if !applied(&a.time_status)
            || matches!((host,a.host.as_deref()),(Some(h),Some(k)) if !h.eq_ignore_ascii_case(k))
        {
            return (None, None);
        }
        if let Some(t) = key.and_then(|k| a.anchors.get(&k)) {
            return (Some(t.clone()), Some("Matched dated event"));
        }
        let Some(local) = local_stamp(raw) else {
            return (None, None);
        };
        if let Some(zone) = &self.zone {
            let Some(t) = zone_time(zone, local) else {
                return (None, Some("Unresolved local clock change"));
            };
            return (
                crate::time::forensic(Some(t)),
                Some(if a.time_status == "Confirmed" {
                    "Confirmed host timezone"
                } else {
                    "Inferred host timezone"
                }),
            );
        }
        if let Some(w) = a
            .windows
            .iter()
            .find(|w| w.from <= local && local <= w.to && w.seconds.unsigned_abs() <= 50400)
        {
            let t = local.checked_sub_signed(Duration::seconds(i64::from(w.seconds)));
            return (
                crate::time::forensic(t.map(|dt| dt.and_utc())),
                Some("Inferred offset within matching logs"),
            );
        }
        (None, None)
    }
    pub(super) fn local(&self, raw: &str) -> (Option<String>, Option<&'static str>) {
        if let Some(t) = offset_time(raw) {
            return (Some(t), None);
        }
        self.resolve(raw, None, None)
    }
    pub(super) fn auth(&self, e: &Entry) -> (Option<String>, Option<&'static str>) {
        if e.utc.is_some() {
            return (e.utc.clone(), None);
        }
        let stamp = e.stamp.as_deref().unwrap_or_default();
        self.resolve(
            stamp,
            e.host.as_deref(),
            clocks::auth_key(e).map(|k| anchor(&clocks::key_digest(&k), stamp)),
        )
    }
    pub(super) fn firewall(&self, r: &network::Record) -> (Option<String>, Option<&'static str>) {
        let Some(stamp) = r.stamp.as_deref() else {
            return (None, None);
        };
        if let Some(t) = offset_time(stamp) {
            return (Some(t), None);
        }
        self.resolve(
            stamp,
            r.host.as_deref(),
            clocks::packet_key(r).map(|k| anchor(&clocks::key_digest(&k), stamp)),
        )
    }
}
fn anchor(key: &str, stamp: &str) -> String {
    format!("{:x}", Sha256::digest(format!("{key}\0{stamp}")))
}
fn note(notes: &mut Vec<String>, line: String) {
    if notes.len() < 24 && !notes.contains(&line) {
        notes.push(line)
    }
}
fn bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut b)?;
    ensure!(b.len() as u64 <= limit, "File exceeds context limit");
    Ok(b)
}
fn safe_file(root: &Path, relative: &Path) -> Option<PathBuf> {
    if !relative
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }
    let file = root.join(relative);
    (file.symlink_metadata().ok()?.is_file() && file.canonicalize().ok()? == file).then_some(file)
}

fn assess(root: &Path, scope: &str, paths: &BTreeSet<String>) -> Assessment {
    let mut a = Assessment {
        root: scope.to_string(),
        ..Assessment::default()
    };
    let mut time = clocks::Clocks::default();
    let mut ips = sockets::Addresses::default();
    for name in paths {
        let relative = Path::new(scope).join(name);
        let Some(p) = safe_file(root, &relative) else {
            note(&mut a.warnings, format!("Unavailable source: {name}"));
            time.incomplete = true;
            ips.incomplete = true;
            continue;
        };
        let lower = name.to_ascii_lowercase();
        let leaf = lower
            .strip_suffix(".gz")
            .unwrap_or(&lower)
            .rsplit('/')
            .next()
            .unwrap_or_default();
        let result = match lower.as_str() {
            "etc/timezone" | "etc/localtime" | "etc/hostname" | "etc/machine-id" => {
                time.config(&p, name, &lower, &mut a)
            }
            "etc/hosts" | "etc/resolv.conf" | "proc/net/fib_trie" | "proc/net/if_inet6"
            | "proc/cpuinfo" | "proc/net/tcp" | "proc/net/udp" | "proc/net/tcp6"
            | "proc/net/udp6" => ips.collect(&p, name, &lower),
            _ if matches!(
                lower.as_str(),
                "var/log/wtmp" | "var/log/btmp" | "run/utmp" | "var/run/utmp"
            ) =>
            {
                if let Some(order) = super::sessions::accounting_order(&p) {
                    ips.vote(
                        "login records",
                        order,
                        format!("{name} - consistent login records"),
                    )
                }
                Ok(())
            }
            _ if lower.starts_with("bin/")
                || lower.starts_with("usr/bin/")
                || lower.starts_with("sbin/")
                || lower.starts_with("usr/lib/systemd/") =>
            {
                ips.elf(&p, name)
            }
            _ if leaf.ends_with(".journal")
                || leaf.ends_with(".journal~")
                || bounded_header(&p) == Some(*b"LPKSHHRH") =>
            {
                time.native(&p, name)
            }
            _ if leaf.starts_with("audit.log")
                || leaf.starts_with("auth.log")
                || leaf.starts_with("secure")
                || leaf.starts_with("ufw.log")
                || leaf.starts_with("syslog")
                || leaf.starts_with("messages")
                || leaf.ends_with(".json")
                || leaf.ends_with(".jsonl")
                || leaf.ends_with(".ndjson") =>
            {
                time.logs(&p, name, &mut ips)
            }
            _ => Ok(()),
        };
        if result.is_err() {
            note(&mut a.warnings, format!("Incomplete context check: {name}"));
            if matches!(
                lower.as_str(),
                "etc/timezone" | "etc/localtime" | "etc/machine-id" | "etc/hostname"
            ) {
                time.incomplete = true;
            } else if lower.starts_with("proc/")
                || lower.starts_with("bin/")
                || lower.starts_with("usr/")
                || lower.starts_with("etc/")
                || lower.starts_with("sbin/")
            {
                ips.incomplete = true;
            } else {
                time.incomplete = true;
                if leaf.starts_with("ufw.log")
                    || leaf.starts_with("syslog")
                    || leaf.starts_with("messages")
                {
                    ips.incomplete = true;
                }
            }
        }
    }
    time.finish(&mut a);
    ips.finish(&mut a);
    a
}
fn bounded_header(p: &Path) -> Option<[u8; 8]> {
    let mut buf = [0; 8];
    File::open(p).ok()?.read_exact(&mut buf).ok()?;
    Some(buf)
}

pub fn for_input(root: &Path, input: &Path) -> Result<ContextData> {
    let root = root.canonicalize()?;
    let input = input.canonicalize()?;
    let relative = input
        .strip_prefix(&root)
        .context("Input must belong to the selected host")?;
    let first = relative
        .components()
        .next()
        .and_then(|c| c.as_os_str().to_str())
        .unwrap_or_default();
    ensure!(
        relative.components().count() == 1
            || matches!(first, "var" | "run" | "etc" | "proc" | "root" | "home"),
        "Point --linux-root at the host folder"
    );
    let groups = collect(&root, false)?;
    ContextData::from_assessment(assess(
        &root,
        "",
        groups.get("").unwrap_or(&BTreeSet::new()),
    ))
}
pub fn discover(input: &Path, inventory: bool) -> Result<()> {
    let root = input.canonicalize()?;
    let groups = collect(&root, inventory)?;
    let result: Vec<_> = groups
        .into_iter()
        .map(|(scope, files)| assess(&root, &scope, &files))
        .collect();
    serde_json::to_writer(std::io::stdout().lock(), &result)?;
    Ok(())
}
fn collect(input: &Path, inventory: bool) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let root = input.canonicalize()?;
    ensure!(root.is_dir(), "Choose an extracted Linux collection");
    let mut groups = BTreeMap::<String, BTreeSet<String>>::new();
    if inventory {
        groups = serde_json::from_reader(std::io::stdin().lock().take(32 * 1024 * 1024))?;
    } else {
        for e in walkdir::WalkDir::new(&root).follow_links(false) {
            let e = e?;
            if !e.file_type().is_file() {
                continue;
            }
            let rel = e
                .path()
                .strip_prefix(&root)?
                .to_string_lossy()
                .replace('\\', "/");
            let lower = rel.to_ascii_lowercase();
            let parts: Vec<_> = lower.split('/').collect();
            let n = parts
                .iter()
                .rposition(|s| {
                    matches!(*s, "etc" | "proc" | "var" | "run" | "usr" | "bin" | "sbin")
                })
                .unwrap_or(parts.len() - 1);
            let n = if n > 0
                && ((parts[n] == "bin" && parts[n - 1] == "usr")
                    || (parts[n] == "run" && parts[n - 1] == "var"))
            {
                n - 1
            } else {
                n
            };
            let pos = parts[..n].iter().map(|s| s.len() + 1).sum::<usize>();
            let sub = &lower[pos..];
            let leaf = parts.last().unwrap();
            if matches!(
                sub,
                "var/log/wtmp"
                    | "var/log/btmp"
                    | "run/utmp"
                    | "var/run/utmp"
                    | "etc/timezone"
                    | "etc/localtime"
                    | "etc/hostname"
                    | "etc/machine-id"
                    | "etc/hosts"
                    | "etc/resolv.conf"
                    | "proc/cpuinfo"
                    | "proc/net/fib_trie"
                    | "proc/net/if_inet6"
                    | "proc/net/tcp"
                    | "proc/net/tcp6"
                    | "proc/net/udp"
                    | "proc/net/udp6"
                    | "bin/sh"
                    | "bin/bash"
                    | "bin/ls"
                    | "bin/busybox"
                    | "usr/bin/bash"
                    | "usr/bin/ls"
                    | "usr/bin/env"
                    | "usr/lib/systemd/systemd"
                    | "sbin/init"
            ) || [
                "auth.log",
                "secure",
                "journal.",
                "syslog",
                "messages",
                "audit.log",
                "ufw.log",
            ]
            .iter()
            .any(|s| leaf.starts_with(s))
                || leaf.ends_with(".journal")
                || leaf.ends_with(".journal~")
                || ((leaf.ends_with(".json")
                    || leaf.ends_with(".jsonl")
                    || leaf.ends_with(".ndjson"))
                    && sub.starts_with("var/log/"))
            {
                groups
                    .entry(rel[..pos].trim_end_matches('/').to_string())
                    .or_default()
                    .insert(rel[pos..].to_string());
            }
        }
    }
    Ok(groups)
}
