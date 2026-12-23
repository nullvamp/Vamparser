//! Clock evidence and deferred messages. Each parser run covers one archive
//! or extracted log store. Only clock records may come from a wider collection.
use super::{bounded, collection, logs, Activity, Output};
use anyhow::{ensure, Result};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
use unifiedlog::{Header, Reader, Source, Timesync, Uuid};

pub(super) struct Recovery {
    clocks: Vec<(PathBuf, Timesync, String, bool)>,
    notes: Vec<String>,
    traces: BTreeMap<Uuid, Vec<PathBuf>>,
    missing: BTreeMap<PathBuf, Vec<Pending>>,
}
struct Pending {
    row: i64,
    index: usize,
    recovered: Option<(String, String)>,
    ambiguous: bool,
}
fn valid_epoch(t: i64) -> bool {
    (946684800000000000..4102444800000000000).contains(&t)
}
fn utc(ns: i64) -> Option<String> {
    valid_epoch(ns)
        .then(|| crate::time::forensic(Some(DateTime::<Utc>::from_timestamp_nanos(ns))))?
}
pub(super) struct Clock {
    pub header: Header,
    pub anchor: Option<i64>,
    pub conflict: bool,
    sources: Option<String>,
    recovered: bool,
}
impl Clock {
    pub fn fill(&self, r: &mut Activity, nanos: Option<i64>, ticks: u64) {
        let (num, den) = self.header.timebase;
        let estimate = self.anchor.and_then(|ns| {
            if num == 0 || den == 0 {
                return None;
            }
            let delta = (i128::from(ticks) - i128::from(self.header.continuous_time))
                * i128::from(num)
                / i128::from(den);
            i64::try_from(i128::from(ns) + delta)
                .ok()
                .filter(|t| valid_epoch(*t))
        });
        r.clock_files = self.sources.clone();
        let exact = nanos.filter(|t| !self.conflict && valid_epoch(*t) && self.sources.is_some());
        if let Some(t) = exact {
            r.original = Some(t.to_string());
            r.time = utc(t);
            let basis = if self.recovered {
                "Matching boot clock from collection"
            } else {
                "Matching boot clock"
            };
            r.time_basis = Some(basis.to_owned());
        } else if self.conflict {
            r.time_basis = Some("Conflicting boot clocks. Time withheld.".into());
        } else if let Some(t) = estimate {
            r.estimate = utc(t);
            r.time_basis = Some(
                "Trace header and elapsed ticks. Clock changes can shift this estimate.".into(),
            );
        } else {
            r.time_basis = Some("No matching boot clock or usable header".into());
        }
    }
}

impl Recovery {
    pub fn new(search: Option<&Path>, input: &Path, local: &[PathBuf]) -> Result<Self> {
        let mut paths: BTreeSet<_> = local.iter().cloned().collect();
        if let Some(root) = search {
            let root = root.canonicalize()?;
            ensure!(
                root.is_dir() && input.starts_with(&root),
                "The selected Mac log must be inside the collection"
            );
            // Other archives and extracted machines keep their own clocks.
            // Include detached clock folders, never follow a link to another volume.
            let candidates = walkdir::WalkDir::new(&root)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    !e.file_type().is_dir()
                        || input.starts_with(e.path())
                        || !(e.path().extension().is_some_and(|s| s == "logarchive")
                            || e.path().ends_with("var/db"))
                });
            for item in candidates {
                let item = item?;
                if item.file_type().is_file()
                    && item.path().extension().is_some_and(|s| s == "timesync")
                {
                    let path = item.path().canonicalize()?;
                    ensure!(path.starts_with(&root), "Clock outside collection");
                    paths.insert(path);
                }
            }
        }
        let mut clocks = Vec::new();
        let mut notes = Vec::new();
        let mut budget = 128_u64 << 20;
        // Always inspect clocks from the trace's own store first.
        for path in local
            .iter()
            .chain(paths.iter().filter(|p| !local.contains(p)))
        {
            let Ok(data) = bounded(path, budget.min(16 << 20)) else {
                notes.push(format!(
                    "Skipped unreadable or oversized clock {}",
                    path.display()
                ));
                continue;
            };
            budget -= data.len() as u64;
            let mut clock = Timesync::default();
            if !clock.add(&data).is_empty() || data.is_empty() {
                notes.push(format!("Skipped damaged clock {}", path.display()));
                continue;
            }
            clocks.push((
                path.clone(),
                clock,
                format!("{:x}", Sha256::digest(&data)),
                local.contains(path),
            ));
        }
        Ok(Self {
            clocks,
            notes,
            traces: BTreeMap::new(),
            missing: BTreeMap::new(),
        })
    }
    pub fn prepare(
        &mut self,
        out: &mut Output,
        path: &Path,
        bytes: &[u8],
        reader: &mut Reader<impl Source>,
    ) -> Result<Clock> {
        let size = usize::try_from(u64::from_le_bytes(
            bytes
                .get(8..16)
                .ok_or_else(|| anyhow::anyhow!("Truncated trace header"))?
                .try_into()?,
        ))?;
        ensure!(
            (40..=bytes.len().saturating_sub(16)).contains(&size),
            "Invalid trace header length"
        );
        let header = reader
            .read(&bytes[..16 + size])
            .header
            .ok_or_else(|| anyhow::anyhow!("Invalid trace header"))?;
        let uuid = header.boot_uuid;
        let seconds = u64::from_le_bytes(bytes[32..40].try_into()?);
        let micros = u32::from_le_bytes(bytes[40..44].try_into()?);
        let anchor = seconds
            .checked_mul(1_000_000_000)
            .and_then(|n| n.checked_add(u64::from(micros) * 1000))
            .and_then(|n| i64::try_from(n).ok())
            .filter(|t| valid_epoch(*t) && micros < 1_000_000);
        let mut sources = Vec::new();
        let mut recovered = false;
        let mut conflict = false;
        let mut boot_time = None;
        let mut points = BTreeMap::new();
        for note in &self.notes {
            out.warn(note.clone())
        }
        if !uuid.is_nil() {
            self.traces
                .entry(uuid)
                .or_default()
                .push(path.to_path_buf());
            for (file, clock, hash, local) in &self.clocks {
                let Some(boot) = clock.boot(uuid) else {
                    continue;
                };
                let name = collection(file, "")?;
                out.db.execute(
                    "INSERT OR IGNORE INTO macos_clock_files VALUES(?,?,?,?)",
                    params![uuid.to_string(), name, hash, local],
                )?;
                sources.push(name);
                recovered |= !local;
                if boot.timebase != header.timebase
                    || boot.timebase.0 == 0
                    || boot.timebase.1 == 0
                    || boot_time
                        .replace(boot.boot_time)
                        .is_some_and(|old| old != boot.boot_time)
                {
                    conflict = true;
                }
                for record in &boot.records {
                    if points
                        .insert(record.continuous_time, record.wall_time)
                        .is_some_and(|old| old != record.wall_time)
                    {
                        conflict = true
                    }
                }
                let data = bounded(file, 16 << 20)?;
                ensure!(
                    format!("{:x}", Sha256::digest(&data)) == *hash,
                    "Clock changed during parsing"
                );
                reader.add_timesync(&data);
            }
        }
        if conflict {
            out.warn("Conflicting timesync records for this boot. UTC withheld.")
        }
        Ok(Clock {
            header,
            anchor,
            conflict,
            sources: (!sources.is_empty()).then(|| sources.join("\n")),
            recovered,
        })
    }
    pub fn pending(&mut self, path: &Path, index: usize, row: i64) {
        self.missing
            .entry(path.to_path_buf())
            .or_default()
            .push(Pending {
                row,
                index,
                recovered: None,
                ambiguous: false,
            });
    }

    // Read the source first so its deferred entries keep their indices. The
    // reader matches both process identifiers and the oversize reference.
    // Use independent readers to detect two files giving different answers.
    pub fn retry(&mut self, db: &Connection, aux: &logs::Companions) -> Result<()> {
        for (uuid, traces) in self.traces.iter().filter(|(_, g)| g.len() > 1) {
            for original in traces {
                let Some(pending) = self.missing.get_mut(original) else {
                    continue;
                };
                let mut budget = 512_u64 << 20;
                let source = bounded(original, 64 << 20)?;
                let origin = collection(original, "")?;
                for donor in traces.iter().filter(|p| *p != original) {
                    let other = bounded(donor, 64 << 20)?;
                    let Some(rest) = budget.checked_sub((source.len() + other.len()) as u64) else {
                        db.execute("UPDATE macos_activity_files SET warnings=warnings+1,details=details||' Message recovery budget exceeded. No cross-file message accepted.' WHERE source_path=?",[&origin])?;
                        for p in pending.iter_mut() {
                            p.ambiguous = true
                        }
                        break;
                    };
                    budget = rest;
                    let mut remaining = 512_u64 << 20;
                    let mut reader = Reader::new(|id: unifiedlog::StringFile| {
                        let path = aux.strings.get(&id.path().to_ascii_lowercase())?;
                        let bytes = bounded(path, remaining.min(256 << 20)).ok()?;
                        remaining -= bytes.len() as u64;
                        Some(bytes)
                    });
                    let input_log = reader.read(&source);
                    ensure!(
                        input_log.header.as_ref().map(|h| h.boot_uuid) == Some(*uuid),
                        "Source boot ID changed"
                    );
                    drop(input_log);
                    let result = reader.read(&other);
                    if result.header.as_ref().map(|h| h.boot_uuid) != Some(*uuid) {
                        continue;
                    }
                    drop(result);
                    let resolved = reader.finish();
                    for p in pending.iter_mut() {
                        let Some(e) = resolved.get(p.index) else {
                            continue;
                        };
                        if e.missing.is_some()
                            || e.message.is_empty()
                            || e.message.contains(unifiedlog::MISSING)
                        {
                            continue;
                        }
                        if let Some((msg, _)) = &p.recovered {
                            if msg != &e.message {
                                p.ambiguous = true
                            }
                        } else {
                            p.recovered = Some((e.message.clone(), collection(donor, "")?));
                        }
                    }
                }
                for p in pending {
                    if p.ambiguous {
                        db.execute("UPDATE macos_activity SET missing=missing||' (no unique verified source)' WHERE rowid=?",[p.row])?;
                        continue;
                    }
                    if let Some((text, from)) = p.recovered.take() {
                        let summary = db.query_row(
                            "SELECT level,subsystem,category FROM macos_activity WHERE rowid=?",
                            [p.row],
                            |r| {
                                Ok(logs::summarize(&Activity {
                                    level: r.get(0)?,
                                    subsystem: r.get(1)?,
                                    category: r.get(2)?,
                                    message: Some(text.clone()),
                                    ..Default::default()
                                }))
                            },
                        )?;
                        let changed=db.execute("UPDATE macos_activity SET message=?1,summary=?2,message_source=?3,missing=NULL,unresolved=0 WHERE rowid=?4 AND source_path=?5 AND unresolved=1",params![text,summary,from,p.row,origin])?;
                        if changed == 1 {
                            db.execute("UPDATE macos_activity_files SET unresolved=unresolved-1 WHERE source_path=?",[&origin])?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
