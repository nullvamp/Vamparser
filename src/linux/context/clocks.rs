use super::*;

const MAX_KEYS: usize = 30_000;
#[derive(Default)]
struct Pair {
    local: Option<(String, String)>,
    utc: Option<(DateTime<Utc>, String)>,
    repeated: bool,
}
#[derive(Default)]
pub(super) struct Clocks {
    pub invalid: bool,
    pub incomplete: bool,
    names: BTreeSet<String>,
    machines: BTreeSet<String>,
    zone: Option<String>,
    tzif: Vec<u8>,
    pairs: BTreeMap<String, Pair>,
    explicit: BTreeMap<(i64, i32), String>,
    limited: bool,
}
pub(super) fn auth_key(e: &Entry) -> Option<String> {
    let host = e.host.as_ref()?.to_ascii_lowercase();
    Some(format!(
        "ssh|{host}|{}|{}|{}|{}|{}|{}|{}|{}",
        e.process,
        e.pid?,
        e.kind,
        e.account,
        e.method.as_ref()?,
        e.address.as_ref()?,
        e.port?,
        e.invalid_user
    ))
}
pub(super) fn packet_key(r: &network::Record) -> Option<String> {
    Some(format!(
        "ufw|{}|{}|{}|{}|{}|{}|{}",
        r.host.as_ref()?.to_ascii_lowercase(),
        r.state.as_ref()?,
        r.proto.as_ref()?,
        r.src.as_ref()?,
        r.sport?,
        r.dst.as_ref()?,
        r.dport?
    ))
}
pub(super) fn key_digest(key: &str) -> String {
    format!("{:x}", Sha256::digest(key.as_bytes()))
}
fn label(offset: i32) -> String {
    let m = offset.unsigned_abs() / 60;
    format!(
        "UTC{}{:02}:{:02}",
        if offset >= 0 { '+' } else { '-' },
        m / 60,
        m % 60
    )
}
fn machine_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Clocks {
    pub fn config(&mut self, p: &Path, name: &str, lower: &str, a: &mut Assessment) -> Result<()> {
        let data = bounded(
            p,
            if lower == "etc/localtime" {
                128 * 1024
            } else {
                512
            },
        )?;
        if lower == "etc/localtime" && data.starts_with(b"TZif") {
            TimeZone::tzif("collected", &data)?;
            note(&mut a.time_checks, format!("{name} · collected TZif rules"));
            self.tzif = data;
            return Ok(());
        }
        let s = std::str::from_utf8(&data)?.trim();
        if lower == "etc/hostname" {
            ensure!(hostname(s), "Invalid hostname");
            self.names.insert(s.to_ascii_lowercase());
        } else if lower == "etc/machine-id" {
            ensure!(machine_id(s), "Invalid machine ID");
            self.machines.insert(s.to_ascii_lowercase());
        } else {
            let s = s.split_once("zoneinfo/").map_or(s, |(_, v)| v);
            ensure!(
                s.len() < 128 && named_zone(s).is_some(),
                "Unrecognized time zone"
            );
            if self.zone.as_deref().is_some_and(|z| z != s) {
                self.invalid = true
            }
            self.zone = Some(s.into());
            note(&mut a.time_checks, format!("{name} · {s}"));
        }
        Ok(())
    }
    fn host(&mut self, name: &str) {
        if hostname(name) && self.names.len() < 3 {
            self.names.insert(name.to_ascii_lowercase());
        }
    }
    fn record(&mut self, key: String, stamp: &str, utc: Option<DateTime<Utc>>, at: String) {
        let hash = key_digest(&key);
        if self.pairs.len() >= MAX_KEYS && !self.pairs.contains_key(&hash) {
            self.limited = true;
            return;
        }
        let pair = self.pairs.entry(hash).or_default();
        if let Some(t) = utc {
            if pair.utc.as_ref().is_some_and(|v| v.0 != t) {
                pair.repeated = true;
            }
            pair.utc = Some((t, at));
        } else if !stamp.as_bytes().first().is_some_and(u8::is_ascii_digit) && stamp.len() <= 20 {
            if pair.local.as_ref().is_some_and(|v| v.0 != stamp) {
                pair.repeated = true;
            }
            pair.local = Some((stamp.into(), at));
        }
    }
    fn explicit(&mut self, stamp: &str, path: &str, line: u64) {
        if stamp.ends_with("-00:00") || stamp.ends_with("-0000") {
            return;
        }
        if let Ok(t) = DateTime::parse_from_rfc3339(stamp)
            .or_else(|_| DateTime::parse_from_str(stamp, "%Y-%m-%dT%H:%M:%S%.f%z"))
        {
            if self.explicit.len() < MAX_KEYS {
                self.explicit
                    .entry((t.timestamp(), t.offset().local_minus_utc()))
                    .or_insert_with(|| format!("{path} line {line}"));
            } else {
                self.limited = true
            }
        }
    }
    fn dated(
        &mut self,
        stamp: u64,
        host: &str,
        process: &str,
        pid: Option<u32>,
        msg: &str,
        at: String,
    ) {
        let Some(t) = i64::try_from(stamp)
            .ok()
            .and_then(DateTime::from_timestamp_micros)
        else {
            return;
        };
        if !hostname(host) {
            return;
        }
        self.host(host);
        let e = Entry {
            host: Some(host.to_owned()),
            process: process.into(),
            pid,
            ..Entry::default()
        };
        if let Some(k) = message(e, msg).as_ref().and_then(auth_key) {
            self.record(k, "", Some(t), at);
        } else if msg.contains("[UFW ") {
            if let Some(r) = network::firewall(&format!("{} {host} kernel: {msg}", t.to_rfc3339()))
            {
                if let Some(k) = packet_key(&r) {
                    self.record(k, "", Some(t), at);
                }
            }
        }
    }
    pub fn native(&mut self, p: &Path, name: &str) -> Result<()> {
        // sdjournal accepts directories. Isolate this file and never open adjacent evidence.
        ensure!(
            p.metadata()?.len() <= 256 * 1024 * 1024,
            "Journal too large for context pass"
        );
        let dir = tempfile::tempdir()?;
        let mut src = File::open(p)?.take(256 * 1024 * 1024 + 1);
        let mut dest = File::create_new(dir.path().join("system.journal"))?;
        ensure!(
            std::io::copy(&mut src, &mut dest)? <= 256 * 1024 * 1024,
            "Oversize journal"
        );
        drop(dest);
        let mut header = [0u8; 160];
        File::open(dir.path().join("system.journal"))?.read_exact(&mut header)?;
        let expected = u64::from_le_bytes(header[152..160].try_into()?);
        let mut seen = 0u64;
        let journal = sdjournal::Journal::open_dir(dir.path())?;
        for (i, row) in journal.query().iter()?.enumerate() {
            seen += 1;
            if i >= 500_000 {
                self.limited = true;
                break;
            }
            let row = row?;
            let get = |k: &str| {
                row.get(k)
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .unwrap_or_default()
            };
            self.machine(get("_MACHINE_ID"));
            let proc = if get("_COMM").is_empty() {
                get("SYSLOG_IDENTIFIER")
            } else {
                get("_COMM")
            };
            if proc.starts_with("sshd") || get("MESSAGE").contains("[UFW ") {
                self.dated(
                    row.realtime_usec(),
                    get("_HOSTNAME"),
                    proc,
                    get("_PID").parse().ok(),
                    get("MESSAGE"),
                    format!("{name} entry {}", i + 1),
                );
            }
        }
        ensure!(seen == expected, "Incomplete journal");
        Ok(())
    }
    fn machine(&mut self, s: &str) {
        if machine_id(s) && self.machines.len() < 3 {
            self.machines.insert(s.to_ascii_lowercase());
        }
    }
    pub fn logs(&mut self, p: &Path, name: &str, ips: &mut sockets::Addresses) -> Result<()> {
        read_lines(p, |line, s| {
            if line > 500_000 {
                self.limited = true;
                bail!("Context sample limit")
            }
            if s.starts_with('{') {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(s) else {
                    return Ok(true);
                };
                let get = |key: &str| v[key].as_str().unwrap_or_default();
                self.machine(get("_MACHINE_ID"));
                if let Ok(t) = get("__REALTIME_TIMESTAMP").parse::<u64>() {
                    let proc = v["_COMM"]
                        .as_str()
                        .unwrap_or_else(|| get("SYSLOG_IDENTIFIER"));
                    self.dated(
                        t,
                        get("_HOSTNAME"),
                        proc,
                        get("_PID").parse().ok(),
                        get("MESSAGE"),
                        format!("{name} line {line}"),
                    );
                }
            } else if s.contains("audit(") {
                self.audit(s, name, line);
            } else if s.contains("[UFW ") {
                if let Some(r) = network::firewall(s) {
                    if let Some(host) = r.host.as_deref() {
                        self.host(host)
                    }
                    ips.packet(&r, name, line);
                    if let Some(stamp) = r.stamp.as_deref() {
                        self.explicit(stamp, name, line);
                        if let Some(key) = packet_key(&r) {
                            let t = if stamp.ends_with("-00:00") {
                                None
                            } else {
                                DateTime::parse_from_rfc3339(stamp).ok().map(|t| t.to_utc())
                            };
                            self.record(key, stamp, t, format!("{name} line {line}"));
                        }
                    }
                }
            } else if let Some(e) = parse_auth(s) {
                if let Some(h) = e.host.as_deref() {
                    self.host(h)
                }
                let stamp = e.stamp.as_deref().unwrap_or_default();
                self.explicit(stamp, name, line);
                if let Some(key) = auth_key(&e) {
                    self.record(
                        key,
                        stamp,
                        if e.utc.is_none() {
                            None
                        } else {
                            DateTime::parse_from_rfc3339(stamp).ok().map(|t| t.to_utc())
                        },
                        format!("{name} line {line}"),
                    );
                }
            }
            Ok(true)
        })?;
        Ok(())
    }
    fn audit(&mut self, s: &str, name: &str, line: u64) {
        static AUDIT: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\baudit\((\d{9,12}\.\d{1,9}):(\d{1,20})\)").unwrap());
        static SYS: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r"^([A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d) (\S+) (?:kernel|auditd)(?:\[\d+\])?: ",
            )
            .unwrap()
        });
        let Some(m) = AUDIT.captures(s) else { return };
        let key = format!("audit|{}|{}", &m[1], &m[2]);
        let at = format!("{name} line {line}");
        if let Some(prefix) = SYS.captures(s) {
            self.host(&prefix[2]);
            self.record(key, &prefix[1], None, at);
        } else if s.starts_with("type=") || s.starts_with("node=") {
            if let Some(node) = s
                .strip_prefix("node=")
                .and_then(|s| s.split_whitespace().next())
            {
                self.host(node)
            }
            let Some((sec, frac)) = m[1].split_once('.') else {
                return;
            };
            if let (Ok(sec), Ok(nanos)) = (sec.parse(), format!("{frac:0<9}").parse()) {
                if let Some(t) = DateTime::from_timestamp(sec, nanos) {
                    self.record(key, "", Some(t), at);
                }
            }
        }
    }
}

// A syslog clock has one-second precision. Accept up to two seconds of journal
// delivery delay. Offset candidates must be plausible quarter-hour boundaries.
fn align(stamp: &str, utc: DateTime<Utc>) -> Option<(NaiveDateTime, i32)> {
    for year in [utc.year(), utc.year() - 1, utc.year() + 1] {
        let Ok(local) =
            NaiveDateTime::parse_from_str(&format!("{year} {stamp}"), "%Y %b %e %H:%M:%S")
        else {
            continue;
        };
        let gap = local.and_utc().timestamp() - utc.timestamp();
        let secs = ((gap as f64 / 900.).round() as i64) * 900;
        if (-43200..=50400).contains(&secs) && (gap - secs).abs() <= 2 {
            return Some((local, secs as i32));
        }
    }
    None
}
fn agrees(zone: &TimeZone, utc: i64, seconds: i32) -> bool {
    jiff::Timestamp::from_second(utc).is_ok_and(|t| zone.to_offset(t).seconds() == seconds)
}
impl Clocks {
    pub fn finish(self, a: &mut Assessment) {
        a.time_status = "Unknown".into();
        let mixed = self.names.len() > 1 || self.machines.len() > 1;
        a.mixed_hosts = mixed;
        if mixed {
            note(
                &mut a.time_checks,
                "Different hostnames or machine IDs in this folder".into(),
            );
        } else {
            a.host = self.names.into_iter().next()
        }
        let named = self.zone.as_deref().and_then(named_zone);
        let rules = TimeZone::tzif("collected", &self.tzif).ok();
        let zone = rules.as_ref().or(named.as_ref());
        let mut conflict = self.invalid || mixed;
        let mut supported = false;
        if let (Some(n), Some(z)) = (&named, &rules) {
            // Reject incompatible copied TZif and named configurations even
            // without dated events, allowing aliases with the same recent rules.
            let same = (2000..=2038).all(|year| {
                (1..=12).all(|month| {
                    let t = NaiveDate::from_ymd_opt(year, month, 15)
                        .unwrap()
                        .and_hms_opt(12, 0, 0)
                        .unwrap();
                    zone_time(n, t) == zone_time(z, t)
                })
            });
            if !same {
                conflict = true;
                note(
                    &mut a.time_checks,
                    "The named timezone and collected localtime rules disagree".into(),
                )
            }
        }
        let mut days: BTreeMap<NaiveDate, BTreeSet<i32>> = BTreeMap::new();
        let mut by_day = BTreeMap::<NaiveDate, Vec<(NaiveDateTime, i32, String, String)>>::new();
        let mut explicit_matches = 0;
        for ((unix, offset), at) in self.explicit {
            let Some(t) = DateTime::from_timestamp(unix, 0) else {
                continue;
            };
            let Some(local) = t
                .naive_utc()
                .checked_add_signed(Duration::seconds(offset.into()))
            else {
                continue;
            };
            days.entry(local.date()).or_default().insert(offset);
            if let Some(z) = zone {
                if !agrees(z, unix, offset) {
                    conflict = true;
                    note(
                        &mut a.time_checks,
                        format!(
                            "{at} · {} disagrees with the configured timezone",
                            label(offset)
                        ),
                    );
                } else {
                    explicit_matches += 1;
                    if explicit_matches <= 2 {
                        note(
                            &mut a.time_checks,
                            format!(
                                "{at} · explicit {} agrees with timezone rules",
                                label(offset)
                            ),
                        )
                    }
                }
            }
        }
        if zone.is_none() && days.values().any(|offsets| offsets.len() > 1) {
            conflict = true;
            note(
                &mut a.time_checks,
                "Different explicit offsets on the same day without a verified timezone".into(),
            );
        }
        let mut ambiguous = 0;
        for (key, pair) in self.pairs {
            let (Some((stamp, left)), Some((utc, right))) = (pair.local, pair.utc) else {
                continue;
            };
            if pair.repeated {
                ambiguous += 1;
                continue;
            }
            let Some((local, seconds)) = align(&stamp, utc) else {
                ambiguous += 1;
                continue;
            };
            let reference = format!(
                "{left} and {right} · {} on {}",
                label(seconds),
                local.date()
            );
            if zone.is_some_and(|z| !agrees(z, utc.timestamp(), seconds)) {
                note(&mut a.time_checks, format!("Clock mismatch · {reference}"));
                conflict = true;
            }
            days.entry(local.date()).or_default().insert(seconds);
            by_day.entry(local.date()).or_default().push((
                local,
                seconds,
                anchor(&key, &stamp),
                reference,
            ));
        }
        if ambiguous > 0 {
            note(
                &mut a.warnings,
                format!("{ambiguous} ambiguous or delayed matches excluded"),
            )
        }
        if self.limited {
            note(
                &mut a.warnings,
                "Context review reached its sample limit. No inferred times applied.".into(),
            );
        }
        let mut matches = 0;
        for (day, mut rows) in by_day {
            rows.sort();
            if zone.is_none() && days[&day].len() != 1 {
                conflict = true;
                note(
                    &mut a.time_checks,
                    format!("Different offsets observed on {day}"),
                );
            }
            // Require distinct seconds as well as distinct event identities.
            let distinct = rows.iter().map(|r| r.0).collect::<BTreeSet<_>>().len();
            let sufficient = distinct >= 3;
            if !sufficient {
                note(
                    &mut a.time_checks,
                    format!("{day} · {distinct} independent times, need at least three"),
                );
                continue;
            }
            supported = true;
            if zone.is_none() {
                let from = rows[0].0;
                let to = rows.last().unwrap().0;
                a.windows.push(Window {
                    from,
                    to,
                    seconds: rows[0].1,
                });
                note(
                    &mut a.time_checks,
                    format!(
                        "{from} to {} · {} across {distinct} distinct times",
                        to.time(),
                        label(rows[0].1)
                    ),
                );
            }
            for (local, offset, key, reference) in rows {
                if matches < 6 {
                    note(&mut a.time_checks, reference);
                }
                matches += 1;
                // Never supply a missing year to other records, even on the same day.
                let t = local
                    .checked_sub_signed(Duration::seconds(offset.into()))
                    .map(|t| t.and_utc());
                if let Some(t) = crate::time::forensic(t) {
                    a.anchors.insert(key, t);
                }
            }
        }
        a.matches = matches;
        if conflict || self.limited || self.incomplete {
            a.time_status = if conflict { "Conflicting" } else { "Unknown" }.into();
            a.windows.clear();
            a.anchors.clear();
            note(&mut a.time_checks, "Local times left unchanged".into());
        } else if zone.is_some() {
            a.time_status = if supported || explicit_matches >= 2 {
                "Confirmed"
            } else {
                "Inferred"
            }
            .into();
            a.timezone = self.zone.or_else(|| Some("Collected localtime".into()));
            a.tzif = self.tzif;
        } else if !a.windows.is_empty() {
            let offsets = a.windows.iter().map(|w| w.seconds).collect::<BTreeSet<_>>();
            a.timezone = Some(if offsets.len() == 1 {
                label(a.windows[0].seconds)
            } else {
                "Date-specific offsets".to_string()
            });
            a.time_status = "Inferred".into();
        } else {
            note(
                &mut a.time_checks,
                "No reliable local timezone or matching dated series".into(),
            );
        }
    }
}
