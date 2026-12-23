use super::*;

#[derive(Default)]
pub(super) struct Addresses {
    pub incomplete: bool,
    known: BTreeMap<String, (String, String)>,
    endpoints: BTreeMap<(String, String), String>,
    signals: BTreeMap<String, BTreeSet<&'static str>>,
    notes: Vec<String>,
    limited: bool,
}
impl Addresses {
    pub(super) fn vote(&mut self, source: &str, order: &'static str, reason: String) {
        self.signals
            .entry(source.to_string())
            .or_default()
            .insert(order);
        note(&mut self.notes, format!("{reason} · {order}-endian"))
    }
    pub fn elf(&mut self, p: &Path, name: &str) -> Result<()> {
        let mut header = [0; 64];
        File::open(p)?.read_exact(&mut header)?;
        if header.starts_with(b"\x7fELF") && matches!(header[4], 1 | 2) && header[6] == 1 {
            let (order, kind) = match header[5] {
                1 => ("little", u16::from_le_bytes([header[16], header[17]])),
                2 => ("big", u16::from_be_bytes([header[16], header[17]])),
                _ => return Ok(()),
            };
            if matches!(kind, 2 | 3) && header[18..20] != [0, 0] {
                self.vote(
                    "native executables",
                    order,
                    format!("{name} · ELF data encoding"),
                )
            }
        }
        Ok(())
    }
    fn known(&mut self, ip: &str, source: &str, at: String) {
        if self.known.len() >= 16_384 && !self.known.contains_key(ip) {
            self.limited = true;
            return;
        }
        if let Ok(addr) = ip.parse::<IpAddr>() {
            if !addr.is_unspecified() && !addr.is_multicast() {
                let key = addr.to_string();
                if source == "interface" || !self.known.contains_key(&key) {
                    self.known.insert(key, (source.into(), at));
                }
            }
        }
    }
    pub fn packet(&mut self, r: &network::Record, name: &str, line: u64) {
        for addr in [r.src.as_deref(), r.dst.as_deref()].into_iter().flatten() {
            self.known(addr, "firewall", format!("{name} line {line}"))
        }
    }
    pub fn collect(&mut self, p: &Path, name: &str, lower: &str) -> Result<()> {
        let mut previous = String::new();
        read_lines(p, |line, s| {
            let at = format!("{name} line {line}");
            match lower {
                "proc/cpuinfo" => {
                    if let Some((key, value)) = s.split_once(':') {
                        let v = value.trim().to_ascii_lowercase();
                        let k = key.trim().to_ascii_lowercase();
                        let order = match k.as_str() {
                            "byte order" | "endianness" | "endian" if v.starts_with("little") => {
                                Some("little")
                            }
                            "byte order" | "endianness" | "endian" if v.starts_with("big") => {
                                Some("big")
                            }
                            "vendor_id"
                                if matches!(v.as_str(), "genuineintel" | "authenticamd") =>
                            {
                                Some("little")
                            }
                            "vendor_id" if v == "ibm/s390" => Some("big"),
                            _ => None,
                        };
                        if let Some(order) = order {
                            self.vote("cpu", order, format!("{at} · CPU {k}"))
                        }
                    }
                }
                "etc/hosts" => {
                    if let Some(addr) = s.split_whitespace().next() {
                        self.known(addr, "hosts", at)
                    }
                }
                "etc/resolv.conf" => {
                    if let Some(addr) = s
                        .strip_prefix("nameserver")
                        .and_then(|s| s.split_whitespace().next())
                    {
                        self.known(addr, "DNS", at)
                    }
                }
                "proc/net/fib_trie" => {
                    if s.starts_with("/32 host LOCAL") {
                        self.known(&previous, "interface", at)
                    }
                    previous = s.split_whitespace().last().unwrap_or_default().to_owned();
                }
                "proc/net/if_inet6" => {
                    if let Some(raw) = s.split_whitespace().next().filter(|s| s.len() == 32) {
                        if let Some((ip, _)) = network::endpoint(&format!("{raw}:0000"), true, true)
                        {
                            self.known(&ip, "interface", at)
                        }
                    }
                }
                _ => {
                    let mut fields = s.split_whitespace();
                    if !fields.next().is_some_and(|f| f.ends_with(':')) {
                        return Ok(true);
                    }
                    for raw in fields.take(2) {
                        let v6 = lower.ends_with('6');
                        if let (Some((le, _)), Some((be, _))) = (
                            network::endpoint(raw, v6, false),
                            network::endpoint(raw, v6, true),
                        ) {
                            if le != be {
                                if self.endpoints.len() >= 16_384 {
                                    self.limited = true;
                                    return Ok(true);
                                }
                                self.endpoints.entry((le, be)).or_insert_with(|| at.clone());
                            }
                        }
                    }
                }
            }
            Ok(true)
        })?;
        Ok(())
    }
    pub fn finish(mut self, a: &mut Assessment) {
        let mut weak = BTreeMap::<&str, BTreeSet<String>>::new();
        for ((le, be), at) in std::mem::take(&mut self.endpoints) {
            for (ip, order) in [(&le, "little"), (&be, "big")] {
                if matches!(ip.as_str(), "127.0.0.1" | "::1") {
                    self.vote("loopback", order, format!("{at} · possible loopback {ip}"));
                } else if let Some((source, file)) = self.known.get(ip).cloned() {
                    if source != "interface" {
                        weak.entry(order).or_default().insert(ip.to_owned());
                    }
                    self.vote(&source, order, format!("{at} · {ip} also in {file}"));
                }
            }
        }
        let orders = self
            .signals
            .values()
            .flatten()
            .copied()
            .collect::<BTreeSet<_>>();
        let reliable = self.signals.keys().any(|k| {
            matches!(
                k.as_str(),
                "cpu" | "native executables" | "interface" | "login records"
            )
        });
        let mixed = a.mixed_hosts;
        a.order_status = if orders.len() > 1 || mixed {
            self.notes.push(
                "The sources disagree. Addresses that depend on byte order stay unresolved.".into(),
            );
            "Conflicting"
        } else if self.incomplete || self.limited || orders.is_empty() {
            "Unknown"
        } else if reliable && self.signals.len() >= 2 {
            "Confirmed"
        } else if reliable || self.signals.len() >= 2 || weak.values().any(|s| s.len() >= 2) {
            "Inferred"
        } else {
            "Unknown"
        }
        .into();
        if self.limited {
            note(
                &mut a.warnings,
                "Address comparison reached its sample limit.".into(),
            );
        }
        if applied(&a.order_status) {
            a.byte_order = orders.first().map(|s| s.to_string());
        } else if a.order_status == "Unknown" {
            self.notes.push("No reliable byte order. Only addresses identical in both interpretations are resolved.".into())
        }
        a.order_checks = self.notes;
    }
}
