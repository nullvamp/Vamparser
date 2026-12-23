//! Offline network history and removable media. Keep inventory, dated observations
//! and cumulative counters separate. Never follow a recorded mount or device path.
use super::{clean, collection, name, number, plist, text, web::cocoa};
use crate::{browser, output::staged_output, time::forensic};
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use plist::{Dictionary, Value};
use regex::Regex;
use rusqlite::{params, Connection};
use serde_json::Value as Json;
use std::{fs::File, path::Path, sync::LazyLock, time::SystemTime};

#[derive(Clone, Default)]
struct Record {
    stamp: Option<String>,
    raw: Option<String>,
    ssid: Option<String>,
    ssid_hex: Option<String>,
    bssid: Option<String>,
    security: Option<String>,
    interface: Option<String>,
    hardware: Option<String>,
    ip: Option<String>,
    router: Option<String>,
    gateway_mac: Option<String>,
    seconds: Option<i64>,
    program: Option<String>,
    first: Option<String>,
    since: Option<String>,
    inbound: Option<i64>,
    outbound: Option<i64>,
    transport: Option<String>,
    label: Option<String>,
    disk: Option<String>,
    mount: Option<String>,
    uuid: Option<String>,
    fs: Option<String>,
    serial: Option<String>,
    vendor: Option<String>,
    product: Option<String>,
    boot: Option<String>,
    activity: Option<i64>,
}
fn schema(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE macos_network(
        scope TEXT,source_path TEXT,source_locator TEXT,kind TEXT,summary TEXT,
        time_utc TEXT,original_time TEXT,ssid TEXT,ssid_hex TEXT,bssid TEXT,security TEXT,
        interface TEXT,hardware_address TEXT,ip TEXT,router TEXT,router_hardware TEXT,lease_seconds INTEGER,
        program TEXT,first_utc TEXT,counters_since_utc TEXT,bytes_in INTEGER,bytes_out INTEGER,transport TEXT,
        label TEXT,disk TEXT,mount_path TEXT,volume_uuid TEXT,filesystem TEXT,serial TEXT,vendor_id TEXT,product_id TEXT,
        boot_uuid TEXT,activity_row INTEGER UNIQUE);")?;
    Ok(())
}
struct Source<'a> {
    db: &'a Connection,
    scope: String,
    path: String,
}
impl Source<'_> {
    fn emit(&self, loc: &str, kind: &str, title: &str, r: &Record) -> Result<()> {
        let mut summary = title.to_owned();
        for part in [
            &r.ssid,
            &r.bssid,
            &r.security,
            &r.interface,
            &r.ip,
            &r.program,
            &r.transport,
            &r.label,
            &r.disk,
            &r.mount,
            &r.serial,
        ]
        .into_iter()
        .flatten()
        {
            summary.push_str(" | ");
            summary.push_str(part);
        }
        if let Some(n) = r.outbound {
            summary.push_str(&format!(" | {n} bytes out"));
        }
        self.db
            .prepare_cached(
                "INSERT INTO macos_network VALUES(
      ?,?,?,?,?, ?,?,?,?,?,?, ?,?,?,?,?,?, ?,?,?,?,?,?, ?,?,?,?,?,?,?,?, ?,?)",
            )?
            .execute(params![
                self.scope,
                self.path,
                loc,
                format!("macos_net_{kind}"),
                summary,
                r.stamp,
                r.raw,
                r.ssid,
                r.ssid_hex,
                r.bssid,
                r.security,
                r.interface,
                r.hardware,
                r.ip,
                r.router,
                r.gateway_mac,
                r.seconds,
                r.program,
                r.first,
                r.since,
                r.inbound,
                r.outbound,
                r.transport,
                r.label,
                r.disk,
                r.mount,
                r.uuid,
                r.fs,
                r.serial,
                r.vendor,
                r.product,
                r.boot,
                r.activity
            ])?;
        Ok(())
    }
}
impl Record {
    fn date(&mut self, d: &Dictionary, key: &str) {
        let t = d
            .get(key)
            .and_then(Value::as_date)
            .map(|v| DateTime::<Utc>::from(SystemTime::from(v)));
        self.stamp = forensic(t);
        self.raw = t.map(|dt| dt.to_rfc3339());
    }
    fn network(d: &Dictionary) -> Self {
        let bytes = match d.get("SSID").or_else(|| d.get("SSIDString")) {
            Some(Value::Data(b)) => b.as_slice(),
            Some(Value::String(s)) => s.as_bytes(),
            _ => &[],
        };
        if bytes.is_empty() || bytes.len() > 32 {
            return Self::default();
        }
        let hex = bytes.iter().map(|v| format!("{v:02x}")).collect::<String>();
        let ssid = std::str::from_utf8(bytes)
            .ok()
            .filter(|s| !s.chars().any(char::is_control))
            .map(str::to_owned)
            .unwrap_or_else(|| format!("0x{hex}"));
        Self {
            ssid: Some(ssid),
            ssid_hex: Some(hex),
            ..Self::default()
        }
    }
}
fn mac(d: &Dictionary, key: &str) -> Option<String> {
    match d.get(key)? {
        Value::Data(b) if b.len() == 6 => Some(
            b.iter()
                .map(|v| format!("{v:02x}"))
                .collect::<Vec<_>>()
                .join(":"),
        ),
        Value::String(s) => clean(s),
        _ => None,
    }
}
fn items<'a>(d: &'a Dictionary, k: &str) -> impl Iterator<Item = (usize, &'a Dictionary)> {
    d.get(k)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(|(i, v)| Some((i, v.as_dictionary()?)))
}
fn wifi(s: &Source, d: &Dictionary, legacy: bool) -> Result<()> {
    let networks = if legacy {
        d.get("KnownNetworks")
            .and_then(Value::as_dictionary)
            .context("Missing KnownNetworks")?
    } else {
        d
    };
    for (key, v) in networks {
        let Some(info) = v.as_dictionary() else {
            continue;
        };
        let mut base = Record::network(info);
        if base.ssid.is_none() {
            continue;
        }
        base.security = match info.get("SupportedSecurityTypes") {
            Some(Value::Array(a)) if !a.is_empty() && a.len() <= 32 => a
                .iter()
                .map(|v| clean(v.as_string()?))
                .collect::<Option<Vec<_>>>()
                .map(|v| v.join(", ")),
            None => text(info, "SecurityType"),
            Some(Value::String(v)) => clean(v),
            _ => None,
        };
        ensure!(
            base.security.as_ref().is_none_or(|v| v.len() <= 1024),
            "Oversize security type"
        );
        // A malformed dictionary key must not be repeated unboundedly across access points.
        ensure!(key.len() <= 1024, "Oversize Wi-Fi identifier");
        let loc = if legacy {
            format!("KnownNetworks/{key}")
        } else {
            key.to_owned()
        };
        base.date(info, "AddedAt");
        s.emit(&loc, "saved", "Saved Wi-Fi network", &base)?;
        for (field, kind, title) in [
            ("JoinedByUserAt", "join", "User Wi-Fi join recorded"),
            ("JoinedBySystemAt", "join", "System Wi-Fi join recorded"),
            ("LastConnected", "join", "Last Wi-Fi connection recorded"),
            ("LastDiscoveredAt", "discovery", "Wi-Fi network discovered"),
        ] {
            let mut r = base.clone();
            r.date(info, field);
            if r.stamp.is_some() {
                s.emit(&format!("{loc}/{field}"), kind, title, &r)?;
            }
        }
        for (list, field) in [
            ("BSSList", "LastAssociatedAt"),
            ("BSSIDHistory", "Timestamp"),
        ] {
            for (i, ap) in items(info, list) {
                let mut r = base.clone();
                r.bssid = mac(ap, "BSSID");
                r.date(ap, field);
                if r.bssid.is_some() {
                    s.emit(
                        &format!("{loc}/{list}[{i}]"),
                        "ap",
                        "Wi-Fi access point history",
                        &r,
                    )?;
                }
            }
        }
    }
    Ok(())
}
fn lease(s: &Source, d: &Dictionary, file: &str) -> Result<()> {
    let mut r = Record::network(d);
    let stem = file.strip_suffix(".plist").unwrap_or(file);
    if let Some((iface, addr)) = stem.split_once(',') {
        r.interface = clean(iface.strip_suffix("-1").unwrap_or(iface));
        // HFS colons in extracted filenames are often replaced on Windows.
        let parts = addr.split([':', '_', '-']).collect::<Vec<_>>();
        if parts.len() == 6
            && parts
                .iter()
                .all(|v| matches!(v.len(), 1 | 2) && v.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            r.hardware = Some(
                parts
                    .iter()
                    .map(|v| format!("{v:0>2}"))
                    .collect::<Vec<_>>()
                    .join(":")
                    .to_ascii_lowercase(),
            );
        }
    }
    r.date(d, "LeaseStartDate");
    r.ip = text(d, "IPAddress").filter(|s| {
        s.parse::<std::net::IpAddr>()
            .is_ok_and(|a| !a.is_unspecified())
    });
    r.router = text(d, "RouterIPAddress");
    r.gateway_mac = mac(d, "RouterHardwareAddress");
    r.seconds = number(d, "LeaseLength").filter(|v| *v >= 0);
    ensure!(r.ip.is_some() || r.stamp.is_some(), "No lease data");
    s.emit("LeaseStartDate", "lease", "DHCP lease", &r)
}

// Only project known columns. Some releases omit entire counter families.
fn usage(s: &Source, path: &Path) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let db = browser::snapshot(path, tmp.path())?;
    let mut recognized = false;
    for (parent, name, child, fk) in [
        ("zprocess", "zprocname", "zliveusage", "zhasprocess"),
        (
            "znetworkattachment",
            "zidentifier",
            "zliverouteperf",
            "zhasnetworkattachment",
        ),
    ] {
        let table = |t: &str| {
            db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_list WHERE schema='main' AND type='table' AND lower(name)=?)",[t],|r|r.get::<_,bool>(0))
        };
        if !table(parent)? {
            continue;
        }
        let p = browser::columns(&db, parent)?;
        if !p.contains("z_pk") || !p.contains(name) {
            continue;
        }
        recognized = true;
        let c = browser::columns(&db, child)?;
        let join = table(child)? && c.contains(fk);
        let mut fields = vec!["p.z_pk".to_string(), format!("p.{name}")];
        for k in ["zfirsttimestamp", "ztimestamp"] {
            fields.push(if p.contains(k) {
                format!("p.{k}")
            } else {
                "NULL".into()
            });
        }
        for k in [
            "z_pk",
            "ztimestamp",
            "zwifiin",
            "zwifiout",
            "zwiredin",
            "zwiredout",
            "zwwanin",
            "zwwanout",
            "zbytesin",
            "zbytesout",
        ] {
            fields.push(if join && c.contains(k) {
                format!("u.{k}")
            } else {
                "NULL".into()
            });
        }
        let mut sql = format!("SELECT {} FROM {parent} p", fields.join(","));
        if join {
            sql.push_str(&format!(" LEFT JOIN {child} u ON u.{fk}=p.z_pk"));
        }
        let mut q = db.prepare(&sql)?;
        let mut rows = q.query([])?;
        while let Some(row) = rows.next()? {
            let mut loc = format!("{parent}/{}", row.get::<_, i64>(0)?);
            if let Some(id) = row.get::<_, Option<i64>>(4)? {
                loc.push_str(&format!("/{child}/{id}"));
            }
            let value = row.get::<_, Option<String>>(1)?.as_deref().and_then(clean);
            let t = row.get::<_, Option<f64>>(3)?;
            let mut r = Record {
                first: cocoa(row.get(2)?),
                stamp: cocoa(t),
                raw: t.map(|x| x.to_string()),
                since: cocoa(row.get(5)?),
                ..Record::default()
            };
            let bytes = |i: usize| {
                row.get::<_, Option<i64>>(i)
                    .ok()
                    .flatten()
                    .filter(|v| *v >= 0)
            };
            if parent == "zprocess" {
                r.program = value;
                let mut seen = false;
                for (i, medium) in [(6, "Wi-Fi"), (8, "Wired"), (10, "Cellular")] {
                    r.inbound = bytes(i);
                    r.outbound = bytes(i + 1);
                    if r.inbound.unwrap_or(0) > 0 || r.outbound.unwrap_or(0) > 0 {
                        r.transport = Some(medium.into());
                        s.emit(
                            &format!("{loc}/{medium}"),
                            "usage",
                            "Process network counters",
                            &r,
                        )?;
                        seen = true;
                    }
                }
                if !seen {
                    r.inbound = None;
                    r.outbound = None;
                    s.emit(&loc, "process", "Process in network history", &r)?;
                }
            } else {
                r.label = value;
                r.inbound = bytes(12);
                r.outbound = bytes(13);
                s.emit(&loc, "attachment", "Network attachment history", &r)?;
            }
        }
    }
    ensure!(recognized, "Unrecognized netusage schema");
    Ok(())
}
fn field(v: &Json, key: &str) -> Option<String> {
    clean(v.get(key)?.as_str()?)
}
fn list<'a>(v: &'a Json, k: &str) -> impl Iterator<Item = (usize, &'a Json)> {
    v.get(k)
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .enumerate()
}
fn volume(s: &Source, v: &Json, loc: &str, mut r: Record) -> Result<()> {
    r.label = field(v, "_name");
    r.disk = field(v, "bsd_name");
    r.mount = field(v, "mount_point").filter(|v| v.starts_with('/'));
    r.uuid = field(v, "volume_uuid").and_then(|v| super::uuid(&v));
    r.fs = field(v, "file_system");
    if r.disk.is_some() || r.mount.is_some() || r.uuid.is_some() {
        s.emit(loc, "volume", "Volume in storage inventory", &r)?;
    }
    Ok(())
}
fn usb(s: &Source, v: &Json, loc: &str, depth: usize) -> Result<()> {
    ensure!(depth < 24, "USB hierarchy too deep");
    let r = Record {
        transport: Some("USB".into()),
        label: field(v, "_name"),
        serial: field(v, "serial_num"),
        vendor: field(v, "vendor_id"),
        product: field(v, "product_id"),
        ..Record::default()
    };
    if r.serial.is_some() || r.product.is_some() || r.vendor.is_some() {
        s.emit(loc, "usb", "Device in USB inventory", &r)?;
    }
    for (i, media) in list(v, "Media") {
        for (j, vol) in list(media, "volumes") {
            volume(s, vol, &format!("{loc}/Media[{i}]/volumes[{j}]"), r.clone())?;
        }
    }
    for (i, child) in list(v, "_items") {
        usb(s, child, &format!("{loc}/_items[{i}]"), depth + 1)?;
    }
    Ok(())
}
fn inventory(s: &Source, path: &Path) -> Result<()> {
    let doc: Json = serde_json::from_slice(&browser::context::sized(path, 64 * 1024 * 1024)?)?;
    ensure!(
        ["SPUSBDataType", "SPUSBHostDataType", "SPStorageDataType"]
            .iter()
            .any(|k| doc[*k].is_array()),
        "Expected System Profiler JSON"
    );
    for group in ["SPUSBDataType", "SPUSBHostDataType"] {
        for (i, node) in list(&doc, group) {
            usb(s, node, &format!("{group}[{i}]"), 0)?;
        }
    }
    for (i, node) in list(&doc, "SPStorageDataType") {
        let p = &node["physical_drive"];
        let r = Record {
            transport: field(p, "protocol"),
            serial: field(p, "serial_num"),
            ..Record::default()
        };
        volume(s, node, &format!("SPStorageDataType[{i}]"), r)?;
    }
    Ok(())
}
pub fn parse(input: &Path, out: &Path) -> Result<usize> {
    ensure!(
        input.symlink_metadata()?.is_file(),
        "Expected an extracted regular file"
    );
    let path = input.canonicalize()?;
    let file = name(&path)?;
    let suffix = match file {
        "netusage.sqlite" if path.ends_with("var/networkd/db/netusage.sqlite") => {
            "var/networkd/db/netusage.sqlite".into()
        }
        "netusage.sqlite" => "var/networkd/netusage.sqlite".into(),
        "com.apple.wifi.known-networks.plist" => format!("Library/Preferences/{file}"),
        "NetworkInterfaces.plist" | "com.apple.airport.preferences.plist" => {
            format!("Library/Preferences/SystemConfiguration/{file}")
        }
        _ if file.to_ascii_lowercase().ends_with(".json") => String::new(),
        _ => format!("var/db/dhcpclient/leases/{file}"),
    };
    staged_output(out, |db| {
        schema(db)?;
        let s = Source {
            db,
            scope: collection(&path, &suffix)?,
            path: collection(&path, "")?,
        };
        if file == "netusage.sqlite" {
            usage(&s, &path)?;
        } else if suffix.is_empty() {
            inventory(&s, &path)?;
        } else {
            let d = plist(File::open(&path)?)?;
            match file {
                "com.apple.wifi.known-networks.plist" => wifi(&s, &d, false)?,
                "com.apple.airport.preferences.plist" => wifi(&s, &d, true)?,
                "NetworkInterfaces.plist" => {
                    for (i, iface) in items(&d, "Interfaces") {
                        let r = Record {
                            interface: text(iface, "BSD Name"),
                            hardware: mac(iface, "IOMACAddress"),
                            label: text(iface, "IOInterfaceNamePrefix"),
                            ..Record::default()
                        };
                        if r.interface.is_some() {
                            s.emit(
                                &format!("Interfaces[{i}]"),
                                "interface",
                                "Network interface",
                                &r,
                            )?;
                        }
                    }
                }
                _ => lease(&s, &d, file)?,
            }
        }
        Ok(db.query_row("SELECT count(*) FROM macos_network", [], |r| r.get(0))?)
    })
}

// Detail rows reference existing timeline records. A disk identifier is local to
// a boot and can be reused. A successful mount alone says nothing about USB.
pub(super) fn activity(db: &Connection, fslog: bool) -> Result<()> {
    schema(db)?;
    static MSC: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"USBMSC Identifier \(non-unique\):\s*(?:(\S+)\s+)?(0x[0-9A-Fa-f]{1,4})\s+(0x[0-9A-Fa-f]{1,4})\s+0x[0-9A-Fa-f]{1,4}\b").unwrap()
    });
    static DISK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(un)?mounted disk, id = /dev/(disk[0-9]+(?:s[0-9]+)*), success\.?$").unwrap()
    });
    let filter = if fslog {
        "(actions LIKE '%Mounted%' AND path IS NOT NULL)"
    } else {
        "(message LIKE '%USBMSC Identifier%' OR message LIKE '%mounted disk,%')"
    };
    let mut stmt=db.prepare(&format!("SELECT rowid,scope,source_path,source_locator,time_utc,original_time,boot_uuid,process,message,path,actions FROM macos_activity WHERE {filter}"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let s = Source {
            db,
            scope: row.get(1)?,
            path: row.get(2)?,
        };
        let loc: String = row.get(3)?;
        let mut r = Record {
            activity: Some(row.get(0)?),
            stamp: row.get(4)?,
            raw: row.get(5)?,
            boot: row
                .get::<_, Option<String>>(6)?
                .as_deref()
                .and_then(super::uuid)
                .filter(|v| v != "00000000-0000-0000-0000-000000000000"),
            ..Record::default()
        };
        if fslog {
            let path: String = row.get(9)?;
            let p = path.trim_start_matches('/');
            let Some(label) = p
                .strip_prefix("System/Volumes/Data/")
                .unwrap_or(p)
                .strip_prefix("Volumes/")
            else {
                continue;
            };
            let label = label.trim_end_matches('/');
            if label.is_empty() || label.contains('/') {
                continue;
            }
            r.mount = Some(format!("/Volumes/{label}"));
            let actions: String = row.get(10)?;
            let flags = |flag: &str| actions.split(", ").any(|v| v == flag);
            match (flags("Mounted"), flags("Unmounted")) {
                (true, false) => s.emit(&loc, "fs_mount", "Volume mount in FS events", &r)?,
                (false, true) => s.emit(&loc, "fs_unmount", "Volume unmount in FS events", &r)?,
                _ => {}
            }
        } else {
            let process: String = row.get::<_, Option<String>>(7)?.unwrap_or_default();
            let msg: String = row.get(8)?;
            match process.rsplit('/').next().unwrap_or_default() {
                "kernel" | "kernel_task" => {
                    if let Some(c) = MSC.captures(&msg) {
                        r.transport = Some("USB".into());
                        r.serial = c
                            .get(1)
                            .and_then(|v| clean(v.as_str()))
                            .filter(|x| !x.starts_with('<'));
                        r.vendor = Some(c[2].to_owned());
                        r.product = Some(c[3].to_owned());
                        s.emit(
                            &loc,
                            "mass_storage",
                            "USB mass storage detected by kernel",
                            &r,
                        )?;
                    }
                }
                "diskarbitrationd" => {
                    if let Some(c) = DISK.captures(msg.trim()) {
                        r.disk = Some(c[2].into());
                        if c.get(1).is_some() {
                            s.emit(&loc, "unmount", "Disk unmounted", &r)?;
                        } else {
                            s.emit(&loc, "mount", "Disk mounted", &r)?;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}
