//! Derived records retain the original key, value and file. The key's last
//! write is never substituted for a user's interaction time.
use crate::time;
use anyhow::Result;
use regf::{hive::RegistryKey, RegistryHive};
use rusqlite::{params, Transaction};
use std::{collections::HashMap, path::Path};

const EXPLORER: &str = r"software\microsoft\windows\currentversion\explorer\";
const RDP: &str = r"software\microsoft\terminal server client\";
pub(super) const DEVICE_DATES: &str = "{83da6326-97a6-4088-9453-a1923f573b29}";

pub(super) fn schema(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS registry_history(
        hive TEXT,key_path TEXT,value_name TEXT,artifact TEXT,profile TEXT,target TEXT,
        application TEXT,username_hint TEXT,mru_rank INTEGER,key_written_utc TEXT,
        source_path TEXT,data_sha256 TEXT,node_slot INTEGER,decode_status TEXT,
        PRIMARY KEY(hive,key_path,value_name));
        CREATE TABLE IF NOT EXISTS registry_services(
        hive TEXT,key_path TEXT,service_name TEXT,display_name TEXT,service_type INTEGER,
        start_code INTEGER,start_mode TEXT,account TEXT,image_path TEXT,binary_path TEXT,
        filename TEXT,service_dll TEXT,current_set INTEGER,key_written_utc TEXT,source_path TEXT,
        PRIMARY KEY(hive,key_path));
        CREATE TABLE IF NOT EXISTS registry_usb(
        hive TEXT,key_path TEXT,bus TEXT,device_id TEXT,instance_id TEXT,device_name TEXT,
        manufacturer TEXT,container_id TEXT,service TEXT,property TEXT,observed_utc TEXT,
        raw_filetime TEXT,current_set INTEGER,key_written_utc TEXT,source_path TEXT,
        PRIMARY KEY(hive,key_path,property));
        CREATE TABLE IF NOT EXISTS registry_networks(
        hive TEXT,key_path TEXT,source_path TEXT,profile_guid TEXT,profile_name TEXT,
        description TEXT,category INTEGER,created_local TEXT,last_connected_local TEXT,
        key_written_utc TEXT,PRIMARY KEY(hive,key_path));
        CREATE TABLE IF NOT EXISTS registry_signatures(
        hive TEXT,key_path TEXT,source_path TEXT,profile_guid TEXT,management TEXT,
        dns_suffix TEXT,gateway_mac TEXT,first_network TEXT,key_written_utc TEXT,
        PRIMARY KEY(hive,key_path));",
    )?;
    Ok(())
}

pub(super) fn selected(hive: &RegistryHive) -> Option<u32> {
    hive.open_key("Select")
        .ok()?
        .value("Current")
        .ok()?
        .dword_data()
        .ok()
        .filter(|v| (1..=999).contains(v))
}

pub(super) struct Context<'a> {
    pub(super) image: &'a [u8],
    path: String,
    profile: Option<String>,
    current: Option<u32>,
    bags: HashMap<String, String>,
}
fn wide_prefix(b: &[u8]) -> Option<(String, &[u8])> {
    let end = b.as_chunks::<2>().0.iter().position(|x| *x == [0, 0])? * 2;
    let text = String::from_utf16(
        &b[..end]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect::<Vec<_>>(),
    )
    .ok()?;
    Some((text, &b[end + 2..]))
}
fn pidl(bytes: &[u8]) -> Option<(String, bool)> {
    if bytes.is_empty() || bytes.len() > 65536 {
        return None;
    }
    let items = shellitem::parse_idlist(bytes);
    if items.is_empty() || items.len() > 256 {
        return None;
    }
    let consumed: usize = items.iter().map(|i| i.raw.len()).sum();
    let mut partial = !matches!(&bytes[consumed..], [] | [0, 0]);
    let mut path = String::new();
    for item in items {
        let label = match item.display_name().filter(|s| !s.is_empty()) {
            Some(x) => x.to_owned(),
            None => {
                partial = true;
                format!("[item 0x{:02X}]", item.class)
            }
        };
        path = join(&path, &label);
    }
    Some((path, partial))
}
fn join(parent: &str, child: &str) -> String {
    if parent.is_empty() || child.starts_with(r"\\") || child.as_bytes().get(1) == Some(&b':') {
        return child.to_owned();
    }
    format!(r"{}\{}", parent.trim_end_matches('\\'), child)
}
fn order(b: &[u8]) -> HashMap<u32, usize> {
    let mut ranks = HashMap::new();
    if !b.len().is_multiple_of(4) || b.len() > 1024 * 1024 {
        return ranks;
    }
    for (i, p) in b.as_chunks::<4>().0.iter().enumerate() {
        let id = u32::from_le_bytes(*p);
        if id == u32::MAX {
            return ranks;
        }
        if ranks.insert(id, i + 1).is_some() {
            return HashMap::new();
        }
    }
    HashMap::new()
}
fn control_path(lower: &str) -> Option<(u32, &str)> {
    let (set, path) = lower.split_once('\\')?;
    let id = set.strip_prefix("controlset")?;
    if id.len() != 3 {
        return None;
    }
    Some((id.parse().ok()?, path))
}
fn service_binary(image: &str) -> Option<&str> {
    let s = image.trim();
    if let Some(rest) = s.strip_prefix('"') {
        return Some(rest.split_once('"')?.0);
    }
    let lower = s.to_ascii_lowercase();
    let end = [".exe", ".sys", ".com"]
        .iter()
        .filter_map(|ext| {
            lower
                .match_indices(ext)
                .find(|(i, _)| {
                    s.get(i + 4..).is_some_and(|rest| {
                        rest.is_empty() || rest.starts_with(char::is_whitespace)
                    })
                })
                .map(|(i, _)| i + 4)
        })
        .min()?;
    Some(&s[..end])
}
fn text(key: &RegistryKey<'_>, name: &str) -> Option<String> {
    key.value(name)
        .ok()?
        .string_data()
        .ok()
        .filter(|v| !v.is_empty())
}
fn number(key: &RegistryKey<'_>, name: &str) -> Option<u32> {
    key.value(name).ok()?.dword_data().ok()
}
// NetworkList stores a local SYSTEMTIME. The host's historical UTC offset
// cannot be inferred from a copied SOFTWARE hive.
fn local_time(key: &RegistryKey<'_>, name: &str) -> Option<String> {
    let raw = key.value(name).ok()?.raw_data().ok()?;
    let bytes: &[u8; 16] = raw.as_slice().try_into().ok()?;
    let [year, month, _, day, hour, minute, second, ms] = bytes
        .as_chunks::<2>()
        .0
        .try_into()
        .map(|v: [[u8; 2]; 8]| v.map(u16::from_le_bytes))
        .ok()?;
    if !(1601..=9999).contains(&year) || ms > 999 {
        return None;
    }
    let date = chrono::NaiveDate::from_ymd_opt(year.into(), month.into(), day.into())?;
    Some(
        date.and_hms_milli_opt(hour.into(), minute.into(), second.into(), ms.into())?
            .format("%Y-%m-%d %H:%M:%S%.3f")
            .to_string(),
    )
}
fn profile(input: &Path) -> Option<String> {
    let components: Vec<_> = input.iter().collect();
    let i = components.len().checked_sub(3)?;
    if components[i].eq_ignore_ascii_case("Users")
        && components[i + 2].eq_ignore_ascii_case("ntuser.dat")
    {
        return Some(components[i + 1].to_string_lossy().into_owned());
    }
    crate::windows::profile(input)
}

impl<'a> Context<'a> {
    pub(super) fn new(input: &Path, hive: &RegistryHive, image: &'a [u8]) -> Self {
        Self {
            image,
            path: input.to_string_lossy().into_owned(),
            profile: profile(input),
            current: selected(hive),
            bags: HashMap::new(),
        }
    }
    pub(super) fn key(
        &mut self,
        key: &RegistryKey<'_>,
        hive: &str,
        path: &str,
        tx: &Transaction<'_>,
    ) -> Result<()> {
        let Some((_, sub)) = path.split_once('\\') else {
            return Ok(());
        };
        let lower = sub.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix(r"microsoft\windows nt\currentversion\networklist\")
        {
            let parts = rest.split('\\').collect::<Vec<_>>();
            match parts.as_slice() {
                ["profiles", id] if !id.is_empty() => {
                    tx.execute(
                        "INSERT OR REPLACE INTO registry_networks VALUES(?,?,?,?,?,?,?,?,?,?)",
                        params![
                            hive,
                            path,
                            self.path,
                            path.rsplit('\\').next(),
                            text(key, "ProfileName"),
                            text(key, "Description"),
                            number(key, "Category"),
                            local_time(key, "DateCreated"),
                            local_time(key, "DateLastConnected"),
                            time::forensic(key.last_written())
                        ],
                    )?;
                }
                ["signatures", scope @ ("managed" | "unmanaged"), id] if !id.is_empty() => {
                    let gateway = key
                        .value("DefaultGatewayMac")
                        .ok()
                        .and_then(|v| v.raw_data().ok())
                        .filter(|b| b.len() == 6)
                        .map(|b| {
                            b.iter()
                                .map(|v| format!("{v:02X}"))
                                .collect::<Vec<_>>()
                                .join(":")
                        });
                    tx.execute(
                        "INSERT OR REPLACE INTO registry_signatures VALUES(?,?,?,?,?,?,?,?,?)",
                        params![
                            hive,
                            path,
                            self.path,
                            text(key, "ProfileGuid"),
                            scope,
                            text(key, "DnsSuffix"),
                            gateway,
                            text(key, "FirstNetwork"),
                            time::forensic(key.last_written())
                        ],
                    )?;
                }
                _ => {}
            }
            return Ok(());
        }
        let Some((set, part)) = control_path(&lower) else {
            return self.history(key, hive, path, &lower, tx);
        };
        let active = self.current.map(|n| n == set);
        let original = sub.split_once('\\').unwrap().1;
        if let Some(name) = part
            .strip_prefix(r"services\")
            .filter(|s| !s.is_empty() && !s.contains('\\'))
        {
            let service = &original[original.len() - name.len()..];
            let image = text(key, "ImagePath");
            let kind = number(key, "Type");
            let start = number(key, "Start");
            let dll = key
                .open_subkey("Parameters")
                .ok()
                .and_then(|p| text(&p, "ServiceDll"));
            if image.is_none() && dll.is_none() && kind.is_none() {
                return Ok(());
            }
            let mode = start.map(|n| match n {
                0 => "Boot",
                1 => "System",
                2 => "Automatic",
                3 => "Manual",
                4 => "Disabled",
                _ => "Unknown",
            });
            let binary = image.as_deref().and_then(service_binary);
            let filename = binary.and_then(|x| x.rsplit(['\\', '/']).next());
            tx.execute(
                "INSERT OR REPLACE INTO registry_services VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                params![
                    hive,
                    path,
                    service,
                    text(key, "DisplayName"),
                    kind,
                    start,
                    mode,
                    text(key, "ObjectName"),
                    image,
                    binary,
                    filename,
                    dll,
                    active,
                    time::forensic(key.last_written()),
                    self.path
                ],
            )?;
        } else if part.starts_with(r"enum\usb\") || part.starts_with(r"enum\usbstor\") {
            let parts: Vec<_> = original.split('\\').collect();
            let [_, bus, device, instance] = parts.as_slice() else {
                return Ok(());
            };
            let device_name = text(key, "FriendlyName").or_else(|| text(key, "DeviceDesc"));
            let manufacturer = text(key, "Mfg");
            let container = text(key, "ContainerID");
            let service = text(key, "Service");
            let save = |origin: &str,
                        kind: &str,
                        raw: Option<u64>,
                        written: Option<String>|
             -> Result<()> {
                tx.execute(
                    "INSERT OR REPLACE INTO registry_usb VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    params![
                        hive,
                        origin,
                        bus,
                        device,
                        instance,
                        device_name,
                        manufacturer,
                        container,
                        service,
                        kind,
                        time::forensic(raw.and_then(time::filetime)),
                        raw.map(|x| x.to_string()),
                        active,
                        written,
                        self.path
                    ],
                )?;
                Ok(())
            };
            save(
                path,
                "device_instance",
                None,
                time::forensic(key.last_written()),
            )?;
            if let Ok(group) = key
                .open_subkey("Properties")
                .and_then(|k| k.open_subkey(DEVICE_DATES))
            {
                for (id, kind) in [
                    ("0064", "installed"),
                    ("0065", "first_installed"),
                    ("0066", "last_arrival"),
                    ("0067", "last_removal"),
                ] {
                    let Ok(prop) = group.open_subkey(id) else {
                        continue;
                    };
                    let Ok(data) = prop.default_value().and_then(|v| v.raw_data()) else {
                        continue;
                    };
                    let Ok(raw) = <[u8; 8]>::try_from(data.as_slice()) else {
                        continue;
                    };
                    let t = u64::from_le_bytes(raw);
                    if t == 0 || t > i64::MAX as u64 {
                        continue;
                    }
                    save(
                        &format!(r"{path}\Properties\{DEVICE_DATES}\{id}"),
                        kind,
                        Some(t),
                        time::forensic(prop.last_written()),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn history(
        &mut self,
        key: &RegistryKey<'_>,
        hive: &str,
        path: &str,
        lower: &str,
        tx: &Transaction<'_>,
    ) -> Result<()> {
        let base = lower.strip_prefix(EXPLORER).unwrap_or("");
        let rdp = lower.strip_prefix(RDP).unwrap_or("");
        let bags = [
            r"software\microsoft\windows\shell\bagmru",
            r"software\microsoft\windows\shellnoroam\bagmru",
            r"local settings\software\microsoft\windows\shell\bagmru",
        ]
        .iter()
        .find_map(|prefix| {
            lower.strip_prefix(prefix).filter(|tail| {
                tail.is_empty()
                    || tail
                        .strip_prefix('\\')
                        .is_some_and(|s| s.split('\\').all(|p| p.parse::<u32>().is_ok()))
            })
        });
        let compat = lower.strip_prefix(r"software\").unwrap_or(lower);
        let kind = if base == "wordwheelquery" {
            "explorer_search"
        } else if compat
            == r"microsoft\windows nt\currentversion\appcompatflags\compatibility assistant\store"
        {
            "compatibility_store"
        } else if compat == r"microsoft\windows nt\currentversion\appcompatflags\layers" {
            "compatibility_layer"
        } else if base == "recentdocs" || base.starts_with(r"recentdocs\") {
            "recent_document"
        } else if base.starts_with(r"comdlg32\opensavepidlmru\") {
            "open_save"
        } else if base == r"comdlg32\lastvisitedpidlmru" {
            "last_visited"
        } else if base.starts_with(r"comdlg32\opensavemru\") {
            "open_save_legacy"
        } else if base == r"comdlg32\lastvisitedmru" {
            "last_visited_legacy"
        } else if bags.is_some() {
            "shellbag"
        } else if rdp == "default" {
            "rdp_history"
        } else if rdp
            .strip_prefix(r"servers\")
            .is_some_and(|s| !s.is_empty() && !s.contains('\\'))
        {
            "rdp_server"
        } else {
            return Ok(());
        };
        let ranks = key
            .value("MRUListEx")
            .ok()
            .and_then(|v| super::values::raw(self.image, &v).ok())
            .map(|v| order(&v))
            .unwrap_or_default();
        let legacy = text(key, "MRUList").unwrap_or_default();
        let parent = self.bags.get(lower).cloned();
        let written = time::forensic(key.last_written());
        // A saved RDP server key can exist without a UsernameHint.
        if kind == "rdp_server" && key.value("UsernameHint").is_err() {
            tx.execute("INSERT OR REPLACE INTO registry_history(hive,key_path,value_name,artifact,profile,target,key_written_utc,source_path,decode_status)
                VALUES(?,?,'',?,?,?, ?,?,'server key')",
                params![hive,path,kind,self.profile,path.rsplit('\\').next(),written,self.path])?;
            return Ok(());
        }
        for value in key.values().unwrap_or_default() {
            let name = value.name();
            let Ok(raw) = super::values::raw(self.image, &value) else {
                continue;
            };
            let mut rank = None;
            let mut app = None;
            let mut hint = None;
            let mut slot = None;
            let mut partial = false;
            let target = match kind {
                "compatibility_store" | "compatibility_layer" => {
                    if value.is_default() || name.is_empty() {
                        continue;
                    }
                    if kind == "compatibility_layer" {
                        app = value.string_data().ok();
                    }
                    Some(name.clone())
                }
                "rdp_history" => {
                    let Some(index) = name
                        .to_ascii_lowercase()
                        .strip_prefix("mru")
                        .and_then(|n| n.parse::<u16>().ok())
                    else {
                        continue;
                    };
                    rank = Some(index as usize + 1);
                    value.string_data().ok()
                }
                "rdp_server" => {
                    if !name.eq_ignore_ascii_case("UsernameHint") {
                        continue;
                    }
                    hint = value.string_data().ok();
                    path.rsplit('\\').next().map(str::to_owned)
                }
                "open_save_legacy" | "last_visited_legacy" => {
                    if name.len() != 1 || !name.as_bytes()[0].is_ascii_alphabetic() {
                        continue;
                    }
                    rank = legacy.find(&name).map(|i| i + 1);
                    if kind == "open_save_legacy" {
                        value.string_data().ok()
                    } else {
                        let Some((program, rest)) = wide_prefix(&raw) else {
                            continue;
                        };
                        app = Some(program);
                        wide_prefix(rest).map(|(folder, _)| folder)
                    }
                }
                _ => {
                    let Ok(index) = name.parse::<u32>() else {
                        continue;
                    };
                    rank = ranks.get(&index).copied();
                    if matches!(kind, "recent_document" | "explorer_search") {
                        wide_prefix(&raw).map(|(s, _)| s)
                    } else {
                        let items = if kind == "last_visited" {
                            let Some((program, rest)) = wide_prefix(&raw) else {
                                continue;
                            };
                            app = Some(program);
                            rest
                        } else {
                            raw.as_slice()
                        };
                        let Some((mut decoded, incomplete)) = pidl(items) else {
                            continue;
                        };
                        partial = incomplete;
                        if kind == "shellbag" {
                            if let Some(ancestor) = &parent {
                                partial |= ancestor.contains("[item ")
                                    || ancestor.starts_with("[unresolved]");
                                decoded = join(ancestor, &decoded);
                            } else if bags.is_some_and(|s| !s.is_empty()) {
                                partial = true;
                                decoded = join("[unresolved]", &decoded);
                            }
                            if decoded.len() > 32768 {
                                continue;
                            }
                            self.bags
                                .insert(format!(r"{lower}\{name}"), decoded.clone());
                            slot = key
                                .open_subkey(&name)
                                .ok()
                                .and_then(|k| number(&k, "NodeSlot"));
                        }
                        Some(decoded)
                    }
                }
            };
            let Some(target) = target.filter(|v| !v.is_empty()) else {
                continue;
            };
            tx.execute(
                "INSERT OR REPLACE INTO registry_history VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                params![
                    hive,
                    path,
                    name,
                    kind,
                    self.profile,
                    target,
                    app,
                    hint,
                    rank,
                    written,
                    self.path,
                    format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(&raw)),
                    slot,
                    if partial { "partial" } else { "decoded" }
                ],
            )?;
        }
        Ok(())
    }
}
