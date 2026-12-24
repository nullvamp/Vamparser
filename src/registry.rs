use crate::shimcache;
use anyhow::{bail, Result};
mod artifacts;
#[cfg(test)]
mod fixtures;
mod inventory;
mod recovery;
mod values;
use regf::hive::RegistryKey;
use rusqlite::{params, Connection, Transaction};
use sha2::{Digest, Sha256};
use std::path::Path;

fn schema(c: &Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS registry_activity(
        hive TEXT,key_path TEXT,value_name TEXT,artifact TEXT,subject TEXT,program TEXT,
        filename TEXT,observed_utc TEXT,raw_filetime TEXT,raw_run_count INTEGER,
        focus_count INTEGER,focus_ms INTEGER,key_written_utc TEXT,data_sha256 TEXT,
        PRIMARY KEY(hive,key_path,value_name))",
    )?;
    c.execute_batch("PRAGMA journal_mode=WAL;CREATE TABLE IF NOT EXISTS registry_values(Hive TEXT,KeyPath TEXT,ValueName TEXT,ValueType TEXT,ValueData TEXT,DataSHA256 TEXT,CellState TEXT,PRIMARY KEY(Hive,KeyPath,ValueName));CREATE INDEX IF NOT EXISTS idx_registry_path ON registry_values(KeyPath);CREATE TABLE IF NOT EXISTS amcache_inventory(InventoryType TEXT,EntryID TEXT,KeyPath TEXT,ValueName TEXT,ValueType TEXT,ValueData TEXT,DataSHA256 TEXT);")?;
    Ok(())
}

fn rot13(value: &str) -> String {
    value
        .chars()
        .map(|ch| match ch {
            'A'..='M' | 'a'..='m' => char::from(ch as u8 + 13),
            'N'..='Z' | 'n'..='z' => char::from(ch as u8 - 13),
            _ => ch,
        })
        .collect()
}

fn activity(
    tx: &Transaction<'_>,
    hive: &str,
    path: &str,
    name: &str,
    raw: &[u8],
    written: Option<String>,
    hash: &str,
) -> Result<()> {
    let lower = path.to_ascii_lowercase();
    let mut parts = lower.rsplit('\\');
    let tail = parts.next().unwrap_or_default();
    let mut run = None;
    let mut focus = None;
    let mut ms = None;
    let dword = |n: usize| u32::from_le_bytes(raw[n..n + 4].try_into().unwrap());
    let (kind, subject, program, at) = if tail == "count"
        && lower.contains(r"\microsoft\windows\currentversion\explorer\userassist\")
        && matches!(raw.len(), 16 | 68 | 72)
    {
        let program = rot13(name);
        if program.starts_with("UEME_CTL") || program.is_empty() {
            return Ok(());
        }
        run = Some(dword(4));
        if raw.len() >= 68 {
            focus = Some(dword(8));
            ms = Some(dword(12));
        }
        (
            "userassist",
            None,
            program,
            if raw.len() == 16 { 8 } else { 60 },
        )
    } else if tail.starts_with("s-1-")
        && parts.next() == Some("usersettings")
        && raw.len() == 24
        && name.contains('\\')
    {
        let mut service = parts.next();
        if service == Some("state") {
            service = parts.next();
        }
        if parts.next() != Some("services") {
            return Ok(());
        }
        let kind = match service {
            Some("bam") => "bam",
            Some("dam") => "dam",
            _ => return Ok(()),
        };
        (kind, path.rsplit('\\').next(), name.to_owned(), 0)
    } else {
        return Ok(());
    };
    let ticks = u64::from_le_bytes(raw[at..at + 8].try_into()?);
    let observed = crate::time::windows(ticks);
    let filename = program.rsplit(['\\', '/']).next().unwrap_or("");
    tx.execute(
        "INSERT OR REPLACE INTO registry_activity VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![
            hive,
            path,
            name,
            kind,
            subject,
            program,
            filename,
            observed,
            ticks.to_string(),
            run,
            focus,
            ms,
            written,
            hash
        ],
    )?;
    Ok(())
}

fn visit(
    key: &RegistryKey<'_>,
    path: &str,
    hive: &str,
    amcache: bool,
    tx: &Transaction<'_>,
    context: &mut artifacts::Context,
    depth: usize,
) -> Result<usize> {
    if depth > 256 {
        bail!("Registry key nesting exceeds 256 levels")
    }
    let mut count = 0;
    if !amcache {
        context.key(key, hive, path, tx)?;
    }
    let mut fields = serde_json::Map::new();
    let written = crate::time::forensic(key.last_written());
    tx.execute(
        "INSERT OR REPLACE INTO registry_keys VALUES(?,?,?)",
        params![hive, path, written],
    )?;
    for value in key.values().unwrap_or_else(|error| {
        eprintln!("Could not read Registry values in {path}: {error}");
        Vec::new()
    }) {
        let name = if value.is_default() {
            "(default)".into()
        } else {
            value.name()
        };
        let kind = value.data_type().name();
        let raw = match values::raw(context.image, &value) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("Unreadable Registry value {path} / {name}: {e}");
                continue;
            }
        };
        let decoded = regf::RegistryValue::from_bytes(value.data_type(), &raw);
        let data = format!("{decoded:?}");
        let hash = format!("{:x}", Sha256::digest(&raw));
        tx.execute(
            "INSERT OR REPLACE INTO registry_values VALUES(?1,?2,?3,?4,?5,?6,'Allocated')",
            params![hive, path, name, kind, data, hash],
        )?;
        if kind == "REG_BINARY" && matches!(raw.len(), 16 | 24 | 68 | 72) {
            activity(
                tx,
                hive,
                path,
                &name,
                &raw,
                crate::time::forensic(key.last_written()),
                &hash,
            )?;
        }
        if amcache {
            if let Some(inventory) = inventory::category(path) {
                fields.insert(name.clone(), inventory::json(&decoded));
                let entry = path.rsplit('\\').next().unwrap_or("");
                tx.execute(
                    "INSERT INTO amcache_inventory VALUES(?1,?2,?3,?4,?5,?6,?7)",
                    params![inventory, entry, path, name, kind, data, hash],
                )?;
            }
        }
        count += 1;
    }
    if amcache && !fields.is_empty() {
        inventory::insert(tx, path, &fields, written.as_deref())?;
    }
    for child in key.subkeys().unwrap_or_else(|error| {
        eprintln!("Could not read subkeys of {path}: {error}");
        Vec::new()
    }) {
        let child_path = if path.is_empty() {
            child.name()
        } else {
            format!("{path}\\{}", child.name())
        };
        count += visit(&child, &child_path, hive, amcache, tx, context, depth + 1)?;
    }
    Ok(count)
}

pub fn run(input: &Path, output: &Path, amcache: bool) -> Result<usize> {
    let (parsed, recovery, image) = recovery::load(input)?;
    let root = parsed.root_key()?;
    let mut db = Connection::open(output)?;
    schema(&db)?;
    let tx = db.transaction()?;
    recovery::record(&tx, input, &recovery)?;
    let hive = input.file_name().unwrap_or_default().to_string_lossy();
    tx.execute_batch("CREATE TABLE IF NOT EXISTS registry_keys(hive TEXT,key_path TEXT,key_written_utc TEXT,PRIMARY KEY(hive,key_path)) WITHOUT ROWID;")?;
    if amcache {
        inventory::schema(&tx)?;
    } else {
        artifacts::schema(&tx)?;
    }
    let mut context = artifacts::Context::new(input, &parsed, &image);
    let count = visit(&root, &root.name(), &hive, amcache, &tx, &mut context, 0)?;
    // Keep the CLI count consistent with the rows available in the output.
    let extra = if !amcache {
        tx.query_row("SELECT (SELECT count(*) FROM registry_history WHERE hive=?1)+(SELECT count(*) FROM registry_services WHERE hive=?1)
            +(SELECT count(*) FROM registry_networks WHERE hive=?1)+(SELECT count(*) FROM registry_signatures WHERE hive=?1)
            +(SELECT count(*) FROM registry_usb WHERE hive=?1)+(SELECT count(*) FROM registry_activity WHERE hive=?1)",[hive.as_ref()],|r|r.get::<_,usize>(0))?
    } else {
        inventory::link(&tx)?;
        0
    };
    tx.commit()?;
    Ok(count + extra)
}

pub fn shimcache_hive(input: &Path, output: &Path) -> Result<usize> {
    let (hive, recovery, image) = recovery::load(input)?;
    let sets = match artifacts::selected(&hive) {
        Some(n) => vec![format!("ControlSet{n:03}")],
        _ => vec![
            "ControlSet001".into(),
            "ControlSet002".into(),
            "CurrentControlSet".into(),
        ],
    };
    for set in sets {
        let path = format!(r"{set}\Control\Session Manager\AppCompatCache");
        if let Ok(key) = hive.open_key(&path) {
            if let Ok(value) = key.value("AppCompatCache") {
                let rows = shimcache::run_bytes(&values::raw(&image, &value)?, output)?;
                recovery::record(&Connection::open(output)?, input, &recovery)?;
                return Ok(rows);
            }
        }
    }
    bail!("AppCompatCache value not found in SYSTEM hive")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn distinguishes_registry_activity_times_from_key_writes() {
        let mut db = Connection::open_in_memory().unwrap();
        schema(&db).unwrap();
        let tx = db.transaction().unwrap();
        let mut data = [0u8; 68];
        let ticks = 116_444_736_000_000_000u64.to_le_bytes();
        data[60..].copy_from_slice(&ticks);
        data[4] = 7;
        data[8] = 2;
        let ua = r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{guid}\Count";
        activity(
            &tx,
            "NTUSER.DAT",
            ua,
            r"P:\Qrzb\Ncc.rkr",
            &data,
            Some("later".into()),
            "hash",
        )
        .unwrap();
        assert_eq!(tx.query_row("SELECT program FROM registry_activity WHERE raw_run_count=7 AND focus_count=2 AND key_written_utc='later' AND observed_utc='1970-01-01 00:00:00.000000 UTC'",[],|r|r.get::<_,String>(0)).unwrap(),r"C:\Demo\App.exe");
        let mut v5 = [0u8; 72];
        v5[..68].copy_from_slice(&data);
        v5[68..].fill(0xff);
        activity(&tx, "NTUSER.DAT", ua, "Pnypp.rkr", &v5, None, "hash").unwrap();
        assert_eq!(tx.query_row("SELECT count(*) FROM registry_activity WHERE raw_run_count=7 AND focus_count=2 AND observed_utc='1970-01-01 00:00:00.000000 UTC'",[],|r|r.get::<_,i64>(0)).unwrap(),2);
        data[..8].copy_from_slice(&ticks);
        for key in ["bam\\State", "dam", "unrelated"] {
            activity(
                &tx,
                "SYSTEM",
                &format!(r"ROOT\ControlSet001\Services\{key}\UserSettings\S-1-5-21"),
                r"\Device\HarddiskVolume3\App.exe",
                &data[..24],
                None,
                "hash",
            )
            .unwrap();
        }
        assert_eq!(tx.query_row("SELECT count(*) FROM registry_activity WHERE subject='S-1-5-21' AND filename='App.exe'",[],|r|r.get::<_,i64>(0)).unwrap(),2);
    }
    #[test]
    fn rejects_non_registry_input() {
        let root = std::env::temp_dir().join(format!("vamparser-registry-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        let input = root.join("SYSTEM");
        fs::write(&input, b"not a registry hive").unwrap();
        assert!(run(&input, &root.join("registry.db"), false).is_err());
        assert!(shimcache_hive(&input, &root.join("shimcache.db")).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
