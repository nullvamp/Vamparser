//! Amcache stores one object per key. Keep every original value for review
//! and give the timeline a file or program record with a stable reference.
use anyhow::Result;
use regf::RegistryValue;
use rusqlite::{params, Transaction};
use serde_json::{Map, Value};

pub(super) fn schema(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS amcache_entries(
        key_path TEXT PRIMARY KEY, category TEXT, kind TEXT, name TEXT, file_path TEXT,
        program_id TEXT COLLATE NOCASE, program_name TEXT, publisher TEXT, version TEXT,
        size_bytes TEXT, file_sha1 TEXT, key_written_utc TEXT, properties TEXT);
        CREATE INDEX IF NOT EXISTS idx_am_program ON amcache_entries(kind,program_id);",
    )?;
    Ok(())
}

pub(super) fn category(path: &str) -> Option<&str> {
    let mut components = path.rsplit('\\');
    components.next()?;
    let parent = components.next()?;
    if parent.to_ascii_lowercase().starts_with("inventory")
        || parent.eq_ignore_ascii_case("Programs")
    {
        Some(parent)
    } else if components.next()?.eq_ignore_ascii_case("File") {
        Some("File")
    } else {
        None
    }
}
pub(super) fn json(v: &RegistryValue) -> Value {
    match v {
        RegistryValue::String(s) => s.clone().into(),
        RegistryValue::MultiString(a) => a.clone().into(),
        RegistryValue::Dword(n) | RegistryValue::DwordBigEndian(n) => (*n).into(),
        RegistryValue::Qword(n) => n.to_string().into(),
        RegistryValue::Binary(v) => format!("{} bytes (binary)", v.len()).into(),
        RegistryValue::None => Value::Null,
    }
}

pub(super) fn insert(
    tx: &Transaction<'_>,
    path: &str,
    fields: &Map<String, Value>,
    written: Option<&str>,
) -> Result<()> {
    let Some(cat) = category(path) else {
        return Ok(());
    };
    let entry = path.rsplit('\\').next();
    let get = |keys: &[&str]| {
        keys.iter().find_map(|k| {
            fields
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(k))
                .and_then(|(_, v)| v.as_str())
                .filter(|s| !s.is_empty())
        })
    };
    let (kind, name, target, pid, publisher, version, size_key, hash) =
        match cat.to_ascii_lowercase().as_str() {
            "programs" => (
                "Program",
                get(&["0"]),
                None,
                entry,
                get(&["2"]),
                get(&["1"]),
                "",
                None,
            ),
            "file" => (
                "File",
                get(&["0"]),
                get(&["15"]),
                get(&["100"]),
                get(&["1"]),
                get(&["2"]),
                "6",
                get(&["101"]),
            ),
            other => {
                let kind = match other {
                    "inventoryapplication" => "Program",
                    "inventoryapplicationfile" => "File",
                    "inventoryapplicationshortcut" => "Shortcut",
                    "inventorydriverbinary" | "inventorydriverpackage" => "Driver",
                    "inventorydevicepnp" | "inventorydevicecontainer" => "Device",
                    _ => "Inventory",
                };
                (
                    kind,
                    get(&[
                        "Name",
                        "DriverName",
                        "DeviceName",
                        "FriendlyName",
                        "ProductName",
                    ]),
                    get(&[
                        "LowerCaseLongPath",
                        "LongPath",
                        "RootDirPath",
                        "ShortcutPath",
                        "DriverPath",
                        "FilePath",
                    ]),
                    get(&["ProgramId"]),
                    get(&["Publisher", "Manufacturer"]),
                    get(&["Version", "ProductVersion", "DriverVersion"]),
                    "Size",
                    get(&["FileId"]),
                )
            }
        };
    let size = fields.get(size_key).and_then(|v| match v {
        Value::String(s) if s.parse::<u64>().is_ok() => Some(s.clone()),
        Value::Number(n) => n.as_u64().map(|n| n.to_string()),
        _ => None,
    });
    let sha1 = hash
        .map(|s| {
            if s.len() == 44 {
                s.strip_prefix("0000").unwrap_or(s)
            } else {
                s
            }
        })
        .filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    let name = name
        .or_else(|| target.and_then(|s| s.rsplit(['\\', '/']).next()))
        .or(entry);
    tx.execute(
        "INSERT OR REPLACE INTO amcache_entries VALUES(?,?,?,?,?,?,NULL,?,?,?,?,?,?)",
        params![
            path,
            cat,
            kind,
            name,
            target,
            pid,
            publisher,
            version,
            size,
            sha1,
            written,
            serde_json::to_string(fields)?
        ],
    )?;
    Ok(())
}

pub(super) fn link(tx: &Transaction<'_>) -> Result<()> {
    // Multiple program rows with the same identifier are ambiguous.
    tx.execute_batch("UPDATE amcache_entries AS f SET program_name=(
        SELECT min(p.name) FROM amcache_entries p WHERE p.kind='Program' AND p.program_id=f.program_id
        HAVING count(*)=1) WHERE f.kind='File' AND f.program_id<>'';")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn joins_only_one_program_and_preserves_raw_values() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        let tx = db.transaction().unwrap();
        schema(&tx).unwrap();
        for (key, fields) in [
            (r"Root\Programs\A", serde_json::json!({"0":"Example"})),
            (
                r"Root\File\vol\file",
                serde_json::json!({"15":r"C:\file.exe","100":"a","101":"0000abcd"}),
            ),
            (
                r"Root\InventoryApplicationFile\other",
                serde_json::json!({"ProgramId":"unknown","Size":123}),
            ),
        ] {
            insert(&tx, key, fields.as_object().unwrap(), None).unwrap();
        }
        link(&tx).unwrap();
        assert_eq!(tx.query_row("SELECT count(*) FROM amcache_entries WHERE program_name='Example' AND file_sha1 IS NULL AND file_path='C:\\file.exe'",[],|r|r.get::<_,usize>(0)).unwrap(),1);
        assert_eq!(tx.query_row("SELECT size_bytes FROM amcache_entries WHERE name='other' AND program_name IS NULL",[],|r|r.get::<_,String>(0)).unwrap(),"123");
    }
}
