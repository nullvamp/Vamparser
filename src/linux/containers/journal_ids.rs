//! Record only structured journal metadata. A message body is never a source of container identity.
use super::*;

pub(in crate::linux) fn create_journal_index(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE linux_journal_containers(source_path TEXT,scope TEXT,entry_no INTEGER PRIMARY KEY,host TEXT,container_id TEXT,container_name TEXT,image TEXT,original_time TEXT,time_utc TEXT);")?;
    Ok(())
}

fn safe(s: &str) -> bool {
    !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control)
}

pub(in crate::linux) struct JournalIdentity<'a> {
    id: &'a str,
    name: Option<&'a str>,
    image: Option<&'a str>,
}
impl<'a> JournalIdentity<'a> {
    pub(in crate::linux) fn from_fields(field: impl Fn(&str) -> Option<&'a str>) -> Option<Self> {
        let id = field("CONTAINER_ID_FULL").filter(|s| full_id(s))?;
        if let Some(short) = field("CONTAINER_ID") {
            if short.len() != 12 || !id[..12].eq_ignore_ascii_case(short) {
                return None;
            }
        }
        Some(Self {
            id,
            name: field("CONTAINER_NAME").filter(|s| safe(s)),
            image: field("IMAGE_NAME").filter(|s| safe(s)),
        })
    }
    pub(in crate::linux) fn save(
        &self,
        db: &Connection,
        path: &Path,
        line: u64,
        stamp: Option<&str>,
        host: Option<&str>,
    ) -> Result<()> {
        let dir = folder(path)?;
        let scope = dir
            .ancestors()
            .find_map(|p| {
                if p.ends_with("var/log") || p.ends_with("run/journal") {
                    p.ancestors().nth(2)
                } else {
                    None
                }
            })
            .unwrap_or(dir);
        let stamp = stamp.filter(|s| safe(s));
        let time = crate::time::forensic(
            stamp
                .and_then(|s| s.parse::<i64>().ok())
                .and_then(DateTime::from_timestamp_micros),
        );
        db.prepare_cached("INSERT INTO linux_journal_containers VALUES(?,?,?,?,?,?,?,?,?)")?
            .execute(params![
                path.to_string_lossy(),
                scope.to_string_lossy(),
                line,
                host.filter(|s| hostname(s)),
                self.id.to_ascii_lowercase(),
                self.name,
                self.image,
                stamp,
                time
            ])?;
        Ok(())
    }
}
