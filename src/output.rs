use anyhow::{ensure, Result};
use rusqlite::Connection;
use std::path::Path;

// Keep incomplete imports out of PROCESSED and never replace an existing database.
pub(crate) fn staged_output(
    output: &Path,
    write: impl FnOnce(&Connection) -> Result<usize>,
) -> Result<usize> {
    ensure!(!output.try_exists()?, "Choose a new output database");
    let dir = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temp = tempfile::NamedTempFile::new_in(dir)?.into_temp_path();
    let mut db = Connection::open(&temp)?;
    let tx = db.transaction()?;
    let count = write(&tx)?;
    tx.commit()?;
    db.close().map_err(|(_, e)| e)?;
    temp.persist_noclobber(output)?;
    Ok(count)
}
