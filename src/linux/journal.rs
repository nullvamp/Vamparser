mod recovery;
use super::*;

fn hex_id(bytes: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(bytes))
}

pub fn journal(input: &Path, output: &Path) -> Result<usize> {
    // The reader discovers whole directories. Give it one private, immutable
    // snapshot so adjacent archives can never be attributed to this file.
    let mut file = File::open(input)?;
    let mut header = [0u8; 208];
    file.read_exact(&mut header)
        .context("Short journal header")?;
    ensure!(
        &header[..8] == b"LPKSHHRH",
        "Invalid systemd journal signature"
    );
    let expected = u64::from_le_bytes(header[152..160].try_into()?);
    let dir = tempfile::tempdir()?;
    let mut copy = File::create_new(dir.path().join("system.journal"))?;
    std::io::Write::write_all(&mut copy, &header)?;
    std::io::copy(&mut file, &mut copy)?;
    drop(copy);

    let mut db = output_db(output)?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE linux_journal(
        source_path TEXT NOT NULL,entry_no INTEGER PRIMARY KEY,seqnum TEXT,original_time TEXT,
        time_utc TEXT,monotonic_usec TEXT,boot_id TEXT,machine_id TEXT,host TEXT,unit TEXT,
        transport TEXT,priority INTEGER,process TEXT,pid INTEGER,uid INTEGER,executable TEXT,
        kind TEXT,account TEXT,method TEXT,remote_ip TEXT,remote_port INTEGER,invalid_user INTEGER,
        target_account TEXT,program TEXT,message TEXT,message_bytes INTEGER,
        recovered INTEGER NOT NULL,source_offset INTEGER);
        CREATE TABLE journal_recovery(source_path TEXT,expected TEXT,recovered INTEGER,reason TEXT)",
    )?;
    let input_path = input.canonicalize()?;
    let path = input_path.to_string_lossy();
    containers::create_journal_index(&tx)?;
    let count = match strict(&tx, dir.path(), &path, expected) {
        Ok(n) if n as u64 == expected && (n != 0 || header[176..184] == [0; 8]) => n,
        Ok(_) => recover(
            &tx,
            dir.path(),
            &path,
            &header,
            expected,
            "The entry count differs from the header",
        )?,
        Err(e) if e.is::<sdjournal::SdJournalError>() => {
            recover(&tx, dir.path(), &path, &header, expected, &e.to_string())?
        }
        Err(e) => return Err(e),
    };
    tx.execute_batch(
        "CREATE INDEX journal_auth ON linux_journal(kind,host,account,remote_ip,time_utc)
        WHERE kind IN ('ssh_failed','ssh_accepted')",
    )?;
    tx.commit()?;
    Ok(count)
}

fn strict(tx: &Connection, dir: &Path, path: &str, expected: u64) -> Result<usize> {
    let journal = sdjournal::Journal::open_dir(dir)?;
    let mut count = 0;
    for item in journal.query().iter()? {
        let row = item?;
        count += 1;
        if count as u64 > expected {
            break;
        }
        insert_entry(tx, path, count, None, &row)?;
    }
    Ok(count)
}

fn recover(
    tx: &Connection,
    dir: &Path,
    path: &str,
    header: &[u8; 208],
    expected: u64,
    reason: &str,
) -> Result<usize> {
    tx.execute_batch("DELETE FROM linux_journal;DELETE FROM linux_journal_containers;")?;
    let candidates = recovery::reindex(&dir.join("system.journal"), header)
        .with_context(|| format!("Could not recover journal after read error: {reason}"))?;
    let journal = sdjournal::Journal::open_dir(dir)?;
    let mut count = 0;
    for (i, item) in journal.query().iter()?.enumerate() {
        let Ok(row) = item else { continue };
        let Some(&(offset, seq)) = candidates.get(i) else {
            break;
        };
        ensure!(
            row.seqnum() == seq,
            "Recovered entry does not match the original object"
        );
        insert_entry(tx, path, i + 1, Some(offset), &row)?;
        count += 1;
    }
    ensure!(
        count > 0,
        "Damaged journal: no complete entries could be recovered"
    );
    let reason = reason.replace(
        dir.join("system.journal").to_string_lossy().as_ref(),
        "journal",
    );
    tx.execute(
        "INSERT INTO journal_recovery VALUES(?,?,?,?)",
        params![path, expected.to_string(), count, reason],
    )?;
    eprintln!("Damaged journal. Recovered {count} entries. Header reports {expected}. Review the original file.");
    Ok(count)
}

fn insert_entry(
    tx: &Connection,
    path: &str,
    number_in_file: usize,
    offset: Option<u64>,
    row: &sdjournal::EntryRef,
) -> Result<()> {
    let mut insert = tx.prepare_cached(
        "INSERT INTO linux_journal VALUES(
        ?,?,?,?,?,?,?,?,?,?, ?,?,?,?,?,?,?,?,?,?, ?,?,?,?,?,?,?,?)",
    )?;
    let field = |key: &str| {
        row.get(key)
            .and_then(|b| std::str::from_utf8(b).ok())
            .filter(|s| !s.is_empty() && !s.contains('\0'))
    };
    let identity = containers::JournalIdentity::from_fields(field);
    if let Some(identity) = identity {
        identity.save(
            tx,
            Path::new(path),
            number_in_file as u64,
            Some(&row.realtime_usec().to_string()),
            field("_HOSTNAME"),
        )?;
    }
    let number = |key: &str| field(key).and_then(|s| s.parse::<u32>().ok());
    let process = field("_COMM").or_else(|| field("SYSLOG_IDENTIFIER"));
    let msg = field("MESSAGE");
    let auth = message(
        Entry {
            process: process.unwrap_or_default().to_owned(),
            ..Entry::default()
        },
        if field("CONTAINER_ID_FULL").is_some() {
            ""
        } else {
            msg.unwrap_or_default()
        },
    )
    .unwrap_or(Entry {
        kind: "journal_entry",
        ..Entry::default()
    });
    let time = crate::time::forensic(
        i64::try_from(row.realtime_usec())
            .ok()
            .and_then(DateTime::from_timestamp_micros),
    );

    insert.execute(params![
        path,
        number_in_file,
        row.seqnum().to_string(),
        row.realtime_usec().to_string(),
        time,
        row.monotonic_usec().to_string(),
        hex_id(row.boot_id()),
        field("_MACHINE_ID"),
        field("_HOSTNAME"),
        field("_SYSTEMD_UNIT").or_else(|| field("_SYSTEMD_USER_UNIT")),
        field("_TRANSPORT"),
        number("PRIORITY").filter(|v| *v <= 7),
        process,
        number("_PID"),
        number("_UID"),
        field("_EXE"),
        auth.kind,
        (!auth.account.is_empty()).then_some(auth.account),
        auth.method,
        auth.address,
        auth.port,
        auth.invalid_user,
        auth.target,
        auth.program,
        msg.filter(|_| process != Some("sudo")),
        row.get("MESSAGE").map(<[u8]>::len),
        offset.is_some(),
        offset
    ])?;

    Ok(())
}
