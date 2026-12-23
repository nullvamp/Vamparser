use anyhow::Result;
use rusqlite::{params, Connection};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

#[derive(Clone)]
struct Node {
    path: Option<String>,
    name: String,
    parent: u64,
    parent_sequence: u16,
    sequence: u16,
    size: u64,
    flags: u16,
}
fn path_for(volume: &str, id: u64, nodes: &HashMap<u64, Node>) -> Option<String> {
    let mut chain = Vec::new();
    let mut current = id;
    let mut seen = HashSet::new();
    while current != 5 {
        let n = nodes.get(&current)?;
        if n.name.is_empty() || !seen.insert(current) {
            return None;
        }
        chain.push(n.name.as_str());
        if n.parent != 5 && nodes.get(&n.parent)?.sequence != n.parent_sequence {
            return None;
        }
        current = n.parent
    }
    chain.reverse();
    Some(format!("{volume}\\{}", chain.join("\\")))
}
fn schema(c: &Connection) -> Result<()> {
    c.execute_batch("PRAGMA journal_mode=WAL;CREATE TABLE IF NOT EXISTS mft_usn_correlated(volume_letter TEXT,mft_record_number INTEGER,fn_filename TEXT,mft_sequence_number INTEGER,mft_flags INTEGER,is_directory INTEGER,is_deleted INTEGER,file_size INTEGER,reconstructed_path TEXT,usn_event_id INTEGER,usn_timestamp TEXT,usn_reason TEXT,usn_source_info TEXT,usn_file_attributes TEXT,usn_filename TEXT,usn_frn TEXT,usn_parent_frn TEXT,usn_security_id INTEGER,has_mft_record INTEGER,has_usn_event INTEGER,correlation_confidence TEXT,created_at TEXT,UNIQUE(volume_letter,mft_record_number,mft_sequence_number,usn_event_id));CREATE INDEX IF NOT EXISTS idx_corr_path ON mft_usn_correlated(reconstructed_path);")?;
    Ok(())
}
pub fn run(mft_path: &Path, usn_path: &Path, output: &Path) -> Result<usize> {
    let mft = Connection::open_with_flags(mft_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut volumes = HashMap::<String, HashMap<u64, Node>>::new();
    let modern = mft.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='mft_source')",
        [],
        |r| r.get::<_, bool>(0),
    )?;
    let (path, primary) = if modern {
        ("r.reconstructed_path", "AND f.is_primary=1")
    } else {
        ("NULL", "")
    };
    let mut stmt=mft.prepare(&format!("SELECT r.record_number,r.file_name,f.parent_record,r.mft_sequence_number,r.volume_letter,r.file_size,r.flags,f.parent_sequence,{path}
        FROM mft_records r JOIN mft_file_names f ON f.record_number=r.record_number AND f.volume_letter=r.volume_letter {primary}"))?;
    for row in stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(4)?.to_ascii_uppercase(),
            r.get::<_, u64>(0)?,
            Node {
                path: r.get(8)?,
                name: r.get(1)?,
                parent: r.get(2)?,
                parent_sequence: r.get(7)?,
                sequence: r.get(3)?,
                size: r.get(5)?,
                flags: r.get(6)?,
            },
        ))
    })? {
        let (volume, id, node) = row?;
        volumes.entry(volume).or_default().entry(id).or_insert(node);
    }
    let usn = Connection::open_with_flags(usn_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut query=usn.prepare("SELECT filename,usn,timestamp,reason,source_info,security_id,file_attributes,frn,parent_frn,volume_letter FROM journal_events ORDER BY usn")?;
    let mut out = Connection::open(output)?;
    schema(&out)?;
    let tx = out.transaction()?;
    let mut caches = HashMap::<String, HashMap<u64, Option<String>>>::new();
    let mut count = 0;
    for row in query.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, u32>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, String>(8)?,
            r.get::<_, String>(9)?.to_ascii_uppercase(),
        ))
    })? {
        let (name, event, time, reason, source, security, attrs, frn, parent, volume) = row?;
        let reference = frn
            .split_once('-')
            .and_then(|(id, seq)| Some((id.parse::<u64>().ok()?, seq.parse::<u16>().ok()?)));
        let id = reference.map(|(id, _)| id);
        let node = reference
            .and_then(|(id, seq)| volumes.get(&volume)?.get(&id).filter(|n| n.sequence == seq));
        let reconstructed = if modern {
            node.and_then(|n| n.path.as_deref())
        } else {
            node.and(id).and_then(|id| {
                let nodes = volumes.get(&volume)?;
                caches
                    .entry(volume.clone())
                    .or_default()
                    .entry(id)
                    .or_insert_with(|| path_for(&volume, id, nodes))
                    .as_deref()
            })
        };
        count += tx.execute("INSERT OR IGNORE INTO mft_usn_correlated VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,1,?20,?21)",
            params![volume,id,node.map(|n|n.name.as_str()),node.map(|n|n.sequence),
            node.map(|n|n.flags),node.map(|n|n.flags&2!=0),node.map(|n|n.flags&1==0),
            node.map(|n|n.size),reconstructed,event,time,reason,source,attrs,name,frn,parent,
            security,node.is_some(),if node.is_some(){"High"}else{"USN only"},crate::time::now()])?;
    }
    tx.commit()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn correlates_known_record_and_marks_missing_record() {
        let root = std::env::temp_dir().join(format!("vamparser-correlate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        let mft = Connection::open(root.join("mft.db")).unwrap();
        mft.execute_batch("CREATE TABLE mft_records(record_number INTEGER,file_name TEXT,mft_sequence_number INTEGER,volume_letter TEXT,file_size INTEGER,flags INTEGER);
            CREATE TABLE mft_file_names(record_number INTEGER,volume_letter TEXT,parent_record INTEGER,parent_sequence INTEGER);
            INSERT INTO mft_records VALUES(42,'known.txt',1,'C:',10,1),(42,'other.txt',1,'D:',10,1),(30,'new',3,'D:',0,3);
            INSERT INTO mft_file_names VALUES(42,'C:',5,1),(42,'D:',30,2),(30,'D:',5,1);").unwrap();
        drop(mft);
        let usn = Connection::open(root.join("usn.db")).unwrap();
        usn.execute_batch("CREATE TABLE journal_events(filename TEXT,usn INTEGER,timestamp TEXT,reason TEXT,source_info TEXT,security_id INTEGER,file_attributes TEXT,frn TEXT,parent_frn TEXT);INSERT INTO journal_events VALUES('known.txt',1,NULL,'FILE_CREATE','0x0',0,'ARCHIVE','42-1','5-1');INSERT INTO journal_events VALUES('missing.txt',2,NULL,'FILE_CREATE','0x0',0,'ARCHIVE','99-1','5-1');").unwrap();
        usn.execute_batch("INSERT INTO journal_events VALUES('old.txt',3,NULL,'FILE_CREATE','0x0',0,'ARCHIVE','42-2','5-1');
            INSERT INTO journal_events VALUES('wide.txt',4,NULL,'FILE_CREATE','0x0',0,'ARCHIVE','0xab000000000000000000000000000000','0x0');
            ALTER TABLE journal_events ADD COLUMN volume_letter TEXT DEFAULT 'C:';
            INSERT INTO journal_events VALUES('other.txt',1,NULL,'FILE_CREATE','0x0',0,'ARCHIVE','42-1','30-2','D:'),
                ('another.txt',1,NULL,'FILE_CREATE','0x0',0,'ARCHIVE','42-1','5-1','E:')").unwrap();
        drop(usn);
        let output = root.join("out.db");
        assert_eq!(
            run(&root.join("mft.db"), &root.join("usn.db"), &output).unwrap(),
            6
        );
        let db = Connection::open(output).unwrap();
        let high: i64 = db
            .query_row(
                "SELECT count(*) FROM mft_usn_correlated WHERE correlation_confidence='High'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let missing: i64 = db
            .query_row(
                "SELECT count(*) FROM mft_usn_correlated WHERE correlation_confidence='USN only'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!((high, missing), (2, 4));
        assert_eq!(db.query_row("SELECT count(*) FROM mft_usn_correlated WHERE volume_letter='D:' AND fn_filename='other.txt' AND reconstructed_path IS NULL",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        assert_eq!(db.query_row("SELECT reconstructed_path FROM mft_usn_correlated WHERE volume_letter='C:' AND has_mft_record=1",[],|r|r.get::<_,String>(0)).unwrap(),r"C:\known.txt");
        assert_eq!(db.query_row("SELECT count(*) FROM mft_usn_correlated WHERE has_mft_record=0 AND reconstructed_path IS NOT NULL",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        drop(db);
        fs::remove_dir_all(root).unwrap();
    }
}
