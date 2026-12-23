use rusqlite::Connection;
use std::{fs, process::Command};

fn attr(record: &mut [u8], pos: &mut usize, kind: u32, name: &str, value: &[u8]) {
    let wide: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let start = (24 + wide.len()).next_multiple_of(8);
    let len = (start + value.len()).next_multiple_of(8);
    let a = &mut record[*pos..*pos + len];
    a[..4].copy_from_slice(&kind.to_le_bytes());
    a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    if !wide.is_empty() {
        a[9] = (wide.len() / 2) as u8;
        a[10] = 24;
        a[24..24 + wide.len()].copy_from_slice(&wide);
    }
    a[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    a[20..22].copy_from_slice(&(start as u16).to_le_bytes());
    a[start..start + value.len()].copy_from_slice(value);
    *pos += len;
}
fn record(size: usize) -> Vec<u8> {
    let mut b = vec![0; size];
    b[..4].copy_from_slice(b"FILE");
    b[4] = 48;
    b[6] = (1 + size / 512) as u8;
    b[16] = 1;
    b[20] = 72;
    b[22] = 1;
    b[28..32].copy_from_slice(&(size as u32).to_le_bytes());
    b[44] = 42;
    let mut pos = 72;
    let epoch = 116444736000000000u64;
    let mut si = [0; 72];
    si[..8].copy_from_slice(&epoch.to_le_bytes());
    attr(&mut b, &mut pos, 16, "", &si);
    for (name, ns) in [("SHORT~1.EXE", 2), ("Long title.exe", 1)] {
        let mut value = vec![0; 66];
        value[0] = 5;
        value[6] = 5;
        value[8..16].copy_from_slice(&(epoch + 864000000000).to_le_bytes());
        value[64] = name.len() as u8;
        value[65] = ns;
        value.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        attr(&mut b, &mut pos, 48, "", &value);
    }
    attr(&mut b, &mut pos, 128, "", b"short");
    attr(&mut b, &mut pos, 128, "review", b"longer stream");
    b[pos..pos + 4].fill(255);
    b[24..28].copy_from_slice(&((pos + 8) as u32).to_le_bytes());
    b[48..50].copy_from_slice(b"AB");
    for i in 1..=size / 512 {
        let end = 512 * i;
        b.copy_within(end - 2..end, 48 + 2 * i);
        b[end - 2..end].copy_from_slice(b"AB");
    }
    b
}

#[test]
fn separate_names_times_and_streams_survive_sector_fixups() {
    for size in [1024, 4096] {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("$MFT");
        let output = dir.path().join("mft.db");
        let mut bytes = record(size);
        let mut torn = bytes.clone();
        torn[44] = 43;
        torn[size - 1] ^= 1;
        bytes.extend(torn);
        fs::write(&input, bytes).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_vamparser"))
            .arg("mft")
            .arg(input)
            .arg("--volume=")
            .arg("--output")
            .arg(&output)
            .output()
            .unwrap();
        assert!(result.status.success(), "{:?}", result.stderr);
        let db = Connection::open(output).unwrap();
        let n = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(n("SELECT skipped FROM mft_source"), 1);
        assert_eq!(n("SELECT count(*) FROM mft_records"), 1);
        assert_eq!(n("SELECT count(*) FROM mft_records WHERE file_name='Long title.exe' AND file_size=5 AND ads_count=1 AND volume_letter='' AND created_time LIKE '1970-01-01%' AND reconstructed_path IS NULL"),1);
        assert_eq!(
            n("SELECT count(*) FROM mft_file_names WHERE created LIKE '1970-01-02%'"),
            2
        );
        assert_eq!(n("SELECT count(*) FROM mft_data_attributes WHERE attribute_name='review' AND size=13"),1);
    }
}
