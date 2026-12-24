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
    record_with_zone(size, None)
}

fn record_with_zone(size: usize, zone: Option<&[u8]>) -> Vec<u8> {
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
    for i in 1..4 {
        si[i * 8..i * 8 + 8].copy_from_slice(&(epoch + i as u64).to_le_bytes());
    }
    attr(&mut b, &mut pos, 16, "", &si);
    for (name, ns) in [("SHORT~1.EXE", 2), ("Long title.exe", 1)] {
        let mut value = vec![0; 66];
        value[0] = 5;
        value[6] = 5;
        value[8..16].copy_from_slice(&(epoch + 864000000000).to_le_bytes());
        for i in 1..4 {
            value[8 + i * 8..16 + i * 8].copy_from_slice(&(epoch + 10 + i as u64).to_le_bytes());
        }
        value[64] = name.len() as u8;
        value[65] = ns;
        value.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        attr(&mut b, &mut pos, 48, "", &value);
    }
    attr(&mut b, &mut pos, 128, "", b"short");
    attr(&mut b, &mut pos, 128, "review", b"longer stream");
    if let Some(bytes) = zone {
        attr(&mut b, &mut pos, 128, "ZoNe.Identifier", bytes);
    }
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
        assert_eq!(n("SELECT count(*) FROM mft_zone_identifiers"), 0);
        assert_eq!(n("SELECT count(*) FROM mft_records WHERE modified_time LIKE '%.0000001 UTC' AND accessed_time LIKE '%.0000003 UTC' AND mft_modified_time LIKE '%.0000002 UTC'"),1);
        assert_eq!(n("SELECT count(*) FROM mft_file_names WHERE modified LIKE '%.0000011 UTC' AND accessed LIKE '%.0000013 UTC' AND mft_modified LIKE '%.0000012 UTC'"),2);
    }
}

#[test]
fn resident_download_metadata_is_decoded_without_guessing() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("$MFT");
    let output = dir.path().join("mft.db");
    let text = "[ZoneTransfer]\r\nzoneId=3\r\nHostUrl=https://example.invalid/a?q=x=y\r\nReferrerUrl=https://example.invalid/α";
    let wide = format!("\u{feff}{text}\0")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let mut bytes = Vec::new();
    for (i, payload) in [
        text.as_bytes(),
        &wide,
        b"\xef\xbb\xbf[zonetransfer]\nZoneId = 0\n[Other]\nHostUrl=wrong",
        b"[ZoneTransfer]\nZoneId=1\nZoneId=3",
        b"[not-a-zone]\nZoneId=3",
        b"[ZoneTransfer]\nHostUrl=https://example.invalid/",
        b"\xff\xfe[",
        b"[ZoneTransfer]\nZoneId=29",
    ]
    .iter()
    .enumerate()
    {
        let mut raw = record_with_zone(4096, Some(payload));
        raw[44] += i as u8;
        bytes.extend(raw);
    }
    fs::write(&input, &bytes).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_vamparser"))
        .arg("mft")
        .arg(&input)
        .arg("--output")
        .arg(&output)
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result.stderr);
    assert_eq!(fs::read(input).unwrap(), bytes);
    let db = Connection::open(output).unwrap();
    let n = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(n("SELECT count(*) FROM mft_zone_identifiers"), 8);
    assert_eq!(n("SELECT count(*) FROM mft_zone_identifiers z JOIN mft_data_attributes d ON z.stream_rowid=d.rowid WHERE d.attribute_name='ZoNe.Identifier' AND z.zone_id=3 AND host_url='https://example.invalid/a?q=x=y' AND referrer_url='https://example.invalid/α'"),2);
    assert_eq!(
        n("SELECT count(*) FROM mft_zone_identifiers WHERE zone_id=0 AND host_url IS NULL"),
        1
    );
    assert_eq!(
        n("SELECT count(*) FROM mft_zone_identifiers WHERE zone_id=29"),
        1
    );
    for state in [
        "unrecognized",
        "ambiguous",
        "partial",
        "unsupported_encoding",
    ] {
        assert_eq!(n(&format!("SELECT count(*) FROM mft_zone_identifiers WHERE status='{state}' AND zone_id IS NULL")),1);
    }
}

#[test]
fn extracted_stream_needs_matching_origin_and_hash() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let manifest = root.join("Disk-test.files.jsonl");
    let input = root.join("Volume-01/$MFT");
    fs::create_dir_all(input.parent().unwrap()).unwrap();
    let data = b"[ZoneTransfer]\r\nZoneId=4\r\n";
    let mut raw = record(1024);
    let pos = u32::from_le_bytes(raw[24..28].try_into().unwrap()) as usize - 8;
    let end = pos + 96;
    raw[24..28].copy_from_slice(&((end + 8) as u32).to_le_bytes());
    let a = &mut raw[pos..end];
    a[..4].copy_from_slice(&128u32.to_le_bytes());
    a[4] = 96;
    a[8] = 1;
    a[9] = 15;
    a[10] = 64;
    a[14] = 5;
    a[48] = data.len() as u8;
    for (i, b) in b"Zone.Identifier".iter().enumerate() {
        a[64 + 2 * i] = *b;
    }
    raw[end..end + 4].fill(255);
    fs::write(&input, &raw).unwrap();
    let digest = format!("{:x}", Sha256::digest(data));
    for (i, (volume, attribute, sha, active, expected)) in [
        ("Volume-02", 5, digest.as_str(), true, None),
        ("Volume-01", 4, digest.as_str(), true, None),
        ("Volume-01", 5, "wrong", true, None),
        ("Volume-01", 5, digest.as_str(), true, Some(4)),
        ("Volume-01", 5, digest.as_str(), false, None),
    ]
    .iter()
    .enumerate()
    {
        raw[22] = u8::from(*active);
        fs::write(&input, &raw).unwrap();
        let path = format!("Streams/{volume}/Record-42-{attribute}-1/Zone.Identifier");
        fs::create_dir_all(root.join(&path).parent().unwrap()).unwrap();
        fs::write(root.join(&path), data).unwrap();
        let row = serde_json::json!({"stream":{"method":"ntfs_stream","name":"Zone.Identifier",
            "record":42,"attribute":attribute},"bytes":data.len(),"sha256":sha,"path":path.replace('/',"\\")});
        fs::write(&manifest, row.to_string()).unwrap();
        let output = root.join(format!("zone-{i}.db"));
        let result = Command::new(env!("CARGO_BIN_EXE_vamparser"))
            .arg("mft")
            .arg(&input)
            .arg("--zone-manifest")
            .arg(&manifest)
            .arg("--output")
            .arg(&output)
            .output()
            .unwrap();
        assert!(result.status.success(), "{:?}", result.stderr);
        let db = Connection::open(output).unwrap();
        let zone: Option<i64> = db
            .query_row("SELECT zone_id FROM mft_zone_identifiers", [], |r| r.get(0))
            .unwrap();
        assert_eq!(&zone, expected);
    }
}
