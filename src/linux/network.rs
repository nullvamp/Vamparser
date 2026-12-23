//! Offline configuration, UFW decisions and captured /proc/net tables.
use super::*;

#[derive(Default)]
pub(super) struct Record {
    pub(super) kind: &'static str,
    pub(super) host: Option<String>,
    pub(super) stamp: Option<String>,
    pub(super) proto: Option<String>,
    pub(super) src: Option<String>,
    pub(super) sport: Option<u16>,
    pub(super) dst: Option<String>,
    pub(super) dport: Option<u16>,
    pub(super) state: Option<String>,
    uid: Option<u32>,
    pub(super) inode: Option<String>,
    pub(super) candidates: Option<String>,
    name: Option<String>,
    incoming: Option<String>,
    outgoing: Option<String>,
}

fn address(value: &str) -> Option<String> {
    Some(value.parse::<IpAddr>().ok()?.to_string())
}

// Linux prints each 32-bit word in host order, including all four IPv6 words.
pub(super) fn endpoint(value: &str, v6: bool, big: bool) -> Option<(String, u16)> {
    let (ip, port) = value.split_once(':')?;
    if ip.len() != if v6 { 32 } else { 8 }
        || port.len() != 4
        || !ip
            .bytes()
            .chain(port.bytes())
            .all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let mut bytes = [0; 16];
    for i in (0..ip.len()).step_by(8) {
        let word = u32::from_str_radix(&ip[i..i + 8], 16).ok()?;
        let offset = i / 2;
        let data = if big {
            word.to_be_bytes()
        } else {
            word.to_le_bytes()
        };
        bytes[offset..offset + 4].copy_from_slice(&data);
    }
    let ip = if v6 {
        IpAddr::from(bytes)
    } else {
        IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]])
    };
    Some((ip.to_string(), u16::from_str_radix(port, 16).ok()?))
}

pub(super) fn socket(line: &str, table: &str, order: Option<&str>) -> Option<Record> {
    let mut fields = line.split_whitespace();
    fields.next()?.strip_suffix(':')?.parse::<u32>().ok()?;
    let v6 = table.ends_with('6');
    let a = fields.next()?;
    let b = fields.next()?;
    let (le, sport) = endpoint(a, v6, false)?;
    let (be, _) = endpoint(a, v6, true)?;
    let (peer_le, dport) = endpoint(b, v6, false)?;
    let (peer_be, _) = endpoint(b, v6, true)?;
    let select = |little: &str, big: &str| match order {
        Some("little") => Some(little.to_owned()),
        Some("big") => Some(big.to_owned()),
        _ if little == big => Some(little.to_owned()),
        _ => None,
    };
    let src = select(&le, &be);
    let dst = select(&peer_le, &peer_be);
    let candidates=Some(serde_json::json!({"raw_local":a,"raw_peer":b,"little_local":le,"big_local":be,"little_peer":peer_le,"big_peer":peer_be}).to_string());
    let code = fields.next()?;
    if code.len() != 2 {
        return None;
    }
    let state = u8::from_str_radix(code, 16).ok()?;
    let uid = fields.nth(3)?.parse().ok()?;
    let inode = fields.nth(1)?.parse::<u64>().ok()?.to_string();
    let (kind, state) = if table.starts_with("tcp") {
        match state {
            1 => ("tcp_established", "ESTABLISHED"),
            10 => ("tcp_listen", "LISTEN"),
            2 => ("tcp_socket", "SYN_SENT"),
            3 => ("tcp_socket", "SYN_RECV"),
            4 => ("tcp_socket", "FIN_WAIT1"),
            5 => ("tcp_socket", "FIN_WAIT2"),
            6 => ("tcp_socket", "TIME_WAIT"),
            7 => ("tcp_socket", "CLOSE"),
            8 => ("tcp_socket", "CLOSE_WAIT"),
            9 => ("tcp_socket", "LAST_ACK"),
            11 => ("tcp_socket", "CLOSING"),
            12 => ("tcp_socket", "NEW_SYN_RECV"),
            _ => ("tcp_socket", code),
        }
    } else {
        ("udp_socket", code)
    };
    Some(Record {
        kind,
        proto: Some(table.to_ascii_uppercase()),
        src,
        candidates,
        sport: Some(sport),
        dst,
        dport: Some(dport),
        state: Some(state.into()),
        uid: Some(uid),
        inode: Some(inode),
        ..Record::default()
    })
}

static UFW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"^(\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d)\s+(\S+)\s+kernel:\s*(?:\[\s*[\d.]+\]\s*)?\[UFW (BLOCK|ALLOW|REJECT|LIMIT|AUDIT)\]\s+(.+)$"
).unwrap()
});

pub(super) fn firewall(line: &str) -> Option<Record> {
    let m = UFW.captures(line)?;
    if !hostname(&m[2]) || !valid_log_time(&m[1]) {
        return None;
    }
    let kind = match &m[3] {
        "BLOCK" => "firewall_block",
        "ALLOW" => "firewall_allow",
        "REJECT" => "firewall_reject",
        "LIMIT" => "firewall_limit",
        _ => "firewall_audit",
    };
    let mut f = BTreeMap::new();
    for word in m[4].split_whitespace() {
        if let Some((k, v)) = word.split_once('=') {
            if matches!(
                k,
                "SRC" | "DST" | "PROTO" | "SPT" | "DPT" | "IN" | "OUT" | "UID"
            ) && f.insert(k, v).is_some()
            {
                return None;
            }
        }
    }
    let port = |k: &str| f.get(k).map(|v| v.parse::<u16>()).transpose().ok();
    let interface = |k: &str| f.get(k).filter(|v| valid_name(v)).map(|v| v.to_string());
    let proto = f.get("PROTO")?;
    if !valid_name(proto) {
        return None;
    }
    Some(Record {
        kind,
        host: Some(m[2].into()),
        stamp: Some(m[1].into()),
        state: Some(m[3].into()),
        proto: Some(proto.to_string()),
        src: Some(address(f.get("SRC")?)?),
        dst: Some(address(f.get("DST")?)?),
        sport: port("SPT")?,
        dport: port("DPT")?,
        incoming: interface("IN"),
        outgoing: interface("OUT"),
        uid: f.get("UID").and_then(|u| u.parse().ok()),
        ..Record::default()
    })
}

pub fn network(
    input: &Path,
    output: &Path,
    ctx: &context::ContextData,
    forced: Option<&str>,
) -> Result<usize> {
    let name = input_name(input);
    let order = forced.or_else(|| ctx.order());
    ensure!(
        name.starts_with("ufw.log")
            || matches!(
                name.as_str(),
                "hosts" | "resolv.conf" | "tcp" | "tcp6" | "udp" | "udp6"
            ),
        "Unsupported network source"
    );
    staged_output(output, |tx| {
        tx.execute_batch("CREATE TABLE linux_network(source_path TEXT,line INTEGER,kind TEXT,host TEXT,
        original_time TEXT,time_utc TEXT,protocol TEXT,src_address TEXT,src_port INTEGER,dst_address TEXT,
        dst_port INTEGER,state TEXT,uid INTEGER,inode TEXT,name TEXT,interface_in TEXT,interface_out TEXT,time_basis TEXT,byte_order TEXT,address_interpretations TEXT);")?;
        let path = input.to_string_lossy();
        let mut count = 0;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO linux_network VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            )?;
            read_lines(input, |n, line| {
                let mut write = |r: Record| -> Result<()> {
                    let (time, basis) = ctx.firewall(&r);
                    stmt.execute(params![
                        path,
                        n,
                        r.kind,
                        r.host,
                        r.stamp,
                        time,
                        r.proto,
                        r.src,
                        r.sport,
                        r.dst,
                        r.dport,
                        r.state,
                        r.uid,
                        r.inode,
                        r.name,
                        r.incoming,
                        r.outgoing,
                        basis,
                        r.candidates.as_ref().map(|_| order.unwrap_or("unresolved")),
                        r.candidates
                    ])?;
                    count += 1;
                    Ok(())
                };
                if matches!(name.as_str(), "hosts" | "resolv.conf") {
                    let mut fields = line
                        .split(['#', ';'])
                        .next()
                        .unwrap_or_default()
                        .split_whitespace();
                    let Some(first) = fields.next() else {
                        return Ok(true);
                    };
                    let (kind, src) = if name == "hosts" {
                        let Some(ip) = address(first) else {
                            return Ok(false);
                        };
                        ("host_name", Some(ip))
                    } else if first == "nameserver" {
                        let Some(ip) = fields.next().and_then(address) else {
                            return Ok(false);
                        };
                        write(Record {
                            kind: "dns_server",
                            src: Some(ip),
                            ..Record::default()
                        })?;
                        return Ok(true);
                    } else if matches!(first, "domain" | "search") {
                        ("dns_suffix", None)
                    } else {
                        return Ok(first == "options");
                    };
                    let mut ok = false;
                    for alias in fields.filter(|v| hostname(v)) {
                        write(Record {
                            kind,
                            src: src.clone(),
                            name: Some(alias.into()),
                            ..Record::default()
                        })?;
                        ok = true;
                    }
                    return Ok(ok);
                }
                let record = if name.starts_with("ufw.log") {
                    firewall(line)
                } else {
                    if line.starts_with("sl ") && line.contains("local_address") {
                        return Ok(true);
                    }
                    socket(line, &name, order)
                };
                if let Some(r) = record {
                    write(r)?;
                    return Ok(true);
                }
                Ok(false)
            })?;
        }
        Ok(count)
    })
}
