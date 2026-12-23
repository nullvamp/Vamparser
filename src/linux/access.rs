//! Offline configuration observations. Never resolve includes or run shell fragments.
use super::*;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use sha2::{Digest, Sha256};

#[derive(Default)]
pub(crate) struct Item {
    pub(crate) kind: &'static str,
    pub(crate) account: Option<String>,
    pub(crate) target: Option<String>,
    pub(crate) scope: Option<String>,
    pub(crate) tag: Option<&'static str>,
    pub(crate) key_type: Option<String>,
    pub(crate) fingerprint: Option<String>,
    pub(crate) options: Option<String>,
    pub(crate) program: Option<String>,
}

fn token(s: &str, comma: bool) -> Option<(&str, &str)> {
    let mut quoted = false;
    let mut escape = false;
    for (idx, c) in s.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if c == '\\' {
            escape = true;
            continue;
        }
        if c == '"' {
            quoted = !quoted
        }
        if !quoted && (if comma { c == ',' } else { c.is_whitespace() }) {
            return Some((&s[..idx], s[idx + 1..].trim_start()));
        }
    }
    (!quoted && !escape && !s.is_empty()).then_some((s, ""))
}
fn key_field<'a>(v: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u32::from_be_bytes(v.get(..4)?.try_into().ok()?) as usize;
    if len == 0 || len > 16384 {
        return None;
    }
    let field = v.get(4..4 + len)?;
    *v = &v[4 + len..];
    Some(field)
}
pub(crate) fn authorized(input: &Path, s: &str) -> Option<Item> {
    if s.len() > 32768 {
        return None;
    }
    let (mut ty, mut rest) = token(s, false)?;
    let mut names = Vec::new();
    if !["ssh-", "sk-", "ecdsa-"]
        .iter()
        .any(|prefix| ty.starts_with(prefix))
    {
        let mut options = ty;
        while !options.is_empty() {
            let (o, next) = token(options, true)?;
            let name = o.split('=').next()?.to_ascii_lowercase();
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-') {
                return None;
            }
            names.push(name);
            options = next;
        }
        (ty, rest) = token(rest, false)?;
    }
    let encoded = rest.split_whitespace().next()?;
    let blob = STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .ok()?;
    let mut fields = blob.as_slice();
    if key_field(&mut fields)? != ty.as_bytes() {
        return None;
    }
    match ty {
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => {
            if key_field(&mut fields)?.len() != 32 {
                return None;
            }
        }
        "ssh-rsa" => {
            key_field(&mut fields)?;
            key_field(&mut fields)?;
        }
        "ssh-dss" => {
            for _ in 0..4 {
                key_field(&mut fields)?;
            }
        }
        "ecdsa-sha2-nistp256"
        | "ecdsa-sha2-nistp384"
        | "ecdsa-sha2-nistp521"
        | "sk-ecdsa-sha2-nistp256@openssh.com" => {
            let curve = std::str::from_utf8(key_field(&mut fields)?).ok()?;
            if !matches!(curve, "nistp256" | "nistp384" | "nistp521") || !ty.contains(curve) {
                return None;
            }
            key_field(&mut fields)?;
        }
        _ => return None,
    }
    if ty.starts_with("sk-") {
        key_field(&mut fields)?;
    }
    if !fields.is_empty() {
        return None;
    }
    let account = input
        .parent()
        .filter(|p| p.ends_with(".ssh"))
        .and_then(activity::owner);
    Some(Item {
        kind: "authorized_key",
        account,
        key_type: Some(ty.into()),
        fingerprint: Some(format!(
            "SHA256:{}",
            STANDARD_NO_PAD.encode(Sha256::digest(&blob))
        )),
        options: (!names.is_empty()).then(|| names.join(", ")),
        ..Default::default()
    })
}
pub(crate) fn sudo(s: &str) -> Option<Vec<Item>> {
    static GRANT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
        r"^([%a-zA-Z0-9_.$-]+)\s+([a-zA-Z0-9_.-]+)\s*=\s*(?:\(\s*([a-zA-Z0-9_.%-]+(?:\s*:\s*[a-zA-Z0-9_.%-]+)?)\s*\)\s*)?(.+)$"
    ).unwrap()
    });
    let s = s.split('#').next()?.trim();
    if s.starts_with("Defaults") || s.contains(['\\', '!', '"', '\'']) {
        return None;
    }
    let m = GRANT.captures(s)?;
    if matches!(
        &m[1],
        "User_Alias" | "Runas_Alias" | "Host_Alias" | "Cmnd_Alias" | "Cmd_Alias"
    ) {
        return None;
    }
    let mut tag = None;
    let mut out = Vec::new();
    for cmd in m[4].split(',') {
        let mut cmd = cmd.trim();
        for name in ["NOPASSWD", "PASSWD"] {
            if let Some(tail) = cmd
                .strip_prefix(name)
                .and_then(|v| v.trim_start().strip_prefix(':'))
            {
                tag = Some(name);
                cmd = tail.trim_start();
                break;
            }
        }
        if cmd.contains([':', '(', ')']) {
            return None;
        }
        let head = cmd.split_whitespace().next()?;
        if !(cmd == "ALL" || head.starts_with('/')) || head.len() > 4096 || out.len() >= 256 {
            return None;
        }
        out.push(Item {
            kind: "sudo_grant",
            account: Some(m[1].into()),
            scope: Some(m[2].into()),
            target: m.get(3).map(|v| v.as_str().replace(' ', "")),
            tag,
            program: Some(head.into()),
            ..Default::default()
        });
    }
    Some(out)
}
pub(crate) fn startup(input: &Path, s: &str) -> Option<Item> {
    let first = s.split_whitespace().next()?;
    let raw = if matches!(first, "source" | "." | "exec" | "command") {
        s[first.len()..].trim_start()
    } else {
        s
    };
    let program = activity::program(raw, false)?;
    if !program.starts_with('/') || program.contains("/../") {
        return None;
    }
    Some(Item {
        kind: if matches!(first, "source" | ".") {
            "startup_source"
        } else {
            "startup_program"
        },
        program: Some(program),
        account: activity::owner(input),
        ..Default::default()
    })
}
pub fn access(input: &Path, output: &Path) -> Result<usize> {
    let name = input_name(input);
    let key = matches!(name.as_str(), "authorized_keys" | "authorized_keys2");
    let sudoers = name == "sudoers" || input.parent().is_some_and(|p| p.ends_with("sudoers.d"));
    ensure!(
        key || sudoers
            || matches!(
                name.as_str(),
                "profile"
                    | "bash.bashrc"
                    | "bashrc"
                    | ".bashrc"
                    | ".profile"
                    | ".bash_profile"
                    | ".bash_login"
                    | ".zshrc"
                    | ".zprofile"
                    | ".zshenv"
                    | ".zlogin"
                    | "zshrc"
                    | "zprofile"
                    | "zshenv"
                    | "zlogin"
            )
            || input.parent().is_some_and(|p| p.ends_with("profile.d")),
        "Expected SSH keys, sudoers or a shell startup file"
    );
    ensure!(
        input.metadata()?.len() <= 64 * 1024 * 1024,
        "Access configuration exceeds 64 MiB"
    );
    staged_output(output, |db| {
        db.execute_batch("CREATE TABLE linux_access(source_path TEXT,line INTEGER,kind TEXT,account TEXT,host_scope TEXT,run_as TEXT,password_tag TEXT,program TEXT,key_type TEXT,fingerprint TEXT,key_options TEXT)")?;
        let mut stmt = db.prepare("INSERT INTO linux_access VALUES(?,?,?,?,?,?,?,?,?,?,?)")?;
        let mut count = 0;
        let mut continuation = false;
        lines(input, true, |line, raw| {
            let s = raw.trim();
            let previous = continuation;
            continuation = !key && s.ends_with('\\') && !s.starts_with('#');
            if s.is_empty() || s.starts_with('#') || continuation || previous {
                return Ok(true);
            }
            let items = if key {
                authorized(input, s).map(|v| vec![v])
            } else if sudoers {
                sudo(s)
            } else {
                startup(input, s).map(|v| vec![v])
            };
            let Some(items) = items else { return Ok(!key) };
            for v in items {
                stmt.execute(params![
                    input.to_string_lossy(),
                    line,
                    v.kind,
                    v.account,
                    v.scope,
                    v.target,
                    v.tag,
                    v.program,
                    v.key_type,
                    v.fingerprint,
                    v.options
                ])?;
                count += 1;
            }
            Ok(true)
        })?;
        Ok(count)
    })
}
