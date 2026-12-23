//! Decode data from keyed archives without instantiating archived classes.
use anyhow::{ensure, Context, Result};
use plist::{Dictionary, Value};

struct Archive<'a> {
    objects: &'a [Value],
    remaining: usize,
}
impl Archive<'_> {
    fn charge(&mut self, cost: usize) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(cost)
            .context("Archive expansion limit")?;
        Ok(())
    }
    fn read(&mut self, val: &Value, depth: u8) -> Result<Value> {
        ensure!(depth < 48, "Cyclic or deeply nested archive");
        self.charge(64)?;
        let uid = val
            .as_uid()
            .map(|u| u.get())
            .or_else(|| val.as_dictionary()?.get("CF$UID")?.as_unsigned_integer());
        if let Some(i) = uid {
            if i == 0 {
                return Ok(Value::String(String::new()));
            }
            let target = self
                .objects
                .get(usize::try_from(i)?)
                .context("Invalid archive reference")?;
            return self.read(target, depth + 1);
        }
        if let Some(d) = val.as_dictionary() {
            if let Some(vals) = d.get("NS.objects").and_then(Value::as_array) {
                if let Some(keys) = d.get("NS.keys").and_then(Value::as_array) {
                    ensure!(keys.len() == vals.len(), "Mismatched dictionary");
                    let mut out = Dictionary::new();
                    for (k, v) in keys.iter().zip(vals) {
                        let key = self.read(k, depth + 1)?;
                        let key = key.as_string().context("Invalid archive key")?;
                        ensure!(
                            out.insert(key.into(), self.read(v, depth + 1)?).is_none(),
                            "Duplicate archive key"
                        );
                    }
                    return Ok(Value::Dictionary(out));
                }
                return self.read(&d["NS.objects"], depth + 1);
            }
            if let Some(bytes) = d
                .get("NS.uuidbytes")
                .and_then(Value::as_data)
                .filter(|x| x.len() == 16)
            {
                let s = bytes.iter().map(|b| format!("{b:02X}")).collect::<String>();
                return Ok(Value::String(format!(
                    "{}-{}-{}-{}-{}",
                    &s[..8],
                    &s[8..12],
                    &s[12..16],
                    &s[16..20],
                    &s[20..]
                )));
            }
            let class = d
                .get("$class")
                .and_then(Value::as_uid)
                .and_then(|uid| self.objects.get(usize::try_from(uid.get()).ok()?))
                .and_then(Value::as_dictionary)
                .and_then(|d| d.get("$classname"))
                .and_then(Value::as_string);
            if class == Some("NSHashTable") {
                let mut items = Vec::new();
                for n in 1..=d.len() {
                    let Some(entry) = d.get(&format!("${n}")) else {
                        break;
                    };
                    if entry.as_uid().is_some_and(|id| id.get() == 0) {
                        break;
                    }
                    items.push(self.read(entry, depth + 1)?);
                }
                return Ok(Value::Array(items));
            }
            for key in ["NS.data", "NS.string", "NS.intval", "NS.boolval"] {
                if let Some(v) = d.get(key) {
                    return self.read(v, depth + 1);
                }
            }
            let mut out = Dictionary::new();
            for (k, v) in d {
                // Child items and parents may contain back references. Only use
                // the store's user lists and the fields of each individual item.
                if matches!(
                    k.as_str(),
                    "$class" | "parent" | "items" | "parentItem" | "containerItem"
                ) {
                    continue;
                }
                // Older login items point back to their container. Newer
                // stores instead carry a parent identifier string.
                if k == "container" {
                    let id = v
                        .as_uid()
                        .map(|u| u.get())
                        .or_else(|| v.as_dictionary()?.get("CF$UID")?.as_unsigned_integer());
                    let raw = if let Some(i) = id {
                        self.objects.get(usize::try_from(i)?)
                    } else {
                        Some(v)
                    };
                    if id == Some(0) || raw.and_then(Value::as_string).is_none() {
                        continue;
                    }
                }
                self.charge(k.len())?;
                out.insert(k.clone(), self.read(v, depth + 1)?);
            }
            return Ok(Value::Dictionary(out));
        }
        if let Some(a) = val.as_array() {
            let mut out = Vec::new();
            for v in a {
                out.push(self.read(v, depth + 1)?)
            }
            return Ok(Value::Array(out));
        }
        self.charge(val.as_string().map_or(0, str::len) + val.as_data().map_or(0, <[u8]>::len))?;
        Ok(val.clone())
    }
}
pub(in crate::macos) fn roots(value: &Value) -> Result<Vec<Value>> {
    let Some(d) = value.as_dictionary().filter(|d| d.contains_key("$objects")) else {
        return Ok(value
            .as_array()
            .cloned()
            .unwrap_or_else(|| vec![value.clone()]));
    };
    let mut reader = Archive {
        objects: d
            .get("$objects")
            .and_then(Value::as_array)
            .context("Missing object table")?,
        remaining: 48 * 1024 * 1024,
    };
    let top = d
        .get("$top")
        .and_then(Value::as_dictionary)
        .context("Missing archive roots")?;
    let mut out = Vec::new();
    for v in top.values() {
        match reader.read(v, 0)? {
            Value::Array(a) => out.extend(a),
            v => out.push(v),
        }
    }
    Ok(out)
}

fn word(b: &[u8], i: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(i..i.checked_add(4)?)?.try_into().ok()?) as usize)
}
fn record(b: &[u8], offset: usize, ty: usize) -> Option<&[u8]> {
    let r = b.get(offset..)?;
    if word(r, 4)? >> 8 != ty {
        return None;
    }
    r.get(8..8usize.checked_add(word(r, 0)?)?)
}
// Read the first bookmark TOC only. Do not follow aliases on the examiner's machine.
fn bookmark(bytes: &[u8]) -> Option<String> {
    let b = bytes.get(word(bytes, 12)?..word(bytes, 4)?)?;
    let toc = b.get(word(b, 0)?..)?;
    if word(toc, 4)? != 0xfffffffe {
        return None;
    }
    let entries = toc.get(20..)?.get(..word(toc, 16)?.checked_mul(12)?)?;
    let mut volume = "";
    let mut path = String::new();
    for e in entries.as_chunks::<12>().0 {
        let offset = word(e, 4)?;
        match word(e, 0)? {
            0x1004 => {
                let refs = record(b, offset, 6)?;
                if refs.len() % 4 != 0 || refs.len() > 4096 {
                    return None;
                }
                for reference in refs.as_chunks::<4>().0 {
                    let part = std::str::from_utf8(record(b, word(reference, 0)?, 1)?).ok()?;
                    if part.contains('/') || path.len() + part.len() > 4096 {
                        return None;
                    }
                    path.push('/');
                    path.push_str(part);
                }
            }
            0x2002 => volume = std::str::from_utf8(record(b, offset, 1)?).ok()?,
            _ => {}
        }
    }
    if path.is_empty() || volume.len() > 4096 {
        return None;
    }
    let prefix = volume.trim_end_matches('/');
    if !prefix.is_empty() && !path.starts_with(&format!("{prefix}/")) {
        path.insert_str(0, prefix)
    }
    super::clean(&path)
}
pub(super) fn alias(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(b"book") {
        return bookmark(bytes);
    }
    if bytes.get(6..8)? != [0, 2] {
        return None;
    }
    let mut b = bytes.get(150..u16::from_be_bytes(bytes.get(4..6)?.try_into().ok()?) as usize)?;
    while b.len() >= 4 {
        let tag = u16::from_be_bytes([b[0], b[1]]);
        let n = u16::from_be_bytes([b[2], b[3]]) as usize;
        if tag == 0xffff {
            break;
        }
        if tag == 18 {
            return super::clean(std::str::from_utf8(b.get(4..4 + n)?).ok()?);
        }
        b = b.get(4 + n + n % 2..)?;
    }
    None
}
