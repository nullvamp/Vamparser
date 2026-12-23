//! Read only the Paths tree in a BOMStore. Each offset, parent and block
//! reference comes from evidence, including links between leaves.
use super::*;
use std::collections::{BTreeMap, HashSet};
fn word(b: &[u8], i: usize) -> Result<usize> {
    Ok(u32::from_be_bytes(b.get(i..i + 4).context("Truncated BOM field")?.try_into()?) as usize)
}
fn span(b: &[u8], i: usize) -> Result<&[u8]> {
    let pos = word(b, i)?;
    b.get(pos..pos + word(b, i + 4)?)
        .context("Invalid BOM range")
}
struct Entry<'a> {
    parent: usize,
    name: &'a str,
    kind: u8,
}
fn tree(bytes: &[u8]) -> Result<BTreeMap<usize, Entry<'_>>> {
    ensure!(
        bytes.starts_with(b"BOMStore") && word(bytes, 8)? == 1,
        "Unsupported BOM header"
    );
    let index = span(bytes, 16)?;
    let vars = span(bytes, 24)?;
    let block = |i: usize| -> Result<&[u8]> {
        ensure!(i > 0 && i < word(index, 0)?, "Invalid BOM block number");
        let at = word(index, 4 + 8 * i)?;
        bytes
            .get(at..at + word(index, 8 + 8 * i)?)
            .context("Invalid BOM block range")
    };
    let count = word(vars, 0)?;
    ensure!(count <= 4096, "Too many BOM variables");
    let mut pos = 4;
    let mut paths = None;
    for _ in 0..count {
        let id = word(vars, pos)?;
        let len = *vars.get(pos + 4).context("Truncated variable")? as usize;
        pos += 5;
        if vars.get(pos..pos + len) == Some(b"Paths") {
            paths = Some(block(id)?);
            break;
        }
        pos += len;
    }
    let t = paths.context("BOM has no Paths tree")?;
    ensure!(t.starts_with(b"tree"), "Invalid paths tree");
    let mut queue = vec![word(t, 8)?];
    let mut done = HashSet::new();
    let mut entries = BTreeMap::new();
    let mut budget = 0;
    while let Some(k) = queue.pop() {
        if !done.insert(k) {
            continue;
        }
        let node = block(k)?;
        let header = word(node, 0)?;
        let leaf = header >> 16;
        let count = header & 65535;
        budget += count + 1;
        ensure!(
            leaf <= 1 && budget <= 1_000_000 && node.len() >= 12 + 8 * count,
            "Invalid or oversized path tree"
        );
        let next = word(node, 4)?;
        if next != 0 {
            queue.push(next)
        }
        for i in 0..count {
            let b = word(node, 12 + 8 * i)?;
            if leaf == 0 {
                queue.push(b);
                continue;
            }
            let info = block(b)?;
            let meta = block(word(info, 4)?)?;
            let file = block(word(node, 16 + 8 * i)?)?;
            let id = word(info, 0)?;
            let parent = word(file, 0)?;
            let raw = file[4..].split(|c| *c == 0).next().unwrap_or(&[]);
            let name = std::str::from_utf8(raw)?;
            ensure!(
                id > 0
                    && !name.is_empty()
                    && name.len() <= 1024
                    && !name.contains(['/', '\\'])
                    && name != ".."
                    && (name != "." || parent == 0),
                "Invalid BOM member"
            );
            let kind = *meta.first().context("Missing BOM file type")?;
            ensure!(
                entries.insert(id, Entry { parent, name, kind }).is_none(),
                "Duplicate BOM path"
            );
        }
    }
    ensure!(
        !entries.is_empty() || word(t, 16)? == 0,
        "Missing BOM leaves"
    );
    Ok(entries)
}
pub(super) fn paths(s: &Source, p: &Path) -> Result<()> {
    let data = browser::context::sized(p, 128 * 1024 * 1024)?;
    let entries = tree(&data)?;
    let receipt = collection(&p.with_extension("plist"), "")?;
    use rusqlite::OptionalExtension;
    let known=s.db.query_row("SELECT package_id,file_path FROM macos_apps WHERE kind='macos_app_receipt' AND source_path=?",[receipt],|row|Ok((row.get::<_,String>(0)?,row.get::<_,Option<String>>(1)?))).optional()?;
    let filename = name(p).ok().and_then(clean);
    let (id, base) = known.map_or((None, None), |(id, base)| (Some(id), base));
    let mut budget = 0;
    for (&key, entry) in &entries {
        if entry.kind == 2 {
            continue;
        }
        let mut names = vec![];
        let mut current = key;
        while current > 0 {
            ensure!(names.len() < 128, "Cyclic or excessively deep BOM path");
            let part = entries.get(&current).context("Missing BOM parent")?;
            // Finder's custom icon name ends in a literal carriage return.
            // Keep it intact. BOM paths are data, never filesystem inputs.
            if part.name != "." {
                names.push(part.name)
            }
            current = part.parent;
        }
        names.reverse();
        let rel = names.join("/");
        let path = base.as_ref().map_or_else(
            || rel.clone(),
            |dir| format!("{}/{rel}", dir.trim_end_matches('/')),
        );
        budget += path.len();
        ensure!(
            path.len() <= 8192 && budget <= 256 * 1024 * 1024,
            "Expanded receipt paths exceed limit"
        );
        let kind = match entry.kind {
            1 => "File",
            3 => "Symbolic link",
            4 => "Device",
            _ => "Other",
        };
        s.save(&Item {
            kind: "macos_app_member",
            summary: format!("Package file list - {kind}"),
            locator: format!("BOM Paths ID {key}"),
            path: Some(path),
            package: id.clone(),
            filename: filename.clone(),
            status: Some(kind.into()),
            ..Default::default()
        })?
    }
    Ok(())
}
