//! Offline file references. Metadata describes the capture, never a path to open.
use super::{
    activity::bounded,
    clean, collection, name, plist,
    startup::{archive_roots, local_path},
    text,
    web::date,
};
use crate::{output::staged_output, time::forensic};
use anyhow::{bail, ensure, Context, Result};
use plist::{Dictionary, Value};
use rusqlite::{params, Connection};
use std::{collections::BTreeMap, fs::File, path::Path};

#[derive(Default)]
struct Item {
    path: Option<String>,
    label: Option<String>,
    app: Option<String>,
    query: Option<String>,
    stamp: Option<String>,
    raw: Option<String>,
    basis: Option<&'static str>,
    identifier: Option<String>,
    original: Option<String>,
    folder: Option<String>,
    original_name: Option<String>,
    size: Option<u64>,
    file_id: Option<String>,
    parent_id: Option<String>,
    content: Option<String>,
    dates: Option<String>,
    origin: Option<String>,
    note: Option<String>,
}
struct Source<'a> {
    db: &'a Connection,
    scope: String,
    account: Option<String>,
    path: String,
}
fn trash_dir(path: &Path) -> bool {
    path.ends_with(".Trash")
        || (path.parent().is_some_and(|p| p.ends_with(".Trashes"))
            && name(path).is_ok_and(|n| n.parse::<u32>().is_ok()))
}
fn visible(path: &str) -> Option<String> {
    let value = path
        .strip_prefix("/System/Volumes/Data/")
        .or_else(|| path.strip_prefix("System/Volumes/Data/"))
        .map(|v| format!("/{v}"))
        .unwrap_or_else(|| path.to_owned());
    if value == "/" {
        return Some(value);
    }
    let v = value.trim_end_matches('/');
    if !v.starts_with('/')
        || v[1..].split('/').any(|p| matches!(p, "" | "." | ".."))
        || v.contains('\\')
        || v.len() > 4096
        || v.chars().any(char::is_control)
    {
        return None;
    }
    Some(v.to_owned())
}
fn leaf(v: &str) -> Option<String> {
    if matches!(v, "" | "." | "..")
        || v.contains(['/', '\\'])
        || v.chars().any(char::is_control)
        || v.len() > 1024
    {
        return None;
    }
    Some(v.to_owned())
}
impl<'a> Source<'a> {
    fn new(db: &'a Connection, input: &Path) -> Result<Self> {
        let mut account = None;
        let mut suffix = String::new();
        for dir in input.ancestors() {
            if dir.ends_with(".Spotlight-V100") || dir.ends_with(".Trashes") {
                let base = dir.parent().context("Missing collection root")?;
                suffix = input
                    .strip_prefix(base)?
                    .to_string_lossy()
                    .replace('\\', "/");
                break;
            }
            if dir.ends_with("Library") || dir.ends_with(".Trash") {
                let Some(home) = dir.parent() else { continue };
                if home.parent().is_some_and(|p| p.ends_with("Users")) || home.ends_with("var/root")
                {
                    account = leaf(name(home)?);
                    let root = home.ancestors().nth(2).context("Missing home root")?;
                    suffix = input
                        .strip_prefix(root)?
                        .to_string_lossy()
                        .replace('\\', "/");
                    break;
                }
            }
        }
        Ok(Self {
            db,
            scope: collection(input, &suffix)?,
            account,
            path: collection(input, "")?,
        })
    }
    fn emit(&self, loc: &str, kind: &str, title: &str, r: &Item) -> Result<()> {
        let mut summary = title.to_string();
        if let Some(note) = r.note.as_deref().filter(|_| kind == "warning") {
            summary.push_str(" | ");
            summary.push_str(note);
        }
        for s in [
            r.path.as_ref().or(r.label.as_ref()),
            r.original.as_ref(),
            r.app.as_ref(),
            r.content.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            summary.push_str(" | ");
            summary.push_str(s);
        }
        self.db
            .prepare_cached(
                "INSERT INTO macos_files VALUES(
        ?,?,?,?,?,?, ?,?,?,?,?,?, ?,?,?,?,?,?, ?,?,?,?,?,?, ?)",
            )?
            .execute(params![
                self.scope,
                self.path,
                loc,
                format!("macos_files_{kind}"),
                summary,
                self.account,
                r.path,
                r.label,
                r.app,
                r.query,
                r.stamp,
                r.raw,
                r.basis,
                r.identifier,
                r.original,
                r.folder,
                r.original_name,
                r.size,
                r.file_id,
                r.parent_id,
                r.content,
                r.dates,
                r.origin,
                r.note,
                if matches!(kind, "trash" | "putback") {
                    Some(kind == "trash")
                } else {
                    None
                }
            ])?;
        Ok(())
    }
}
fn plist_path(v: &Value) -> Option<String> {
    visible(&local_path(v)?)
}
fn reference(s: &Source, loc: &str, d: &Dictionary, kind: &str, app: Option<String>) -> Result<()> {
    let mut r = Item {
        app,
        label: text(d, "Name").or_else(|| text(d, "name")),
        identifier: text(d, "uuid").or_else(|| text(d, "BundleIdentifier")),
        ..Item::default()
    };
    r.path = [
        "Bookmark",
        "file-bookmark",
        "file-data",
        "Alias",
        "URL",
        "Path",
        "url",
    ]
    .iter()
    .find_map(|k| plist_path(d.get(k)?));
    if let Some(p) = d.get("CustomItemProperties").and_then(Value::as_dictionary) {
        let key = "com.apple.LSSharedFileList.DateLastSeen";
        (r.stamp, r.raw) = if let Some(dt) = p.get(key).and_then(Value::as_dictionary) {
            date(dt, "NS.time")
        } else {
            date(p, key)
        };
        if r.stamp.is_some() {
            r.basis = Some("Last seen in list");
        }
    }
    if r.path.is_none() {
        r.note = Some("No resolvable local bookmark".into());
    }
    let title = match kind {
        "folder" => "Recent Finder folder",
        "application" => "Recent application",
        "favorite" => "Finder favorite",
        "server" => "Recent server reference",
        _ => "Recent document",
    };
    s.emit(loc, kind, title, &r)
}
fn list_kind(file: &str) -> &'static str {
    let n = file.to_ascii_lowercase();
    if n.contains("favorite") {
        "favorite"
    } else if n.contains("recentapplications") {
        "application"
    } else if n.contains("recentservers") || n.contains("recenthosts") {
        "server"
    } else if n.contains("recentfolders") {
        "folder"
    } else {
        "recent"
    }
}
fn shared(s: &Source, path: &Path) -> Result<()> {
    let file = name(path)?;
    let app = path
        .parent()
        .filter(|p| p.ends_with("com.apple.LSSharedFileList.ApplicationRecentDocuments"))
        .and_then(|_| path.file_stem()?.to_str().and_then(clean));
    let d = Value::Dictionary(plist(File::open(path)?)?);
    let mut recognized = false;
    for (i, root) in archive_roots(&d)?.iter().enumerate() {
        let Some(items) = root
            .as_dictionary()
            .and_then(|d| d.get("items"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        recognized = true;
        for (j, v) in items.iter().enumerate() {
            if let Some(item) = v.as_dictionary() {
                reference(
                    s,
                    &format!("root[{i}]/items[{j}]"),
                    item,
                    list_kind(file),
                    app.clone(),
                )?;
            }
        }
    }
    ensure!(recognized, "Unsupported recent items archive");
    Ok(())
}
fn preferences(s: &Source, path: &Path) -> Result<()> {
    let d = plist(File::open(path)?)?;
    match name(path)? {
        "com.apple.spotlight.Shortcuts" | "com.apple.Spotlight.plist" => {
            let entries = d
                .get("UserShortcuts")
                .and_then(Value::as_dictionary)
                .unwrap_or(&d);
            for (i, (key, v)) in entries.iter().enumerate() {
                let Some(entry) = v.as_dictionary() else {
                    continue;
                };
                if !["LAST_USED", "URL", "PATH", "DISPLAY_NAME", "IDENTIFIER"]
                    .iter()
                    .any(|k| entry.contains_key(k))
                {
                    continue;
                }
                let (stamp, raw) = date(entry, "LAST_USED");
                let r = Item {
                    path: ["URL", "PATH"]
                        .iter()
                        .find_map(|k| plist_path(entry.get(k)?)),
                    query: clean(key),
                    label: text(entry, "DISPLAY_NAME"),
                    identifier: text(entry, "IDENTIFIER"),
                    basis: stamp.as_ref().map(|_| "Shortcut last used"),
                    stamp,
                    raw,
                    ..Item::default()
                };
                s.emit(
                    &format!("Shortcut[{i}]"),
                    "shortcut",
                    "Spotlight shortcut",
                    &r,
                )?;
            }
        }
        "com.apple.recentitems.plist" => {
            for key in ["RecentApplications", "RecentDocuments", "RecentServers"] {
                if let Some(a) = d
                    .get(key)
                    .and_then(Value::as_dictionary)
                    .and_then(|v| v.get("CustomListItems"))
                    .and_then(Value::as_array)
                {
                    for (i, v) in a.iter().enumerate() {
                        if let Some(entry) = v.as_dictionary() {
                            reference(
                                s,
                                &format!("{key}/CustomListItems[{i}]"),
                                entry,
                                list_kind(key),
                                None,
                            )?;
                        }
                    }
                }
            }
        }
        "com.apple.finder.plist" | ".GlobalPreferences.plist" => {
            for key in [
                "FXRecentFolders",
                "NSNavRecentPlaces",
                "SGTRecentFileSearches",
            ] {
                if let Some(a) = d.get(key).and_then(Value::as_array) {
                    for (i, v) in a.iter().enumerate() {
                        let loc = format!("{key}[{i}]");
                        if key == "NSNavRecentPlaces" {
                            if let Some(path) = plist_path(v) {
                                s.emit(
                                    &loc,
                                    "place",
                                    "Recent file dialog location",
                                    &Item {
                                        path: Some(path),
                                        ..Item::default()
                                    },
                                )?;
                            }
                        } else if let Some(entry) = v.as_dictionary() {
                            if key == "FXRecentFolders" {
                                reference(s, &loc, entry, "folder", None)?;
                            } else if let Some(query) = text(entry, "name") {
                                s.emit(
                                    &loc,
                                    "search",
                                    "Finder search",
                                    &Item {
                                        query: Some(query),
                                        ..Item::default()
                                    },
                                )?;
                            }
                        }
                    }
                }
            }
        }
        _ => bail!("Unsupported Mac file activity input"),
    }
    Ok(())
}

// Finder can retain Put Back metadata when an item is no longer present.
// Match the exact captured name only. Never follow a stored destination.
fn trash(s: &Source, dir: &Path) -> Result<()> {
    let mut entries = BTreeMap::<String, Item>::new();
    let mut issue = None;
    for entry in walkdir::WalkDir::new(dir).follow_links(false) {
        let entry = entry?;
        let ty = entry.file_type();
        if !ty.is_file() {
            continue;
        }
        let file = entry
            .path()
            .strip_prefix(dir)?
            .to_str()
            .context("Non-Unicode Trash item")?
            .replace('\\', "/");
        if entry.depth() > 1 && name(entry.path())? == ".DS_Store" {
            continue;
        }
        if file == ".DS_Store" {
            let parsed = bounded(entry.path(), atlas_dsstore::MAX_FILE as u64)
                .and_then(|b| Ok(atlas_dsstore::Store::parse(&b)?));
            let store = match parsed {
                Ok(store) => store,
                Err(e) => {
                    issue = Some(format!("Unreadable Trash metadata: {e}"));
                    continue;
                }
            };
            for rec in store.records() {
                let atlas_dsstore::Value::Text(val) = &rec.value else {
                    continue;
                };
                if !matches!(&rec.code, b"ptbL" | b"ptbN") {
                    continue;
                }
                let Some(file) = leaf(&rec.name) else {
                    continue;
                };
                let r = entries.entry(file).or_default();
                if rec.code == *b"ptbL" {
                    r.folder = Some(val.to_owned())
                } else {
                    r.original_name = Some(val.to_owned())
                }
            }
        } else if name(entry.path())? != ".localized" && !name(entry.path())?.starts_with("._") {
            entries.entry(file).or_default().size = Some(entry.metadata()?.len());
        }
    }
    if let Some(msg) = issue {
        s.warning(&msg)?;
    }
    let base = if dir.ends_with(".Trash") {
        s.account.as_deref().map(|a| {
            if dir.ends_with("var/root/.Trash") {
                "/var/root/.Trash".into()
            } else {
                format!("/Users/{a}/.Trash")
            }
        })
    } else {
        Some(format!("/.Trashes/{}", name(dir)?))
    };
    let parents = entries
        .iter()
        .filter_map(|(file, r)| {
            let folder = visible(r.folder.as_deref()?)?;
            let original = leaf(r.original_name.as_deref()?)?;
            Some((
                file.clone(),
                format!("{}/{original}", folder.trim_end_matches('/')),
            ))
        })
        .collect::<BTreeMap<_, _>>();
    for (file, mut r) in entries {
        let present = r.size.is_some();
        let meta = r.folder.is_some() || r.original_name.is_some();
        r.label = Some(file.clone());
        if let Some((top, tail)) = file.split_once('/') {
            if let Some(dir) = parents.get(top) {
                r.original = visible(&format!("{dir}/{tail}"));
                r.note =
                    Some("Original path inferred from the parent folder's Put Back record".into());
            }
        }
        r.path = base.as_ref().and_then(|v| visible(&format!("{v}/{file}")));
        if let (Some(dir), Some(orig)) = (
            r.folder.as_deref().and_then(visible),
            r.original_name.as_deref().and_then(leaf),
        ) {
            r.original = visible(&format!("{}/{orig}", dir.trim_end_matches('/')));
        }
        let locator = if meta || r.note.is_some() {
            format!(".DS_Store / {file} / Put Back")
        } else {
            file
        };
        if present {
            s.emit(&locator, "trash", "File present in Trash", &r)?;
        } else {
            s.emit(&locator, "putback", "Finder Put Back metadata", &r)?;
        }
    }
    Ok(())
}
impl Source<'_> {
    fn warning(&self, note: &str) -> Result<()> {
        eprintln!("{note}");
        self.emit(
            "Parser coverage",
            "warning",
            "File activity coverage warning",
            &Item {
                note: Some(note.to_owned()),
                ..Item::default()
            },
        )
    }
}
fn index(s: &Source, path: &Path) -> Result<()> {
    // The store reader holds the decoded records in memory. Bound the combined input.
    let bytes = bounded(path, 512 << 20)?;
    let mut remaining = (768 << 20) - bytes.len() as u64;
    let mut files = Vec::new();
    for file in spotlight::STREAMS_MAP_FILES {
        let p = path.with_file_name(file);
        match p.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
            Ok(m) => ensure!(m.is_file(), "Expected an ordinary Spotlight map"),
        }
        let b = bounded(&p, remaining)?;
        remaining -= b.len() as u64;
        files.push((file, b));
    }
    let maps = files
        .iter()
        .map(|(k, b)| (*k, b.as_slice()))
        .collect::<Vec<_>>();
    let store = spotlight::read_store(&bytes, &maps)?;
    if !store.problems.is_empty() {
        s.warning(&format!(
            "{} Spotlight issues. {}",
            store.problems.len(),
            store
                .problems
                .iter()
                .take(4)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(" / ")
        ))?;
    }
    let per_user = path.ancestors().any(|p| p.ends_with("CoreSpotlight"));
    let missing_maps = store.problems.iter().any(|m| m.contains("is missing"));
    for (n, item) in store.items.into_iter().enumerate() {
        let mut times = BTreeMap::<&str, Vec<String>>::new();
        for (kind, t) in item.times() {
            if let Some(v) = t.to_iso8601() {
                times.entry(kind).or_default().push(v);
            }
        }
        // One timeline entry per indexed item. Keep each date and its meaning in the source.
        let (basis, raw) = [
            "used",
            "downloaded",
            "added",
            "modified",
            "created",
            "updated",
        ]
        .iter()
        .find_map(|k| Some((Some(*k), times.get(k)?.iter().max().cloned())))
        .unwrap_or_default();
        let stamp = raw
            .as_deref()
            .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
            .and_then(|t| forensic(Some(t.to_utc())));
        let size = match item
            .get("kMDItemFSSize")
            .or_else(|| item.get("_kMDItemFileSize"))
        {
            Some(spotlight::Value::Integer(n)) if *n <= i64::MAX as u64 => Some(*n),
            _ => None,
        };
        let r = Item {
            // Missing attribute maps can leave unnamed components. Never
            // collapse a missing leaf into a reference to the parent.
            path: item
                .path
                .as_deref()
                .filter(|v| {
                    if missing_maps {
                        return false;
                    }
                    if *v == "/" {
                        return item.id == 2 && (item.parent_id == 1 || item.parent_id == u64::MAX);
                    }
                    !v.ends_with('/')
                        && !v.split('/').any(|part| part == "(null)")
                        && item
                            .name()
                            .is_some_and(|n| leaf(n).is_some() && v.rsplit('/').next() == Some(n))
                })
                .and_then(visible),
            label: item.name().and_then(clean),
            file_id: Some(item.id.to_string()),
            parent_id: Some(item.parent_id.to_string()),
            identifier: Some(item.item_id.to_string()),
            content: item.content_type().or_else(|| item.kind()).and_then(clean),
            origin: item.where_froms().into_iter().find_map(clean),
            size,
            dates: (!times.is_empty())
                .then(|| serde_json::to_string(&times))
                .transpose()?,
            stamp,
            raw,
            basis,
            ..Item::default()
        };
        let loc = format!("Record {n} / item {} / file {}", item.item_id, item.id);
        let label = match basis {
            Some("used") => "Spotlight last use",
            Some("downloaded") => "Spotlight download",
            Some("added") => "Spotlight date added",
            Some("modified") => "Spotlight file modified",
            Some("created") => "Spotlight file created",
            Some("updated") => "Spotlight index updated",
            _ => "Spotlight item",
        };
        s.emit(&loc, if per_user { "core" } else { "index" }, label, &r)?;
    }
    Ok(())
}
pub fn parse(input: &Path, out: &Path) -> Result<usize> {
    let info = input.symlink_metadata()?;
    ensure!(
        info.is_file() || info.is_dir(),
        "Expected a regular file or collected Trash directory"
    );
    let path = input.canonicalize()?;
    let file = name(&path)?;
    if info.is_dir() {
        ensure!(
            trash_dir(&path),
            "Choose a .Trash folder or a numeric .Trashes subfolder"
        );
        ensure!(
            !out.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .canonicalize()?
                .starts_with(&path),
            "Choose an output outside the Trash collection"
        );
    }
    staged_output(out, |db| {
        db.execute_batch("CREATE TABLE macos_files(
            scope TEXT,source_path TEXT,source_locator TEXT,kind TEXT,summary TEXT,account TEXT,
            target_path TEXT,label TEXT,application TEXT,search_text TEXT,time_utc TEXT,original_time TEXT,
            time_basis TEXT,identifier TEXT,original_path TEXT,put_back_folder TEXT,put_back_name TEXT,size_bytes INTEGER,
            file_id TEXT,parent_id TEXT,content_type TEXT,index_dates TEXT,download_origin TEXT,note TEXT,in_trash INTEGER);")?;
        let s = Source::new(db, &path)?;
        if info.is_dir() {
            trash(&s, &path)?
        } else if spotlight::is_store_name(file) {
            index(&s, &path)?
        } else if ["sfl2", "sfl3", "sfl4"].iter().any(|ext| {
            path.extension()
                .is_some_and(|v| v.eq_ignore_ascii_case(ext))
        }) {
            shared(&s, &path)?
        } else {
            preferences(&s, &path)?
        }
        Ok(db.query_row("SELECT count(*) FROM macos_files", [], |r| r.get(0))?)
    })
}
