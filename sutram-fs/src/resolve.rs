//! Path / entry-id resolution shared by the CLI and the daemon.
//!
//! A walk can contain several entries for one path (a live file plus
//! deleted or orphaned remnants). Resolution is deterministic: live
//! entries win, deleted ones are used only when no live entry matches,
//! and more than one candidate at the winning tier is reported as
//! ambiguous instead of silently picking the first.

use std::{collections::HashMap, sync::Arc};

use crate::{FileSystem, FsEntry, FsError};

/// How the caller addresses an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query<'a> {
    /// Full path as reported by the walk.
    Path(&'a str),
    /// Bare name in any directory (explicit opt-in).
    Name(&'a str),
    /// `FsEntry::entry_id`.
    EntryId(u64),
    /// An explicitly selected record. IDs can be reused, and hard links can
    /// share metadata, so match the offset, state and exact path as well.
    EntryRecord { id: u64, disk_offset: u64, deleted: bool, path: &'a str },
}

/// Why resolution failed.
#[derive(Debug)]
pub enum ResolveError {
    /// Nothing matched.
    NotFound,
    /// Several entries tie at the winning tier.
    Ambiguous(Vec<FsEntry>),
}

/// A successful resolution plus any walk errors met on the way (the
/// caller decides how loudly to report them).
#[derive(Debug)]
pub struct Resolved {
    pub entry: FsEntry,
    pub walk_errors: Vec<FsError>,
}

/// Filesystems whose own lookup rules ignore case.
fn case_insensitive(fs: &dyn FileSystem) -> bool {
    let t = fs.fs_type().to_ascii_lowercase();
    ["fat", "exfat", "hfs", "ntfs"].iter().any(|p| t.contains(p))
}

/// Resolve `q` against `fs.walk()`. Returns the entry and walk errors, or
/// `Err((error, walk_errors))` so errors are never discarded.
pub fn resolve(
    fs: &dyn FileSystem,
    q: &Query<'_>,
) -> Result<Resolved, (ResolveError, Vec<FsError>)> {
    let mut all = Vec::new();
    let mut walk_errors = Vec::new();
    for item in fs.walk() {
        match item {
            Ok(e) => all.push(e),
            Err(e) => walk_errors.push(e),
        }
    }
    let exact = |e: &FsEntry| match q {
        Query::Path(p) => e.path == *p,
        Query::Name(n) => e.name == *n,
        Query::EntryId(id) => e.entry_id == *id,
        Query::EntryRecord { id, disk_offset, deleted, path } => {
            e.entry_id == *id && e.disk_offset == *disk_offset && e.is_deleted() == *deleted && e.path == *path
        }
    };
    let mut hits: Vec<FsEntry> = all.iter().filter(|e| exact(e)).cloned().collect();
    if hits.is_empty() && case_insensitive(fs) {
        let fold = |s: &str| s.to_lowercase();
        hits = match q {
            Query::Path(p) => {
                let p = fold(p);
                all.iter().filter(|e| fold(&e.path) == p).cloned().collect()
            }
            Query::Name(n) => {
                let n = fold(n);
                all.iter().filter(|e| fold(&e.name) == n).cloned().collect()
            }
            Query::EntryId(_) | Query::EntryRecord { .. } => Vec::new(),
        };
    }
    let (live, dead): (Vec<_>, Vec<_>) = hits.into_iter().partition(|e| !e.is_deleted());
    let mut tier = if live.is_empty() { dead } else { live };
    match tier.len() {
        0 => Err((ResolveError::NotFound, walk_errors)),
        1 => Ok(Resolved {
            entry: tier.remove(0),
            walk_errors,
        }),
        _ => Err((ResolveError::Ambiguous(tier), walk_errors)),
    }
}

/// Candidates kept for a batch ambiguity report. Matches beyond this are
/// counted but not retained, so a name shared by many entries (or queried
/// many times) cannot grow memory or diagnostics without bound.
pub const AMBIGUITY_SAMPLE: usize = 32;

/// Per-query batch outcome. Duplicate requests share one resolution (the
/// `Arc`s are cloned, never the candidates).
#[derive(Debug, Clone)]
pub enum BatchResolution {
    Found(Arc<FsEntry>),
    NotFound,
    /// `count` candidates tie at the winning tier; `sample` holds the first
    /// [`AMBIGUITY_SAMPLE`] of them in walk order.
    Ambiguous {
        count: usize,
        sample: Arc<[Arc<FsEntry>]>,
    },
}

/// Candidates at a single lookup tier (exact or folded), in walk order.
#[derive(Default)]
struct Hits {
    live: bool,
    count: usize,
    entries: Vec<Arc<FsEntry>>,
}

impl Hits {
    fn push(&mut self, entry: &Arc<FsEntry>) {
        if entry.is_deleted() {
            if self.live {
                return;
            }
        } else if !self.live {
            self.entries.clear();
            self.count = 0;
            self.live = true;
        }
        self.count += 1;
        if self.entries.len() < AMBIGUITY_SAMPLE {
            self.entries.push(Arc::clone(entry));
        }
    }
}

fn finish_index<K: Eq + std::hash::Hash>(index: HashMap<K, Hits>) -> HashMap<K, BatchResolution> {
    index
        .into_iter()
        .map(|(key, Hits { count, mut entries, .. })| {
            let resolution = match count {
                0 => BatchResolution::NotFound,
                1 => BatchResolution::Found(entries.pop().expect("one matching entry")),
                _ => BatchResolution::Ambiguous { count, sample: entries.into() },
            };
            (key, resolution)
        })
        .collect()
}

/// Resolve a batch in input order with one walk, retaining only matching
/// entries. Walk errors apply to the whole batch and are returned once, in
/// walk order. Empty batches do not walk.
pub fn resolve_many(
    fs: &dyn FileSystem,
    queries: &[Query<'_>],
) -> (Vec<BatchResolution>, Vec<FsError>) {
    resolve_many_cancellable(fs, queries, || false).expect("uncancellable batch")
}

/// Like [`resolve_many`], but returns `None` on cancellation instead of
/// reporting partial results. Checks before opening the walk and before
/// each iterator advance; an in-progress parser call cannot be interrupted.
pub fn resolve_many_cancellable(
    fs: &dyn FileSystem,
    queries: &[Query<'_>],
    cancelled: impl Fn() -> bool,
) -> Option<(Vec<BatchResolution>, Vec<FsError>)> {
    if cancelled() {
        return None;
    }
    if queries.is_empty() {
        return Some((Vec::new(), Vec::new()));
    }

    let mut paths: HashMap<&str, Hits> = HashMap::new();
    let mut names: HashMap<&str, Hits> = HashMap::new();
    let mut ids: HashMap<u64, Hits> = HashMap::new();
    let mut records: HashMap<&str, HashMap<(u64, u64, bool), Hits>> = HashMap::new();
    let mut folded_paths: HashMap<String, Hits> = HashMap::new();
    let mut folded_names: HashMap<String, Hits> = HashMap::new();
    let fold = queries.iter().any(|q| matches!(q, Query::Path(_) | Query::Name(_))) && case_insensitive(fs);
    for q in queries {
        match *q {
            Query::Path(path) => {
                paths.entry(path).or_default();
                if fold {
                    folded_paths.entry(path.to_lowercase()).or_default();
                }
            }
            Query::Name(name) => {
                names.entry(name).or_default();
                if fold {
                    folded_names.entry(name.to_lowercase()).or_default();
                }
            }
            Query::EntryId(id) => {
                ids.entry(id).or_default();
            }
            Query::EntryRecord { id, disk_offset, deleted, path } => {
                records.entry(path).or_default().entry((id, disk_offset, deleted)).or_default();
            }
        }
    }

    if cancelled() {
        return None;
    }
    let mut walk_errors = Vec::new();
    let mut walk = fs.walk();
    loop {
        if cancelled() {
            return None;
        }
        let Some(item) = walk.next() else { break };
        let entry = match item {
            Ok(entry) => entry,
            Err(err) => {
                walk_errors.push(err);
                continue;
            }
        };
        let targets = [
            paths.get_mut(entry.path.as_str()),
            names.get_mut(entry.name.as_str()),
            ids.get_mut(&entry.entry_id),
            records.get_mut(entry.path.as_str()).and_then(|hits| {
                hits.get_mut(&(entry.entry_id, entry.disk_offset, entry.is_deleted()))
            }),
            if folded_paths.is_empty() {
                None
            } else {
                folded_paths.get_mut(&entry.path.to_lowercase())
            },
            if folded_names.is_empty() {
                None
            } else {
                folded_names.get_mut(&entry.name.to_lowercase())
            },
        ];
        if targets.iter().any(Option::is_some) {
            let entry = Arc::new(entry);
            for hits in targets.into_iter().flatten() {
                hits.push(&entry);
            }
        }
    }

    drop(walk);
    if cancelled() {
        return None;
    }
    let (paths, names, ids) = (finish_index(paths), finish_index(names), finish_index(ids));
    let records: HashMap<_, _> = records.into_iter().map(|(path, hits)| (path, finish_index(hits))).collect();
    let (folded_paths, folded_names) = (finish_index(folded_paths), finish_index(folded_names));
    let results = queries
        .iter()
        .map(|q| match *q {
            Query::Path(path) => prefer_exact(&paths, &folded_paths, path).clone(),
            Query::Name(name) => prefer_exact(&names, &folded_names, name).clone(),
            Query::EntryId(id) => ids[&id].clone(),
            Query::EntryRecord { id, disk_offset, deleted, path } => records[path][&(id, disk_offset, deleted)].clone(),
        })
        .collect();
    (!cancelled()).then_some((results, walk_errors))
}

fn prefer_exact<'a>(
    exact: &'a HashMap<&str, BatchResolution>,
    folded: &'a HashMap<String, BatchResolution>,
    key: &str,
) -> &'a BatchResolution {
    let hits = &exact[key];
    if matches!(hits, BatchResolution::NotFound) && !folded.is_empty() {
        &folded[&key.to_lowercase()]
    } else {
        hits
    }
}
