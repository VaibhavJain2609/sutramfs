//! Path / entry-id resolution shared by the CLI and the daemon.
//!
//! A walk can contain several entries for one path (a live file plus
//! deleted or orphaned remnants). Resolution is deterministic: live
//! entries win, deleted ones are used only when no live entry matches,
//! and more than one candidate at the winning tier is reported as
//! ambiguous instead of silently picking the first.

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
    let t = fs.info().fs_type.to_ascii_lowercase();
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
            Query::EntryId(_) => Vec::new(),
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
