//! Depth-first walk, keeping only one directory block per active ancestor.

use std::collections::HashSet;

use sutram_fs::{util, EntryKind, FsEntry, FsError, Result};

use crate::budget::{WalkBudget, WalkWork};
use crate::data::FileData;
use crate::dirent::{self, Dirent, RECORD_SIZE};
use crate::fs::ErofsFs;
use crate::inode::Inode;
use crate::superblock::MAX_BLOCK_SIZE;

const MAX_DIR_DEPTH: usize = 256;
const MAX_DIRECTORY_NIDS: usize = 262_144;

struct Directory {
    data: FileData,
    size: u64,
    inode_offset: u64,
    nid: u64,
    parent: u64,
    path_len: usize,
    next_block: u64,
    buffer: Box<[u8; MAX_BLOCK_SIZE]>,
    filled: usize,
    disk: u64,
    record: usize,
    name_area: usize,
    dots: u8,
}

impl Directory {
    fn new(inode: &Inode, data: FileData, parent: u64, path_len: usize) -> Self {
        Self {
            data,
            size: inode.size,
            inode_offset: inode.offset,
            nid: inode.nid,
            parent,
            path_len,
            next_block: 0,
            buffer: Box::new([0; MAX_BLOCK_SIZE]),
            filled: 0,
            disk: 0,
            record: 0,
            name_area: 0,
            dots: 0,
        }
    }

    fn next(&mut self, fs: &ErofsFs, budget: &mut WalkBudget) -> Result<Option<Dirent>> {
        loop {
            if self.record == self.name_area {
                if self.next_block >= self.size {
                    return Ok(None);
                }
                budget.charge(self.inode_offset)?;
                let pos = self.next_block;
                self.filled = (self.size - pos).min(fs.sb.block_size) as usize;
                self.next_block += self.filled as u64;
                let bytes = &mut self.buffer[..self.filled];
                self.disk = match self.data.directory_block(fs.src.as_ref(), pos, bytes) {
                    Ok(disk) => disk,
                    Err((next, err)) => {
                        // No new mapping or backing bytes exist for this span.
                        self.next_block = next;
                        return Err(err);
                    }
                };
                let area = dirent::name_area(bytes, self.disk)?;
                self.record = 0;
                self.name_area = area;
            }
            let record = self.record;
            budget.charge(self.disk + record as u64)?;
            self.record += RECORD_SIZE;
            let entry = dirent::decode(
                &self.buffer[..self.filled],
                self.disk,
                self.name_area,
                record,
            )?;
            let (bit, expected) = match entry.name.as_str() {
                "." => (1, self.nid),
                ".." => (2, self.parent),
                _ => return Ok(Some(entry)),
            };
            if self.dots & bit != 0 || entry.nid != expected || !matches!(entry.file_type, 0 | 2) {
                return Err(FsError::corrupt(
                    entry.offset,
                    "invalid or repeated EROFS dot entry",
                ));
            }
            self.dots |= bit;
        }
    }
}

pub(crate) struct Walk<'a> {
    fs: &'a ErofsFs,
    dirs: Vec<Directory>,
    seen_dirs: HashSet<u64>,
    work: WalkWork,
    path: String,
    started: bool,
    finished: bool,
}

impl<'a> Walk<'a> {
    pub(crate) fn new(fs: &'a ErofsFs) -> Self {
        Self::with_budget(fs, WalkBudget::LIMIT)
    }

    fn with_budget(fs: &'a ErofsFs, remaining: u64) -> Self {
        Self {
            fs,
            dirs: Vec::new(),
            seen_dirs: HashSet::new(),
            work: WalkWork::new(remaining),
            path: "/".into(),
            started: false,
            finished: false,
        }
    }

    fn start(&mut self) -> Result<FsEntry> {
        let root = &self.fs.root;
        let data = FileData::new(self.fs.src.as_ref(), &self.fs.sb, root)?;
        let entry = self.fs.entry(
            root,
            &data,
            self.path.clone(),
            "/".into(),
            root.offset,
            &mut self.work,
        );
        if self.can_descend(&entry) {
            self.seen_dirs.insert(root.nid);
            self.dirs
                .push(Directory::new(root, data, root.nid, self.path.len()));
        }
        entry
    }

    fn can_descend(&self, entry: &Result<FsEntry>) -> bool {
        entry.is_ok()
            || !self.fs.opts.strict
                && matches!(entry, Err(FsError::Io(_) | FsError::Corrupt { .. }))
    }

    fn child(&mut self, parent: u64, dirent: Dirent) -> Result<FsEntry> {
        self.work.traversal.charge(dirent.offset)?;
        let inode = self.fs.inode(dirent.nid, dirent.offset)?;
        if !dirent::matches_mode(dirent.file_type, inode.mode) {
            return Err(FsError::corrupt(
                dirent.offset + 10,
                "EROFS dirent file type disagrees with inode mode",
            ));
        }
        let is_dir = inode.kind == EntryKind::Directory;
        if is_dir {
            if self.seen_dirs.contains(&inode.nid) {
                return Err(FsError::corrupt(
                    dirent.offset,
                    "EROFS directory cycle or repeated directory NID",
                ));
            }
            if self.seen_dirs.len() >= MAX_DIRECTORY_NIDS {
                return Err(FsError::unsupported(format!(
                    "EROFS walk exceeds {MAX_DIRECTORY_NIDS} directory NIDs at {:#x}",
                    dirent.offset
                )));
            }
            if self.dirs.len() >= MAX_DIR_DEPTH {
                return Err(FsError::unsupported(format!(
                    "EROFS directory depth exceeds {MAX_DIR_DEPTH} at {:#x}",
                    dirent.offset
                )));
            }
        }
        let data = FileData::new(self.fs.src.as_ref(), &self.fs.sb, &inode)?;
        let path = util::join_path(&self.path, &dirent.name);
        let path_len = path.len();
        if is_dir {
            self.path.clone_from(&path);
        }
        let entry = self.fs.entry(
            &inode,
            &data,
            path,
            dirent.name,
            dirent.offset,
            &mut self.work,
        );
        if is_dir && self.can_descend(&entry) {
            self.seen_dirs.insert(inode.nid);
            self.dirs
                .push(Directory::new(&inode, data, parent, path_len));
        }
        entry
    }

    fn advance(&mut self) -> Option<Result<FsEntry>> {
        if !self.started {
            self.started = true;
            return Some(self.start());
        }
        loop {
            let current = self.dirs.last_mut()?;
            self.path.truncate(current.path_len);
            let parent = current.nid;
            match current.next(self.fs, &mut self.work.traversal) {
                Ok(Some(dirent)) => return Some(self.child(parent, dirent)),
                Ok(None) => {
                    self.dirs.pop();
                }
                Err(err) => return Some(Err(err)),
            }
        }
    }
}

impl Iterator for Walk<'_> {
    type Item = Result<FsEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        let item = self.advance();
        if item.is_none()
            || self.work.traversal.exhausted()
            || (self.fs.opts.strict && matches!(item, Some(Err(_))))
        {
            self.finished = true;
        }
        item
    }
}

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use sutram_fs::MountOptions;
    use sutram_io::into_arc;

    #[test]
    fn walk_budget_charges_dot_records_and_exhaustion_is_terminal() {
        let fs = ErofsFs::mount(into_arc(fixture::image()), MountOptions::default()).unwrap();
        let mut walk = Walk::with_budget(&fs, 4); // root map, block, `.` and `..`
        assert_eq!(walk.next().unwrap().unwrap().path, "/");
        assert!(matches!(
            walk.next(),
            Some(Err(FsError::Unsupported { .. }))
        ));
        assert!(walk.next().is_none());
    }
}
