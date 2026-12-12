use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;

use sutram_fs::{
    DetectConfidence, EntryKind, FileSystem, FsEntry, FsEntryStatus, FsError, FsInfo, FsParser,
    MountOptions, Result, Timestamps,
};
use sutram_io::ByteSource;

use crate::budget::WalkWork;
use crate::data::FileData;
use crate::inode::{Inode, Layout};
use crate::superblock::{SuperBlock, MAX_BLOCK_SIZE};
use crate::walk::Walk;

/// Parser entry point for EROFS images.
pub struct ErofsParser;

impl FsParser for ErofsParser {
    fn name(&self) -> &'static str {
        "erofs"
    }

    fn detect(&self, src: &dyn ByteSource) -> DetectConfidence {
        SuperBlock::detect(src)
    }

    fn mount_with(
        &self,
        src: Arc<dyn ByteSource>,
        opts: &MountOptions,
    ) -> Result<Box<dyn FileSystem>> {
        Ok(Box::new(ErofsFs::mount(src, opts.clone())?))
    }
}

/// A mounted, read-only EROFS volume.
pub struct ErofsFs {
    pub(crate) src: Arc<dyn ByteSource>,
    pub(crate) sb: SuperBlock,
    pub(crate) opts: MountOptions,
    pub(crate) root: Inode,
}

impl ErofsFs {
    /// Validate the superblock and the root inode without scanning the tree.
    pub fn mount(src: Arc<dyn ByteSource>, opts: MountOptions) -> Result<Self> {
        let sb = SuperBlock::read(src.as_ref())?;
        if opts.strict {
            sb.require_complete()?;
        }
        let root = Inode::read(src.as_ref(), &sb, sb.root_nid, sb.meta_offset)?;
        if root.kind != EntryKind::Directory || root.size == 0 {
            return Err(FsError::corrupt(
                root.offset,
                "EROFS root is not a nonempty directory",
            ));
        }
        FileData::new(src.as_ref(), &sb, &root)?;
        Ok(Self {
            src,
            sb,
            opts,
            root,
        })
    }

    pub(crate) fn inode(&self, nid: u64, reference: u64) -> Result<Inode> {
        Inode::read(self.src.as_ref(), &self.sb, nid, reference)
    }

    pub(crate) fn entry(
        &self,
        inode: &Inode,
        data: &FileData,
        path: String,
        name: String,
        offset: u64,
        work: &mut WalkWork,
    ) -> Result<FsEntry> {
        let src = self.src.as_ref();
        let mut meta = HashMap::from([
            ("inode_offset".into(), format!("{:#x}", inode.offset)),
            ("mode".into(), format!("{:#x}", inode.mode)),
            ("uid".into(), inode.uid.to_string()),
            ("gid".into(), inode.gid.to_string()),
            ("links_count".into(), inode.nlink.to_string()),
            ("mapping".into(), inode.layout.name().into()),
            ("erofs_mtime_nsec".into(), inode.mtime_nsec.to_string()),
        ]);
        let provenance = data.ranges(src, self.opts.strict, &mut work.traversal)?;
        if provenance.truncated {
            meta.insert("erofs_data_status".into(), "truncated".into());
        }
        let mut magic = None;
        if inode.kind == EntryKind::File && self.opts.check_magic && inode.size != 0 {
            let mut header = [0; MAX_BLOCK_SIZE];
            let expected = inode.size.min(header.len() as u64) as usize;
            let optional = !self.opts.strict && matches!(inode.layout, Layout::Compressed { .. });
            let budget = if optional {
                &mut work.compressed_previews
            } else {
                &mut work.traversal
            };
            let status = if optional && budget.exhausted() {
                Some("skipped_work_limit")
            } else {
                match data.preview(src, &mut header[..expected], budget) {
                    Ok(read) => {
                        magic = Some(sutram_magic::check_entry(&name, &header[..read]));
                        None
                    }
                    Err(FsError::Truncated { .. }) if !self.opts.strict => {
                        meta.insert("erofs_data_status".into(), "truncated".into());
                        None
                    }
                    Err(FsError::Unsupported { .. }) if optional && budget.exhausted() => {
                        Some("skipped_work_limit")
                    }
                    Err(FsError::Unsupported { .. }) if optional => Some("unsupported"),
                    Err(FsError::Corrupt { .. }) if optional => Some("corrupt"),
                    Err(err) => return Err(err),
                }
            };
            if let Some(status) = status {
                meta.insert("erofs_preview_status".into(), status.into());
            }
        } else if inode.kind == EntryKind::Symlink {
            if inode.size == 0 || inode.size >= MAX_BLOCK_SIZE as u64 {
                return Err(FsError::corrupt(
                    inode.offset + 8,
                    "invalid EROFS symlink size",
                ));
            }
            if !provenance.truncated {
                let mut target = [0; MAX_BLOCK_SIZE];
                match data.preview(src, &mut target[..inode.size as usize], &mut work.traversal) {
                    Ok(read) => {
                        let target = &target[..read];
                        if target.contains(&0) {
                            return Err(FsError::corrupt(
                                inode.offset,
                                "EROFS symlink target contains NUL",
                            ));
                        }
                        meta.insert(
                            "symlink_target".into(),
                            String::from_utf8_lossy(target).into_owned(),
                        );
                    }
                    Err(FsError::Truncated { .. }) if !self.opts.strict => {
                        meta.insert("erofs_data_status".into(), "truncated".into());
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(FsEntry {
            path,
            name,
            entry_id: inode.nid,
            kind: inode.kind,
            size: inode.size,
            disk_offset: offset,
            allocated_ranges: provenance.ranges,
            meta,
            magic,
            timestamps: Timestamps {
                modified: Some(inode.mtime.clone()),
                ..Timestamps::default()
            },
            status: FsEntryStatus::Live,
        })
    }

    fn file_data(&self, entry: &FsEntry) -> Result<FileData> {
        let invalid = || FsError::InvalidInput {
            msg: format!("not a matching EROFS regular file: {}", entry.path),
        };
        if entry.kind != EntryKind::File || entry.is_deleted() {
            return Err(invalid());
        }
        let inode = self.inode(entry.entry_id, entry.disk_offset)?;
        if inode.kind != entry.kind || inode.size != entry.size {
            return Err(invalid());
        }
        // Reconstruct the logical mapping rather than trusting caller-provided
        // ranges (which cannot represent logical hole positions alone).
        FileData::new(self.src.as_ref(), &self.sb, &inode)
    }
}

impl FileSystem for ErofsFs {
    fn fs_type(&self) -> String {
        "EROFS".into()
    }

    fn info(&self) -> FsInfo {
        FsInfo {
            fs_type: self.fs_type(),
            label: self.sb.label.clone(),
            uuid: self.sb.uuid.clone(),
            block_size: self.sb.block_size,
            total_blocks: self.sb.blocks,
            total_nodes: Some(self.sb.nodes),
            free_blocks: None,
            meta: HashMap::from([
                ("erofs_epoch".into(), self.sb.epoch.to_string()),
                (
                    "erofs_acquired_bytes".into(),
                    self.sb.acquired_len.to_string(),
                ),
                (
                    "erofs_volume_truncated".into(),
                    (self.sb.acquired_len < self.sb.volume_len).to_string(),
                ),
                (
                    "erofs_superblock_checksum".into(),
                    self.sb.checksum.name().into(),
                ),
                ("feature_compat".into(), format!("{:#x}", self.sb.compat)),
                (
                    "feature_incompat".into(),
                    format!("{:#x}", self.sb.incompat),
                ),
            ]),
        }
    }

    fn source(&self) -> Arc<dyn ByteSource> {
        self.src.clone()
    }

    fn walk(&self) -> Box<dyn Iterator<Item = Result<FsEntry>> + Send + '_> {
        Box::new(Walk::new(self))
    }

    fn read_file(&self, entry: &FsEntry) -> Result<Box<dyn Read + Send>> {
        Ok(Box::new(
            self.file_data(entry)?.into_reader(self.src.clone()),
        ))
    }

    fn read_file_at(&self, entry: &FsEntry, file_offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.file_data(entry)?
            .read_at(self.src.as_ref(), file_offset, buf)
    }
}
