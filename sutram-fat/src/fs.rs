//! [`FatFs`] — the mounted filesystem: FAT access, cluster chains,
//! directory-table reading, recovery analysis and the `FileSystem` impl.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::ops::Range;
use std::sync::Arc;

use sutram_fs::util;
use sutram_fs::{
    DetectConfidence, EntryKind, FsEntry, FsError, FsInfo, FsParser, FileSystem, MountOptions,
    RecoveryState, Result,
};
use sutram_io::ByteSource;

use crate::boot::{BootSector, FatType};
use crate::dirent;
use crate::walk::{DirLoc, Walk};

/// The parser entry point — stateless, cheap to construct.
///
/// ```
/// use sutram_fat::FatParser;
/// use sutram_fs::FsParser;
/// let p = FatParser;
/// assert_eq!(p.name(), "fat");
/// ```
pub struct FatParser;

impl FsParser for FatParser {
    fn name(&self) -> &'static str {
        "fat"
    }

    fn detect(&self, src: &dyn ByteSource) -> DetectConfidence {
        BootSector::detect(src)
    }

    fn mount_with(
        &self,
        src: Arc<dyn ByteSource>,
        opts: &MountOptions,
    ) -> Result<Box<dyn FileSystem>> {
        Ok(Box::new(FatFs::mount(src, opts.clone())?))
    }
}

/// A mounted FAT12/16/32 volume.
pub struct FatFs {
    pub(crate) src: Arc<dyn ByteSource>,
    pub(crate) bs: BootSector,
    pub(crate) opts: MountOptions,
    /// Clusters claimed by *live* entries → owning path. Built once at
    /// mount by a metadata-only scan; drives deleted-overwrite analysis
    /// and orphan detection. Each owner path is shared across its clusters.
    pub(crate) live: HashMap<u32, Arc<str>>,
    /// Label found in a root-dir volume-label entry, if any.
    dir_label: Option<String>,
}

impl FatFs {
    pub fn mount(src: Arc<dyn ByteSource>, opts: MountOptions) -> Result<Self> {
        let bs = BootSector::parse(src.as_ref())?;
        let mut fs = FatFs {
            src,
            bs,
            opts,
            live: HashMap::new(),
            dir_label: None,
        };
        fs.scan_live();
        Ok(fs)
    }

    /// Bytes offset + length of cluster `n` (n ≥ 2).
    pub(crate) fn cluster_range(&self, n: u32) -> (u64, u64) {
        let off = self.bs.data_offset + (n as u64 - 2) * self.bs.cluster_size;
        (off, self.bs.cluster_size)
    }

    /// Read one FAT entry (masked to entry width). Returns the raw value —
    /// 0 = free, ≥ EOC = end, `bad` = bad cluster.
    pub(crate) fn fat_entry(&self, cluster: u32) -> Result<u32> {
        let bits = self.bs.fat_type.entry_bits() as u64;
        let byte_off = self.bs.fat_offset + (cluster as u64 * bits) / 8;
        let raw = match self.bs.fat_type {
            FatType::Fat12 => {
                let b = self.src.read_slice(byte_off, 2).map_err(FsError::Io)?;
                if b.len() < 2 {
                    return Err(FsError::truncated(byte_off, 2, b.len() as u64));
                }
                let v = u16::from_le_bytes([b[0], b[1]]) as u32;
                if cluster & 1 == 1 {
                    v >> 4
                } else {
                    v & 0x0FFF
                }
            }
            FatType::Fat16 => {
                let b = self.src.read_slice(byte_off, 2).map_err(FsError::Io)?;
                if b.len() < 2 {
                    return Err(FsError::truncated(byte_off, 2, b.len() as u64));
                }
                u16::from_le_bytes([b[0], b[1]]) as u32
            }
            FatType::Fat32 => {
                let b = self.src.read_slice(byte_off, 4).map_err(FsError::Io)?;
                if b.len() < 4 {
                    return Err(FsError::truncated(byte_off, 4, b.len() as u64));
                }
                u32::from_le_bytes([b[0], b[1], b[2], b[3]]) & 0x0FFF_FFFF
            }
        };
        Ok(raw & self.bs.fat_type.mask())
    }

    /// Follow the FAT chain from `start`, bounded by `max` links
    /// (`usize::MAX` for "whole chain" — the real bound is
    /// `count_of_clusters`, enforced by the visited-set loop guard).
    ///
    /// Stops (without error) at EOC, free (0) or bad markers, loops, and
    /// out-of-range links — all normal on corrupt or partially-reused FATs.
    /// Hard failures (I/O) surface as `Err`.
    pub(crate) fn chain(&self, start: u32, max: usize) -> Result<Vec<u32>> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut c = start;
        while out.len() < max
            && c >= 2
            && c < self.bs.count_of_clusters as u32 + 2
            && seen.insert(c)
        {
            let v = self.fat_entry(c)?;
            if v == self.bs.fat_type.bad() {
                break;
            }
            out.push(c);
            if v >= self.bs.fat_type.eoc() {
                break;
            }
            if v == 0 {
                break; // freed/zeroed link — chain ends here
            }
            c = v;
        }
        Ok(out)
    }

    /// Byte extents for a cluster chain.
    pub(crate) fn chain_ranges(&self, chain: &[u32]) -> Vec<(u64, u64)> {
        chain.iter().map(|&c| self.cluster_range(c)).collect()
    }

    /// Load a directory's raw entry table + a logical→disk offset map.
    ///
    /// Bounded: one directory's bytes at a time.
    #[allow(clippy::type_complexity)]
    pub(crate) fn read_dir(&self, loc: &DirLoc) -> Result<(Vec<u8>, Vec<(u64, u64, u64)>)> {
        match *loc {
            DirLoc::RootRegion => {
                let data = self
                    .src
                    .read_slice(self.bs.root_dir_offset, self.bs.root_dir_size as usize)
                    .map_err(FsError::Io)?;
                if (data.len() as u64) < self.bs.root_dir_size {
                    return Err(FsError::truncated(
                        self.bs.root_dir_offset,
                        self.bs.root_dir_size,
                        data.len() as u64,
                    ));
                }
                Ok((
                    data,
                    vec![(0, self.bs.root_dir_offset, self.bs.root_dir_size)],
                ))
            }
            DirLoc::Chain(start) => {
                let clusters = self.chain(start, usize::MAX)?;
                if clusters.is_empty() {
                    if self.bs.bpb_overruns_source && start >= 2 {
                        // The start cluster lies in the clamped-away part of
                        // the volume: the directory is beyond the image end.
                        let (off, len) = self.cluster_range(start);
                        return Err(FsError::truncated(
                            off,
                            len,
                            self.src.len().saturating_sub(off),
                        ));
                    }
                    return Ok((Vec::new(), Vec::new()));
                }
                let mut data = Vec::with_capacity(clusters.len() * self.bs.cluster_size as usize);
                let mut map = Vec::with_capacity(clusters.len());
                let mut logical = 0u64;
                for &c in &clusters {
                    let (off, len) = self.cluster_range(c);
                    let chunk = self.src.read_slice(off, len as usize).map_err(FsError::Io)?;
                    let got = chunk.len() as u64;
                    data.extend_from_slice(&chunk);
                    map.push((logical, off, got));
                    logical += got;
                    if got < len {
                        // Truncated image: never present a short directory
                        // as a complete (possibly empty) listing.
                        return Err(FsError::truncated(off, len, got));
                    }
                }
                Ok((data, map))
            }
        }
    }

    /// Metadata-only pass over the live tree: fills `live` (cluster → path)
    /// and captures the root volume label. Lenient — errors are ignored;
    /// the walk reports them properly.
    fn scan_live(&mut self) {
        let mut stack: Vec<(String, DirLoc)> = vec![(
            "/".into(),
            if self.bs.fat_type == FatType::Fat32 {
                DirLoc::Chain(self.bs.root_cluster)
            } else {
                DirLoc::RootRegion
            },
        )];
        // The root dir's own clusters are live too (FAT32).
        if let DirLoc::Chain(c) = stack[0].1 {
            if let Ok(chain) = self.chain(c, usize::MAX) {
                let root: Arc<str> = Arc::from("/");
                for cl in chain {
                    self.live.insert(cl, Arc::clone(&root));
                }
            }
        }
        let mut visited_dirs: HashSet<u32> = HashSet::new();
        while let Some((path, loc)) = stack.pop() {
            if let DirLoc::Chain(c) = loc {
                if !visited_dirs.insert(c) {
                    continue;
                }
            }
            let Ok((data, _map)) = self.read_dir(&loc) else {
                continue;
            };
            let mut pending_lfn = dirent::PendingLfn::default();
            for chunk in data.chunks_exact(32) {
                match dirent::parse_slot(chunk) {
                    dirent::Slot::EndOfDir => break,
                    dirent::Slot::Lfn(part) => pending_lfn.push(part),
                    dirent::Slot::Entry(e) => {
                        if e.deleted || e.is_volume_label() {
                            pending_lfn.clear();
                            if e.is_volume_label() && path == "/" && self.dir_label.is_none() {
                                self.dir_label =
                                    Some(String::from_utf8_lossy(&e.raw_name).trim_end().into());
                            }
                            continue;
                        }
                        let short = dirent::name83(&e);
                        if short == "." || short == ".." {
                            pending_lfn.clear();
                            continue;
                        }
                        let name = pending_lfn.resolve(&e).display_override.unwrap_or(short);
                        pending_lfn.clear();
                        let child_path = util::join_path(&path, &name);
                        // Claim the clusters this entry actually *needs*:
                        // ceil(size/csz) for files (tail clusters of a
                        // longer surviving chain may still hold a deleted
                        // file's bytes — they stay unclaimed for the
                        // recovery analysis), whole chain for directories.
                        if e.first_cluster >= 2 {
                            let needed = if e.is_dir() {
                                usize::MAX
                            } else {
                                usize::try_from(
                                    (e.size as u64).div_ceil(self.bs.cluster_size).max(1),
                                )
                                .unwrap_or(usize::MAX)
                            };
                            if let Ok(chain) = self.chain(e.first_cluster, needed) {
                                let owner: Arc<str> = Arc::from(child_path.as_str());
                                for cl in chain {
                                    self.live.entry(cl).or_insert_with(|| Arc::clone(&owner));
                                }
                            }
                        }
                        if e.is_dir() && e.first_cluster >= 2 {
                            stack.push((child_path, DirLoc::Chain(e.first_cluster)));
                        }
                    }
                }
            }
        }
    }

    /// Recovery assessment for a deleted entry: which of its expected
    /// clusters survive vs. were reallocated to a live file.
    ///
    /// Returns `(state, surviving_extents, expected_chain_len)`.
    pub(crate) fn recovery_for(
        &self,
        first_cluster: u32,
        size: u64,
    ) -> (RecoveryState, Vec<(u64, u64)>, Vec<String>) {
        let csz = self.bs.cluster_size;
        let expected = usize::try_from(size.div_ceil(csz)).unwrap_or(usize::MAX);
        let mut notes = Vec::new();
        if size == 0 {
            return (RecoveryState::Intact, Vec::new(), notes);
        }
        if first_cluster < 2 {
            notes.push("entry records no start cluster".into());
            return (RecoveryState::Unrecoverable, Vec::new(), notes);
        }
        let mut chain = match self.chain(first_cluster, expected) {
            Ok(c) => c,
            Err(e) => {
                notes.push(format!("FAT read failed: {e}"));
                return (RecoveryState::Unknown, Vec::new(), notes);
            }
        };
        if chain.is_empty() {
            // FAT link freed/zeroed — the start cluster's data may persist;
            // report it as a candidate extent but flag the uncertainty.
            notes.push("cluster chain freed; start cluster is a candidate only".into());
            if self.live.contains_key(&first_cluster) {
                return (RecoveryState::Unrecoverable, Vec::new(), notes);
            }
            chain.push(first_cluster);
        } else if chain.len() < expected {
            notes.push(format!(
                "cluster chain truncated: {} of {expected} expected clusters linked",
                chain.len()
            ));
        }
        let mut surviving = Vec::new();
        let mut lost = 0usize;
        for &c in &chain {
            if self.live.contains_key(&c) {
                lost += 1;
            } else {
                surviving.push(c);
            }
        }
        if lost > 0 {
            notes.push(format!(
                "{lost} cluster(s) reallocated to live file(s): {}",
                chain
                    .iter()
                    .filter(|c| self.live.contains_key(c))
                    .map(|c| format!("{c}→{}", self.live[c]))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let recovered_bytes = (surviving.len() as u64 * csz).min(size);
        let ranges = self.chain_ranges(&surviving);
        let state = if surviving.len() >= expected && !chain.is_empty() && lost == 0 {
            RecoveryState::Intact
        } else if recovered_bytes == 0 {
            RecoveryState::Unrecoverable
        } else {
            RecoveryState::PartiallyOverwritten {
                recovered_bytes,
                total_bytes: size,
            }
        };
        (state, ranges, notes)
    }

    /// Per-file magic verdict via a bounded header read.
    pub(crate) fn magic_for(&self, e: &FsEntry) -> Option<sutram_magic::MagicVerdict> {
        if !self.opts.check_magic || e.kind != EntryKind::File || e.size == 0 {
            return None;
        }
        if e.allocated_ranges.is_empty() {
            return None;
        }
        let mut r = self.read_file(e).ok()?;
        let mut header = vec![0u8; 4096.min(e.size as usize)];
        let n = r.read(&mut header).ok()?;
        header.truncate(n);
        // `check_entry_sized` lets the verifier emit "no trailer" notes only
        // when the header really is the whole file.
        Some(sutram_magic::check_entry_sized(&e.name, &header, e.size))
    }

    /// Count free clusters by streaming the FAT (bounded memory).
    fn count_free(&self) -> Option<u64> {
        let mut free = 0u64;
        for (_, entry) in FatScan::new(self) {
            if entry.ok()? == 0 {
                free += 1;
            }
        }
        Some(free)
    }
}

const FAT_PAGE_BYTES: u64 = 4096;

/// Sequential FAT scan with at most one page of cached bytes. An entry is
/// assigned to the page in which it starts; a packed FAT12 slot may also
/// need the first byte of the next page.
pub(crate) struct FatScan<'a> {
    fs: &'a FatFs,
    clusters: Range<u32>,
    read_ahead: bool,
    page_end_cluster: u32,
    page_start_byte: u64,
    page: Vec<u8>,
}

impl<'a> FatScan<'a> {
    pub(crate) fn new(fs: &'a FatFs) -> Self {
        Self {
            fs,
            clusters: 2..fs.bs.count_of_clusters as u32 + 2,
            read_ahead: fs.src.as_ref().supports_read_ahead(),
            page_end_cluster: 2,
            page_start_byte: 0,
            page: Vec::new(),
        }
    }

    fn load_page(&mut self, start_byte: u64, bits: u64, width: usize) {
        let boundary = (start_byte / FAT_PAGE_BYTES + 1) * FAT_PAGE_BYTES;
        // First slot starting at or beyond this page, clipped to the walk
        // geometry (the same slots the individual reader would visit).
        let end_cluster = (boundary * 8)
            .div_ceil(bits)
            .min(u64::from(self.clusters.end));
        self.page_end_cluster = end_cluster as u32;
        self.page_start_byte = start_byte;
        let end_byte = ((end_cluster - 1) * bits) / 8 + width as u64;
        let want = (end_byte - start_byte) as usize;
        self.page = match self
            .fs
            .src
            .read_slice(self.fs.bs.fat_offset + start_byte, want)
        {
            Ok(bytes) if bytes.len() == want => bytes,
            // Bulk I/O can fail or be short even though individual entries
            // remain readable. Retry this page entry by entry, preserving
            // the exact error kind/offset of any inaccessible slot.
            _ => Vec::new(),
        };
    }
}

impl Iterator for FatScan<'_> {
    type Item = (u32, Result<u32>);

    fn next(&mut self) -> Option<Self::Item> {
        let cluster = self.clusters.next()?;
        // A containing read may succeed even when an exact slot request
        // would fail on a source that has not opted into read-ahead.
        if !self.read_ahead {
            return Some((cluster, self.fs.fat_entry(cluster)));
        }
        let variant = self.fs.bs.fat_type;
        let bits = u64::from(variant.entry_bits());
        let start_byte = u64::from(cluster) * bits / 8;
        let width = if variant == FatType::Fat32 { 4 } else { 2 };
        if cluster >= self.page_end_cluster {
            self.load_page(start_byte, bits, width);
        }
        if self.page.is_empty() {
            return Some((cluster, self.fs.fat_entry(cluster)));
        }
        let at = (start_byte - self.page_start_byte) as usize;
        let b = &self.page[at..at + width];
        let raw = match variant {
            FatType::Fat12 if cluster & 1 != 0 => {
                u32::from(u16::from_le_bytes([b[0], b[1]]) >> 4)
            }
            FatType::Fat12 | FatType::Fat16 => u32::from(u16::from_le_bytes([b[0], b[1]])),
            FatType::Fat32 => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        };
        Some((cluster, Ok(raw & variant.mask())))
    }
}

impl FileSystem for FatFs {
    fn fs_type(&self) -> String {
        self.bs.fat_type.name().into()
    }

    fn info(&self) -> FsInfo {
        let mut meta = HashMap::new();
        meta.insert("fat_variant".into(), self.bs.fat_type.name().into());
        meta.insert("oem".into(), self.bs.oem.clone());
        meta.insert("num_fats".into(), self.bs.num_fats.to_string());
        meta.insert("media".into(), format!("{:#04x}", self.bs.media));
        meta.insert("sectors_per_cluster".into(), self.bs.sectors_per_cluster.to_string());
        meta.insert("reserved_sectors".into(), self.bs.reserved_sectors.to_string());
        meta.insert(
            "root_entries".into(),
            self.bs.root_entry_count.to_string(),
        );
        meta.insert(
            "bytes_per_sector".into(),
            self.bs.bytes_per_sector.to_string(),
        );
        meta.insert(
            "fat_size_sectors".into(),
            self.bs.fat_size_sectors.to_string(),
        );
        meta.insert(
            "total_sectors".into(),
            self.bs.total_sectors.to_string(),
        );
        if self.bs.bpb_overruns_source {
            meta.insert(
                "bpb_overruns_source".into(),
                "total_sectors exceeds source length; data area clamped".into(),
            );
        }
        FsInfo {
            fs_type: self.bs.fat_type.name().into(),
            label: self.dir_label.clone().or_else(|| self.bs.volume_label.clone()),
            uuid: self
                .bs
                .volume_id
                .map(|v| format!("{:04X}-{:04X}", v >> 16, v & 0xFFFF)),
            block_size: self.bs.cluster_size,
            total_blocks: self.bs.count_of_clusters,
            free_blocks: self.count_free(),
            total_nodes: None,
            meta,
        }
    }

    fn source(&self) -> Arc<dyn ByteSource> {
        self.src.clone()
    }

    fn walk(&self) -> Box<dyn Iterator<Item = Result<FsEntry>> + Send + '_> {
        Box::new(Walk::new(self))
    }

    fn read_file(&self, entry: &FsEntry) -> Result<Box<dyn Read + Send>> {
        match entry.kind {
            EntryKind::File | EntryKind::Other => {}
            _ => {
                return Err(FsError::InvalidInput {
                    msg: format!("cannot read {}: not a file", entry.path),
                })
            }
        }
        Ok(Box::new(ExtentReader {
            src: self.src.clone(),
            ranges: entry.allocated_ranges.clone(),
            idx: 0,
            off_in: 0,
            remaining: entry.size,
        }))
    }

    /// Free clusters as byte ranges (the carving ground) plus — per
    /// CONVENTIONS.md — callers combine this with per-entry `slack_*`
    /// meta keys for file slack.
    fn unallocated_ranges(&self) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut run_start: Option<u32> = None;
        for (c, entry) in FatScan::new(self) {
            let free = matches!(entry, Ok(0));
            match (free, run_start) {
                (true, None) => run_start = Some(c),
                (false, Some(s)) => {
                    let (off, _) = self.cluster_range(s);
                    let (end_off, clen) = self.cluster_range(c - 1);
                    out.push((off, end_off + clen - off));
                    run_start = None;
                }
                _ => {}
            }
        }
        if let Some(s) = run_start {
            let (off, _) = self.cluster_range(s);
            let (end_off, clen) = self.cluster_range(self.bs.count_of_clusters as u32 + 1);
            out.push((off, end_off + clen - off));
        }
        out
    }
}

/// Sequential reader over a list of byte extents, capped at `remaining`
/// logical bytes — used for both live files and the surviving extents of
/// deleted ones.
pub(crate) struct ExtentReader {
    src: Arc<dyn ByteSource>,
    ranges: Vec<(u64, u64)>,
    idx: usize,
    off_in: u64,
    remaining: u64,
}

impl Read for ExtentReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.remaining > 0 && self.idx < self.ranges.len() {
            let (off, len) = self.ranges[self.idx];
            let avail = len - self.off_in;
            if avail == 0 {
                self.idx += 1;
                self.off_in = 0;
                continue;
            }
            let want = buf.len().min(avail.min(self.remaining) as usize);
            let n = self.src.read_at(off + self.off_in, &mut buf[..want])?;
            self.off_in += n as u64;
            self.remaining -= n as u64;
            if n == 0 {
                // Evidence ended before the file did: never a clean EOF.
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!(
                        "truncated image: data at {:#x} is beyond end of source ({} bytes missing)",
                        off + self.off_in,
                        self.remaining
                    ),
                ));
            }
            return Ok(n);
        }
        Ok(0)
    }
}
