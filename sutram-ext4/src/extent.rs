//! Physical block mapping: ext4 extent trees and the ext2/3 legacy
//! direct/indirect block map fallback.
//!
//! Both decoders produce `Vec<BlockRun>` — `(logical block, physical
//! block, length in blocks)` runs — so recovery analysis can reason about
//! *which logical offsets* survive rather than just "how many bytes".

use std::collections::{BTreeSet, HashSet};
use std::ops::Range;

use sutram_fs::{FsError, Result};
use sutram_io::{le, ByteSource};

use crate::inode::Inode;

/// `eh_magic` for extent-tree nodes.
const EXTENT_MAGIC: u16 = 0xF30A;
/// `ee_len` values above this mark an *uninitialised* extent; the real
/// length is `ee_len - 0x8000`.
const EXTENT_UNINIT: u16 = 0x8000;
/// Hard caps against hostile/cyclic structures.
const MAX_EXTENT_DEPTH: u16 = 5;
const MAX_EXTENT_NODES: usize = 1 << 16;

/// A contiguous run of physical blocks covering `len` file blocks
/// starting at logical block `logical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BlockRun {
    pub logical: u64,
    pub phys: u64,
    pub len: u64,
    /// Allocated but not initialized with file data.
    pub unwritten: bool,
}

/// How an inode's data is laid out.
#[derive(Debug)]
pub(crate) enum BlockMap {
    /// Block-mapped (extents or legacy indirect).
    Runs(Vec<BlockRun>),
    /// `EXT4_INLINE_DATA_FL` regular file: the first `min(i_size, 60)`
    /// data bytes live in `i_block` itself (no length prefix — the
    /// 4-byte header applies to inline *directories*); any spillover is
    /// the `system.data` ibody xattr value.
    Inline {
        /// Bytes of inline data inside `i_block` (≤ 60).
        len: u32,
    },
    /// `EXT4_INLINE_DATA_FL` directory: `i_block[0..4]` is the parent
    /// inode number and `i_block[4..60]` holds `ext4_dir_entry` records.
    /// (Larger inline dirs spill into the `system.data` xattr, treated
    /// by the kernel as a separate dirent block — see README.)
    InlineDir,
    /// Nothing mapped (empty file, fast symlink, …).
    Empty,
}

/// Map an inode to its physical block runs.
pub(crate) fn map_inode(
    src: &dyn ByteSource,
    inode: &Inode,
    block_size: u64,
    blocks_count: u64,
) -> Result<BlockMap> {
    if inode.has_inline_data() {
        // Regular file: raw data starts at i_block[0]; no length prefix.
        // Directory: i_block[0..4] is the parent inode number, dirents
        // follow at i_block[4..60] (kernel ext4 inlinedata doc).
        return Ok(if inode.is_dir() {
            BlockMap::InlineDir
        } else {
            BlockMap::Inline {
                len: inode.size.min(60) as u32,
            }
        });
    }
    if inode.has_extents() {
        return Ok(BlockMap::Runs(walk_extents(
            src,
            &inode.block60,
            inode.disk_offset + 0x28,
            block_size,
        )?));
    }
    if inode.is_fast_symlink() || inode.blocks_512 == 0 {
        return Ok(BlockMap::Empty);
    }
    Ok(BlockMap::Runs(walk_indirect(
        src,
        inode,
        block_size,
        blocks_count,
    )?))
}

// ---------------------------------------------------------------------------
// Extent trees
// ---------------------------------------------------------------------------

/// Parse a 12-byte extent node header → `(entry_count, depth)`.
fn extent_header(buf: &[u8], off: u64) -> Result<(u16, u16)> {
    if le::u16(buf, 0) != Some(EXTENT_MAGIC) {
        return Err(FsError::corrupt(
            off,
            "bad extent magic (not 0xf30a)".to_string(),
        ));
    }
    let entries = le::u16(buf, 2).unwrap_or(0);
    let max = le::u16(buf, 4).unwrap_or(0);
    let depth = le::u16(buf, 6).unwrap_or(0);
    let cap = ((buf.len().saturating_sub(12)) / 12) as u16;
    if entries > cap || max > cap {
        return Err(FsError::corrupt(
            off + 2,
            format!("extent node claims {entries} entries (capacity {cap})"),
        ));
    }
    if depth > MAX_EXTENT_DEPTH {
        return Err(FsError::corrupt(
            off + 6,
            format!("extent depth {depth} > {MAX_EXTENT_DEPTH}"),
        ));
    }
    Ok((entries, depth))
}

/// Walk the extent tree rooted in `root` (the inode's 60-byte `i_block`
/// for depth-0/idx roots) collecting leaf extents as `BlockRun`s.
fn walk_extents(
    src: &dyn ByteSource,
    root: &[u8; 60],
    root_off: u64,
    block_size: u64,
) -> Result<Vec<BlockRun>> {
    let mut runs = Vec::new();
    // Stack of (node bytes, disk offset). Node bytes are either the in-inode
    // 60-byte root or whole filesystem blocks.
    let mut stack: Vec<(Vec<u8>, u64)> = vec![(root.to_vec(), root_off)];
    let mut visited: HashSet<u64> = HashSet::new();
    let mut nodes = 0usize;
    while let Some((node, node_off)) = stack.pop() {
        nodes += 1;
        if nodes > MAX_EXTENT_NODES {
            return Err(FsError::corrupt(
                node_off,
                format!("extent tree exceeds {MAX_EXTENT_NODES} nodes (cycle?)"),
            ));
        }
        let (entries, depth) = extent_header(&node, node_off)?;
        for i in 0..entries as usize {
            let e = 12 + i * 12;
            if depth == 0 {
                let logical = le::u32(&node, e).unwrap_or(0) as u64;
                let ee_len = le::u16(&node, e + 4).unwrap_or(0);
                let unwritten = ee_len > EXTENT_UNINIT;
                let len = if unwritten {
                    (ee_len - EXTENT_UNINIT) as u64
                } else {
                    ee_len as u64
                };
                let phys = ((le::u16(&node, e + 6).unwrap_or(0) as u64) << 32)
                    | le::u32(&node, e + 8).unwrap_or(0) as u64;
                if len > 0 && phys > 0 {
                    push_run(&mut runs, logical, phys, len, unwritten);
                }
            } else {
                // Interior index entry → child node block.
                let child = ((le::u16(&node, e + 8).unwrap_or(0) as u64) << 32)
                    | le::u32(&node, e + 4).unwrap_or(0) as u64;
                if !visited.insert(child) {
                    continue; // cycle — skip silently, sibling idx entries still parse
                }
                let buf = src
                    .read_slice(child * block_size, block_size as usize)
                    .map_err(FsError::Io)?;
                if (buf.len() as u64) < block_size {
                    return Err(FsError::truncated(
                        child * block_size,
                        block_size,
                        buf.len() as u64,
                    ));
                }
                stack.push((buf, child * block_size));
            }
        }
    }
    // Stack order scrambles leaf order; sort by logical offset.
    runs.sort_by_key(|r| r.logical);
    Ok(runs)
}

// ---------------------------------------------------------------------------
// Corroborated extent mapping (not used by ordinary or recovery reads)
// ---------------------------------------------------------------------------

const MAX_EVIDENCE_NODES: usize = 256;
const MAX_EVIDENCE_EXTENTS: usize = 32_768;
// ext4 reserves the largest 32-bit logical block number as a sentinel.
const LOGICAL_BLOCK_LIMIT: u64 = u32::MAX as u64;
const PHYSICAL_BLOCK_LIMIT: u64 = 1 << 48;

pub(crate) struct ExtentEvidence {
    pub runs: Vec<BlockRun>,
    /// Independently corroborated blocks used as external extent nodes.
    pub external_nodes: BTreeSet<u64>,
}

/// Validate the entire extent tree of an already corroborated inode on the
/// supported legacy profile, which has no extent-node checksums.
/// `valid_blocks` bounds both data runs and node reads to the available
/// filesystem view. The reader must return only complete, independently
/// corroborated allocated nodes, and can record exhaustion of any shared
/// read budget separately.
///
/// Returns no partial evidence. Holes, unwritten runs and preallocation past
/// EOF are possible: the caller decides which initialized, in-size blocks
/// qualify as file or directory evidence. Inline and indirect maps are not
/// supported here.
pub(crate) fn evidence_runs(
    root: &[u8; 60],
    block_size: usize,
    valid_blocks: Range<u64>,
    read_allocated_node: impl FnMut(u64) -> Option<Vec<u8>>,
) -> Option<ExtentEvidence> {
    if !(1024..=65536).contains(&block_size)
        || !block_size.is_power_of_two()
        || valid_blocks.is_empty()
        || valid_blocks.end > PHYSICAL_BLOCK_LIMIT
    {
        return None;
    }
    let mut tree = EvidenceTree {
        block_size,
        valid_blocks,
        read_allocated_node,
        seen: BTreeSet::new(),
        runs: Vec::new(),
    };
    let depth = le::u16(root, 6)?;
    if depth > MAX_EXTENT_DEPTH {
        return None;
    }
    tree.visit(root, depth, 0..LOGICAL_BLOCK_LIMIT, true)?;
    // The same physical data can legitimately back multiple logical runs.
    // An external mapping node, however, cannot also be this inode's data.
    if tree
        .runs
        .iter()
        .any(|r| tree.seen.range(r.phys..r.phys + r.len).next().is_some())
    {
        return None;
    }
    Some(ExtentEvidence {
        runs: tree.runs,
        external_nodes: tree.seen,
    })
}

struct EvidenceTree<F> {
    block_size: usize,
    valid_blocks: Range<u64>,
    read_allocated_node: F,
    seen: BTreeSet<u64>,
    runs: Vec<BlockRun>,
}

impl<F: FnMut(u64) -> Option<Vec<u8>>> EvidenceTree<F> {
    fn visit(&mut self, node: &[u8], depth: u16, logical: Range<u64>, root: bool) -> Option<()> {
        const HEADER: usize = 12;
        const RECORD: usize = 12;
        let entries = usize::from(le::u16(node, 2)?);
        let max = usize::from(le::u16(node, 4)?);
        if le::u16(node, 0)? != EXTENT_MAGIC
            || le::u16(node, 6)? != depth
            || max == 0
            || max > node.len().saturating_sub(HEADER) / RECORD
            || entries > max
            || (entries == 0 && (!root || depth != 0))
        {
            return None;
        }
        let mut previous_end = logical.start;
        for i in 0..entries {
            let pos = HEADER + i * RECORD;
            let start = u64::from(le::u32(node, pos)?);
            if start < previous_end
                || start >= logical.end
                || (!root && i == 0 && start != logical.start)
            {
                return None;
            }
            if depth == 0 {
                let ee_len = le::u16(node, pos + 4)?;
                let unwritten = ee_len > EXTENT_UNINIT;
                let len = u64::from(if unwritten {
                    ee_len - EXTENT_UNINIT
                } else {
                    ee_len
                });
                let phys =
                    (u64::from(le::u16(node, pos + 6)?) << 32) | u64::from(le::u32(node, pos + 8)?);
                let end = start + len;
                if len == 0
                    || end > logical.end
                    || phys == 0
                    || !self.valid_blocks.contains(&phys)
                    || phys + len > self.valid_blocks.end
                    || self.runs.len() >= MAX_EVIDENCE_EXTENTS
                {
                    return None;
                }
                self.runs.push(BlockRun {
                    logical: start,
                    phys,
                    len,
                    unwritten,
                });
                previous_end = end;
            } else {
                let end = if i + 1 < entries {
                    u64::from(le::u32(node, pos + RECORD)?)
                } else {
                    logical.end
                };
                let child =
                    (u64::from(le::u16(node, pos + 8)?) << 32) | u64::from(le::u32(node, pos + 4)?);
                if end <= start
                    || end > logical.end
                    || child == 0
                    || !self.valid_blocks.contains(&child)
                    || self.seen.len() >= MAX_EVIDENCE_NODES
                    || !self.seen.insert(child)
                {
                    return None;
                }
                let bytes = (self.read_allocated_node)(child)?;
                if bytes.len() != self.block_size {
                    return None;
                }
                self.visit(&bytes, depth - 1, start..end, false)?;
                previous_end = end;
            }
        }
        Some(())
    }
}

// ---------------------------------------------------------------------------
// Legacy direct/indirect block map (ext2/3)
// ---------------------------------------------------------------------------

/// Logical-slot bound for an indirect map: the file's declared size in
/// blocks, but never below a 4M-slot floor (a corrupt small `i_size`
/// must not hide data) and never above the volume's block count (a
/// corrupt huge `i_size` must not drive an unbounded walk).
pub(crate) fn indirect_cap(size: u64, block_size: u64, blocks_count: u64) -> u64 {
    size.div_ceil(block_size)
        .min(blocks_count)
        .max(blocks_count.min(1 << 22))
}

/// Decode the 15 `i_block` slots of a non-extents inode:
/// 12 direct, then single/double/triple indirect block-number lists.
fn walk_indirect(
    src: &dyn ByteSource,
    inode: &Inode,
    block_size: u64,
    blocks_count: u64,
) -> Result<Vec<BlockRun>> {
    let block60 = &inode.block60;
    let mut runs = Vec::new();
    let mut logical = 0u64;
    let ptrs = |i: usize| -> u32 { le::u32(block60, i * 4).unwrap_or(0) };
    // 12 direct pointers.
    for i in 0..12 {
        let b = ptrs(i) as u64;
        if b != 0 {
            push_run(&mut runs, logical, b, 1, false);
        }
        logical += 1;
    }
    // Indirect pointers at depth 1..3.
    let per_block = block_size / 4;
    let mut visited = HashSet::new();
    // Logical-slot bound: the file's own size, raised to at least 4M
    // slots so a corrupt small i_size can't hide data (and a corrupt
    // huge i_size is still bounded by the volume's block count).
    let cap = indirect_cap(inode.size, block_size, blocks_count);
    for level in 1..=3u8 {
        let root_ptr = ptrs(11 + level as usize) as u64;
        if root_ptr == 0 {
            // A NULL indirect pointer is a hole covering per_block^level
            // logical slots — skipping it without advancing would map
            // every later block at the wrong logical offset.
            logical += per_block.pow(level as u32);
            continue;
        }
        walk_indirect_level(
            src,
            root_ptr,
            level,
            per_block,
            block_size,
            &mut logical,
            &mut runs,
            &mut visited,
            cap,
        )?;
    }
    Ok(runs)
}

#[allow(clippy::too_many_arguments)]
fn walk_indirect_level(
    src: &dyn ByteSource,
    block: u64,
    level: u8,
    per_block: u64,
    block_size: u64,
    logical: &mut u64,
    runs: &mut Vec<BlockRun>,
    visited: &mut HashSet<u64>,
    cap: u64,
) -> Result<()> {
    if !visited.insert(block) {
        return Ok(()); // cycle — already expanded
    }
    if *logical > cap {
        return Ok(());
    }
    let off = block * block_size;
    let buf = src
        .read_slice(off, block_size as usize)
        .map_err(FsError::Io)?;
    if (buf.len() as u64) < block_size {
        return Err(FsError::truncated(off, block_size, buf.len() as u64));
    }
    for i in 0..per_block {
        let b = le::u32(&buf, (i * 4) as usize).unwrap_or(0);
        if level == 1 {
            if b != 0 {
                push_run(runs, *logical, b as u64, 1, false);
            }
            *logical += 1;
        } else {
            // The slot count consumed by each subtree below this level.
            if b != 0 {
                walk_indirect_level(
                    src,
                    b as u64,
                    level - 1,
                    per_block,
                    block_size,
                    logical,
                    runs,
                    visited,
                    cap,
                )?;
            } else {
                *logical += per_block.pow(level as u32 - 1);
            }
        }
        if *logical > cap {
            return Ok(());
        }
    }
    Ok(())
}

/// Append `(logical, phys, len)` merging with the tail run when contiguous.
fn push_run(runs: &mut Vec<BlockRun>, logical: u64, phys: u64, len: u64, unwritten: bool) {
    if let Some(last) = runs.last_mut() {
        if last.phys + last.len == phys
            && last.logical + last.len == logical
            && last.unwritten == unwritten
        {
            last.len += len;
            return;
        }
    }
    runs.push(BlockRun {
        logical,
        phys,
        len,
        unwritten,
    });
}

#[cfg(test)]
mod evidence_tests {
    use super::*;

    const BLOCK_SIZE: usize = 1024;

    fn node_header(node: &mut [u8], depth: u16, entries: u16, max: u16) {
        node[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
        node[2..4].copy_from_slice(&entries.to_le_bytes());
        node[4..6].copy_from_slice(&max.to_le_bytes());
        node[6..8].copy_from_slice(&depth.to_le_bytes());
    }

    fn index_entry(node: &mut [u8], pos: usize, logical: u32, child: u32) {
        node[pos..pos + 4].copy_from_slice(&logical.to_le_bytes());
        node[pos + 4..pos + 8].copy_from_slice(&child.to_le_bytes());
    }

    fn leaf_entry(node: &mut [u8], pos: usize, logical: u32, phys: u32, len: u16) {
        node[pos..pos + 4].copy_from_slice(&logical.to_le_bytes());
        node[pos + 4..pos + 6].copy_from_slice(&len.to_le_bytes());
        node[pos + 8..pos + 12].copy_from_slice(&phys.to_le_bytes());
    }

    #[test]
    fn evidence_reads_depth_two_without_discarding_physical_aliases() {
        let mut root = [0u8; 60];
        node_header(&mut root, 2, 1, 4);
        index_entry(&mut root, 12, 2, 10);

        let mut branch = vec![0u8; BLOCK_SIZE];
        node_header(&mut branch, 1, 2, 84);
        index_entry(&mut branch, 12, 2, 11);
        index_entry(&mut branch, 24, 8, 12);

        let mut first = vec![0u8; BLOCK_SIZE];
        node_header(&mut first, 0, 1, 84);
        leaf_entry(&mut first, 12, 2, 40, 3);

        let mut second = vec![0u8; BLOCK_SIZE];
        node_header(&mut second, 0, 2, 84);
        leaf_entry(&mut second, 12, 8, 40, 3);
        leaf_entry(&mut second, 24, 11, 43, EXTENT_UNINIT + 2);

        let read = |block| match block {
            10 => Some(branch.clone()),
            11 => Some(first.clone()),
            12 => Some(second.clone()),
            _ => None,
        };
        let evidence = evidence_runs(&root, BLOCK_SIZE, 1..100, read).unwrap();
        assert_eq!(evidence.external_nodes, BTreeSet::from([10, 11, 12]));
        let runs = evidence.runs;
        let triples: Vec<_> = runs.iter().map(|r| (r.logical, r.phys, r.len)).collect();
        assert_eq!(triples, [(2, 40, 3), (8, 40, 3), (11, 43, 2)]);
        assert!(!runs[1].unwritten);
        assert!(runs[2].unwritten);
        assert!(evidence_runs(&root, BLOCK_SIZE, 1..100, |block| {
            if block == 12 {
                None
            } else {
                read(block)
            }
        })
        .is_none());
    }

    #[test]
    fn evidence_requires_whole_physical_run_inside_view() {
        let mut root = [0u8; 60];
        node_header(&mut root, 0, 1, 4);
        leaf_entry(&mut root, 12, 0, 40, 2);
        assert!(evidence_runs(&root, BLOCK_SIZE, 1..42, |_| None).is_some());
        assert!(evidence_runs(&root, BLOCK_SIZE, 1..41, |_| None).is_none());
    }
}
