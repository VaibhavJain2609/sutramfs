//! Corroboration for ext4 shared-block claims, independent of generic
//! allocation hints used by the rest of the filesystem reader.

use std::{
    cell::RefCell,
    collections::{btree_map::Entry, BTreeMap},
    ops::Range,
};

use sutram_io::{le, ByteSource};

use crate::{
    gdt::{GroupDesc, BG_BLOCK_UNINIT, BG_INODE_UNINIT, BG_INODE_ZEROED},
    superblock::{self, Superblock},
};

// The index keeps at most four intervals per descriptor before coalescing.
const MAX_GROUPS: usize = 65_536;
const MAX_BITMAP_ATTEMPTS: usize = 4096;
const MAX_BITMAP_BYTES: usize = 16 * 1024 * 1024;

const RO_READONLY: u32 = 0x1000;
const STATE_CLEAN: u16 = 0x0001;
const CHECKSUM_CRC32C: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EvidenceProfile {
    MetadataCsum { seed: u32 },
    LegacyGdt,
}

impl EvidenceProfile {
    fn select(sb: &Superblock) -> Option<Self> {
        // Only admit layouts whose fixed metadata can be located here. In
        // particular resize_inode, meta_bg, bigalloc and sparse_super2 are
        // not modelled.
        const COMPAT: u32 = superblock::COMPAT_HAS_JOURNAL
            | superblock::COMPAT_EXT_ATTR
            | superblock::COMPAT_DIR_INDEX;
        const INCOMPAT: u32 = superblock::INCOMPAT_FILETYPE
            | superblock::INCOMPAT_EXTENTS
            | superblock::INCOMPAT_64BIT
            | superblock::INCOMPAT_FLEX_BG
            | superblock::INCOMPAT_CSUM_SEED
            | superblock::INCOMPAT_INLINE_DATA
            | superblock::INCOMPAT_ENCRYPT
            | superblock::INCOMPAT_CASEFOLD;
        const RO_COMPAT: u32 = superblock::RO_SPARSE_SUPER
            | superblock::RO_LARGE_FILE
            | superblock::RO_HUGE_FILE
            | superblock::RO_GDT_CSUM
            | superblock::RO_DIR_NLINK
            | superblock::RO_EXTRA_ISIZE
            | superblock::RO_METADATA_CSUM
            | RO_READONLY
            | superblock::RO_SHARED_BLOCKS;
        if sb.rev_level != 1
            || sb.state != STATE_CLEAN
            || sb.last_orphan != 0
            || sb.feature_compat & !COMPAT != 0
            || sb.feature_incompat & !INCOMPAT != 0
            || sb.feature_ro_compat & !RO_COMPAT != 0
        {
            return None;
        }
        if sb.feature_ro_compat & superblock::RO_METADATA_CSUM != 0 {
            // Never fall back to a weaker profile after a checksum failure.
            (sb.csum_ok == Some(true)).then_some(Self::MetadataCsum {
                seed: sb.csum_seed()?,
            })
        } else if sb.feature_ro_compat & superblock::RO_GDT_CSUM != 0
            && sb.feature_incompat & superblock::INCOMPAT_CSUM_SEED == 0
        {
            Some(Self::LegacyGdt)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Allocation {
    Allocated,
    Free,
    Unknown,
}

pub(crate) struct ClosedTotals {
    /// Allocated blocks in the bitmap domain, including fixed metadata.
    pub(crate) blocks: u64,
    /// Allocated inode slots, including reserved inodes.
    pub(crate) inodes: u64,
    /// Disjoint fixed-layout blocks already included in `blocks`.
    pub(crate) fixed_blocks: u64,
}

struct Geometry {
    first: u64,
    end: u64,
    blocks_per_group: u64,
    inodes: u32,
    inodes_per_group: u32,
}

impl Geometry {
    fn allocated_totals(&self, free_blocks: u64, free_inodes: u64) -> Option<(u64, u64)> {
        Some((
            self.end.checked_sub(self.first)?.checked_sub(free_blocks)?,
            u64::from(self.inodes).checked_sub(free_inodes)?,
        ))
    }

    fn block_slot(&self, block: u64) -> Option<(usize, usize)> {
        if !(self.first..self.end).contains(&block) {
            return None;
        }
        let index = block - self.first;
        Some((
            (index / self.blocks_per_group) as usize,
            (index % self.blocks_per_group) as usize,
        ))
    }

    fn block_range(&self, group: usize) -> Option<Range<u64>> {
        let start = self
            .first
            .checked_add((group as u64).checked_mul(self.blocks_per_group)?)?;
        (start < self.end).then(|| start..start + (self.end - start).min(self.blocks_per_group))
    }

    fn inode_slot(&self, ino: u32) -> Option<(usize, usize)> {
        if ino == 0 || ino > self.inodes {
            return None;
        }
        let index = ino - 1;
        Some((
            (index / self.inodes_per_group) as usize,
            (index % self.inodes_per_group) as usize,
        ))
    }

    fn inode_slots(&self, group: usize) -> Option<usize> {
        let base = u64::from(self.inodes_per_group).checked_mul(group as u64)?;
        Some(
            u64::from(self.inodes)
                .checked_sub(base)?
                .min(u64::from(self.inodes_per_group)) as usize,
        )
    }
}

struct MetadataRoles(Vec<Range<u64>>);

impl MetadataRoles {
    fn new(mut sorted: Vec<Range<u64>>) -> Option<Self> {
        sorted.sort_unstable_by_key(|r| r.start);
        let mut merged: Vec<Range<u64>> = Vec::with_capacity(sorted.len());
        for range in sorted {
            if let Some(previous) = merged.last_mut() {
                if range.start < previous.end {
                    return None;
                }
                if range.start == previous.end {
                    previous.end = range.end;
                    continue;
                }
            }
            merged.push(range);
        }
        Some(Self(merged))
    }

    fn block_count(&self) -> u64 {
        // Construction has already rejected overlaps and coalesced neighbors.
        self.0.iter().map(|r| r.end - r.start).sum()
    }

    fn contains(&self, block: u64) -> bool {
        let index = self.0.partition_point(|r| r.end <= block);
        self.0.get(index).is_some_and(|r| r.start <= block)
    }

    fn marked_allocated(&self, group: Range<u64>, bitmap: &[u8]) -> bool {
        let first = self.0.partition_point(|r| r.end <= group.start);
        self.0[first..]
            .iter()
            .take_while(|r| r.start < group.end)
            .all(|r| {
                let lo = (r.start.max(group.start) - group.start) as usize;
                let hi = (r.end.min(group.end) - group.start) as usize;
                (lo..hi).all(|i| bit_state(bitmap, i) == Allocation::Allocated)
            })
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum BitmapKind {
    Block,
    Inode,
}

type BitmapKey = (usize, BitmapKind);

#[derive(Default)]
struct BitmapCache {
    entries: BTreeMap<BitmapKey, Option<Box<[u8]>>>,
    attempted: usize,
    retained: usize,
    exhausted: bool,
    closed_budget_denied: bool,
}

impl BitmapCache {
    fn lookup(
        &mut self,
        key: BitmapKey,
        bit: usize,
        bytes: usize,
        load: impl FnOnce() -> Option<Box<[u8]>>,
    ) -> Allocation {
        self.ensure(key, bytes, load)
            .map_or(Allocation::Unknown, |bitmap| bit_state(bitmap, bit))
    }

    fn ensure(
        &mut self,
        key: BitmapKey,
        bytes: usize,
        load: impl FnOnce() -> Option<Box<[u8]>>,
    ) -> Option<&[u8]> {
        // No eviction: a failed or exhausted check cannot alternate between
        // evidence and no evidence, nor trigger repeated bitmap reads.
        match self.entries.entry(key) {
            Entry::Occupied(entry) => entry.into_mut().as_deref(),
            Entry::Vacant(entry) => {
                if self.exhausted
                    || self.attempted >= MAX_BITMAP_ATTEMPTS
                    || bytes > MAX_BITMAP_BYTES - self.retained
                {
                    self.exhausted = true;
                    return None;
                }
                self.attempted += 1;
                let bitmap = load().filter(|bitmap| bitmap.len() == bytes);
                if bitmap.is_some() {
                    self.retained += bytes;
                }
                entry.insert(bitmap).as_deref()
            }
        }
    }

    fn preflight_closed(&mut self, groups: usize, block_bytes: usize, inode_bytes: usize) -> bool {
        if self.exhausted || self.closed_budget_denied {
            return false;
        }
        // Denying a whole-volume scan uses no point-probe budget. Latch the
        // closed denial separately so affordable point probes can continue.
        if groups > MAX_BITMAP_ATTEMPTS / 2 {
            self.closed_budget_denied = true;
            return false;
        }
        let mut attempts_left = MAX_BITMAP_ATTEMPTS - self.attempted;
        let mut bytes_left = MAX_BITMAP_BYTES - self.retained;
        for group in 0..groups {
            for (kind, bytes) in [
                (BitmapKind::Block, block_bytes),
                (BitmapKind::Inode, inode_bytes),
            ] {
                match self.entries.get(&(group, kind)) {
                    Some(Some(_)) => continue,
                    Some(None) => return false,
                    None if attempts_left > 0 && bytes <= bytes_left => {
                        attempts_left -= 1;
                        bytes_left -= bytes;
                    }
                    None => {
                        self.closed_budget_denied = true;
                        return false;
                    }
                }
            }
        }
        true
    }
}

pub(crate) struct AllocationEvidence<'a> {
    src: &'a dyn ByteSource,
    sb: &'a Superblock,
    groups: &'a [GroupDesc],
    profile: EvidenceProfile,
    geometry: Geometry,
    roles: MetadataRoles,
    bitmaps: RefCell<BitmapCache>,
}

impl<'a> AllocationEvidence<'a> {
    pub(crate) fn new(
        src: &'a dyn ByteSource,
        sb: &'a Superblock,
        groups: &'a [GroupDesc],
    ) -> Option<Self> {
        let profile = EvidenceProfile::select(sb)?;
        let first = u64::from(sb.first_data_block);
        let blocks_per_group = u64::from(sb.blocks_per_group);
        let block_size = sb.block_size;
        let inodes_per_group = u64::from(sb.inodes_per_group);
        let desc_size = u64::from(sb.desc_size);
        let has_64bit = sb.feature_incompat & superblock::INCOMPAT_64BIT != 0;
        let data_blocks = sb.blocks_count.checked_sub(first)?;
        if first != u64::from(block_size == 1024)
            || !(1024..=65_536).contains(&block_size)
            || !block_size.is_power_of_two()
            || data_blocks == 0
            || sb.blocks_count.checked_mul(block_size)? > src.len()
            || blocks_per_group == 0
            || blocks_per_group % 8 != 0
            || blocks_per_group > block_size * 8
            || inodes_per_group == 0
            || inodes_per_group % 8 != 0
            || inodes_per_group > block_size * 8
            || desc_size != if has_64bit { 64 } else { 32 }
            || groups.is_empty()
            || groups.len() > MAX_GROUPS
            || groups.len() != sb.groups_count as usize
            || groups.len() as u64 != data_blocks.div_ceil(blocks_per_group)
            || groups.len() as u64 != u64::from(sb.inodes_count).div_ceil(inodes_per_group)
        {
            return None;
        }
        let geometry = Geometry {
            first,
            end: sb.blocks_count,
            blocks_per_group,
            inodes: sb.inodes_count,
            inodes_per_group: sb.inodes_per_group,
        };

        // These layout fields are deliberately not needed by the ordinary
        // parser. Read the bounded primary window to resolve them here.
        let raw = src
            .read_slice(superblock::SB_OFFSET, superblock::SB_LEN)
            .ok()?;
        if raw.len() != superblock::SB_LEN
            // Inode evidence assumes Linux creator-OS fields.
            || le::u32(&raw, 0x48)? != 0
            || le::u32(&raw, 0x1c)? != le::u32(&raw, 0x18)?
            || le::u32(&raw, 0x24)? != sb.blocks_per_group
        {
            return None;
        }
        if matches!(profile, EvidenceProfile::MetadataCsum { .. })
            && (le::u8(&raw, 0x175)? != CHECKSUM_CRC32C
                || crate::csum::superblock_ok(&raw, true) != Some(true))
        {
            return None;
        }
        // A supported layout has no GDT growth reservation.
        if le::u16(&raw, 0xce)? != 0 {
            return None;
        }
        let gdt_blocks = (groups.len() as u64 * desc_size).div_ceil(block_size);
        let inode_size = u64::from(sb.inode_size);
        if !(128..=block_size).contains(&inode_size) || !inode_size.is_power_of_two() {
            return None;
        }
        let itable_blocks = (inodes_per_group * inode_size).div_ceil(block_size);
        if itable_blocks > blocks_per_group {
            return None;
        }
        let flex_groups = if sb.feature_incompat & superblock::INCOMPAT_FLEX_BG != 0 {
            u32::checked_shl(1, u32::from(sb.log_groups_per_flex))? as usize
        } else {
            1
        };

        let mut roles = Vec::with_capacity(groups.len() * 4);
        for (g, gd) in groups.iter().enumerate() {
            // Without every descriptor's validated pointers the global role
            // index would silently miss metadata (notably under flex_bg).
            if gd.evidence_csum_ok != Some(true)
                || gd.disk_offset != sb.gdt_offset() + g as u64 * desc_size
                || gd.flags & !(BG_BLOCK_UNINIT | BG_INODE_UNINIT | BG_INODE_ZEROED) != 0
            {
                return None;
            }
            let group = geometry.block_range(g)?;
            if sb.group_has_backup_sb(g as u32) {
                // Includes the primary superblock and GDT in group zero.
                let prefix_end = group.start + 1 + gdt_blocks;
                if prefix_end > group.end {
                    return None;
                }
                roles.push(group.start..prefix_end);
            }
            let flex_first = g / flex_groups * flex_groups;
            let flex_last = flex_first.saturating_add(flex_groups).min(groups.len()) - 1;
            let lo = geometry.block_range(flex_first)?.start;
            let hi = geometry.block_range(flex_last)?.end;
            for (start, count) in [
                (gd.block_bitmap, 1),
                (gd.inode_bitmap, 1),
                (gd.inode_table, itable_blocks),
            ] {
                let end = start.checked_add(count)?;
                if start == 0 || start < lo || end > hi {
                    return None;
                }
                roles.push(start..end);
            }
        }

        Some(Self {
            src,
            sb,
            groups,
            profile,
            geometry,
            roles: MetadataRoles::new(roles)?,
            bitmaps: RefCell::default(),
        })
    }

    pub(crate) fn profile(&self) -> EvidenceProfile {
        self.profile
    }

    /// Excludes known fixed layout metadata; not proof of a file mapping.
    pub(crate) fn data_position(&self, block: u64) -> bool {
        (self.geometry.first..self.geometry.end).contains(&block) && !self.roles.contains(block)
    }

    pub(crate) fn block(&self, block: u64) -> Allocation {
        self.geometry
            .block_slot(block)
            .map_or(Allocation::Unknown, |(group, bit)| {
                self.lookup(group, bit, BitmapKind::Block)
            })
    }

    pub(crate) fn inode(&self, ino: u32) -> Allocation {
        self.geometry
            .inode_slot(ino)
            .map_or(Allocation::Unknown, |(group, bit)| {
                self.lookup(group, bit, BitmapKind::Inode)
            })
    }

    /// Require initialized bitmaps corroborated by every descriptor and
    /// by the fixed metadata roles. In the legacy profile this is structural
    /// consistency only: the descriptor checksum does not cover the bitmaps.
    pub(crate) fn closed_totals(&self) -> Option<ClosedTotals> {
        let block_bytes = self.bitmap_bytes(BitmapKind::Block);
        let inode_bytes = self.bitmap_bytes(BitmapKind::Inode);
        let mut cache = self.bitmaps.borrow_mut();
        if !cache.preflight_closed(self.groups.len(), block_bytes, inode_bytes) {
            return None;
        }
        let mut free_blocks = 0u64;
        let mut free_inodes = 0u64;
        for (group, gd) in self.groups.iter().enumerate() {
            cache.ensure((group, BitmapKind::Block), block_bytes, || {
                self.load(group, BitmapKind::Block, block_bytes)
            })?;
            cache.ensure((group, BitmapKind::Inode), inode_bytes, || {
                self.load(group, BitmapKind::Inode, inode_bytes)
            })?;
            // Validation already matched each descriptor count to the actual
            // slots, even in a partial final group. Do not rescan the bitmaps.
            free_blocks += u64::from(gd.free_blocks);
            free_inodes += u64::from(gd.free_inodes);
        }
        let (blocks, inodes) = self.geometry.allocated_totals(free_blocks, free_inodes)?;
        Some(ClosedTotals {
            blocks,
            inodes,
            fixed_blocks: self.roles.block_count(),
        })
    }

    fn bitmap_bytes(&self, kind: BitmapKind) -> usize {
        let slots = match kind {
            BitmapKind::Block => self.sb.blocks_per_group,
            BitmapKind::Inode => self.sb.inodes_per_group,
        };
        (slots / 8) as usize
    }

    fn lookup(&self, group: usize, bit: usize, kind: BitmapKind) -> Allocation {
        let bytes = self.bitmap_bytes(kind);
        self.bitmaps
            .borrow_mut()
            .lookup((group, kind), bit, bytes, || self.load(group, kind, bytes))
    }

    fn load(&self, group: usize, kind: BitmapKind, bytes: usize) -> Option<Box<[u8]>> {
        let gd = self.groups.get(group)?;
        let range = self.geometry.block_range(group)?;
        let (pointer, uninit, slots, expected_free) = match kind {
            BitmapKind::Block => (
                gd.block_bitmap,
                BG_BLOCK_UNINIT,
                (range.end - range.start) as usize,
                gd.free_blocks,
            ),
            BitmapKind::Inode => (
                gd.inode_bitmap,
                BG_INODE_UNINIT,
                self.geometry.inode_slots(group)?,
                gd.free_inodes,
            ),
        };
        if gd.flags & uninit != 0 || expected_free as usize > slots {
            // Do not synthesize a state from an uninitialized bitmap.
            return None;
        }
        let raw = self
            .src
            .read_slice(pointer * self.sb.block_size, bytes)
            .ok()?;
        if raw.len() != bytes {
            return None;
        }
        if let EvidenceProfile::MetadataCsum { seed } = self.profile {
            let valid = match kind {
                BitmapKind::Block => gd.block_bitmap_csum_ok(seed, &raw),
                BitmapKind::Inode => gd.inode_bitmap_csum_ok(seed, &raw),
            };
            if !valid {
                return None;
            }
        }
        // Legacy GDT CRC16 covers the descriptor, not its bitmap bytes;
        // corroborate the initialized bitmap with the descriptor free count.
        // This is a consistency check, not cryptographic authentication.
        if count_free(&raw, slots)? != expected_free as usize
            || kind == BitmapKind::Block && !self.roles.marked_allocated(range, &raw)
        {
            return None;
        }
        Some(raw.into_boxed_slice())
    }
}

fn bit_state(bitmap: &[u8], bit: usize) -> Allocation {
    match bitmap.get(bit / 8) {
        None => Allocation::Unknown,
        Some(byte) if byte & (1 << (bit % 8)) != 0 => Allocation::Allocated,
        Some(_) => Allocation::Free,
    }
}

fn count_free(bitmap: &[u8], slots: usize) -> Option<usize> {
    let whole = slots / 8;
    let tail = slots % 8;
    let mut used = bitmap
        .get(..whole)?
        .iter()
        .map(|b| b.count_ones() as usize)
        .sum::<usize>();
    if tail != 0 {
        let mask = (1u8 << tail) - 1;
        used += (bitmap.get(whole)? & mask).count_ones() as usize;
    }
    Some(slots - used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_slots_respect_first_data_block_and_short_final_group() {
        let geometry = Geometry {
            first: 1,
            end: 19,
            blocks_per_group: 8,
            inodes: 22,
            inodes_per_group: 8,
        };
        assert_eq!(geometry.block_slot(0), None);
        assert_eq!(geometry.block_slot(1), Some((0, 0)));
        assert_eq!(geometry.block_slot(8), Some((0, 7)));
        assert_eq!(geometry.block_slot(9), Some((1, 0)));
        assert_eq!(geometry.block_slot(18), Some((2, 1)));
        assert_eq!(geometry.block_slot(19), None);
        assert_eq!(geometry.block_range(2), Some(17..19));
        assert_eq!(geometry.block_range(3), None);
        assert_eq!(geometry.inode_slot(0), None);
        assert_eq!(geometry.inode_slot(8), Some((0, 7)));
        assert_eq!(geometry.inode_slot(9), Some((1, 0)));
        assert_eq!(geometry.inode_slot(22), Some((2, 5)));
        assert_eq!(geometry.inode_slot(23), None);
        assert_eq!(geometry.inode_slots(2), Some(6));
    }

    #[test]
    fn allocated_totals_exclude_the_boot_block_and_short_group_padding() {
        let geometry = Geometry {
            first: 1,
            end: 19,
            blocks_per_group: 8,
            inodes: 22,
            inodes_per_group: 8,
        };
        assert_eq!(geometry.allocated_totals(3, 5), Some((15, 17)));
        assert_eq!(geometry.allocated_totals(18, 22), Some((0, 0)));
        assert_eq!(geometry.allocated_totals(19, 22), None);
        assert_eq!(geometry.allocated_totals(18, 23), None);
    }

    #[test]
    fn free_count_uses_only_in_domain_bits() {
        let bitmap = [0xef, 0x02];
        assert_eq!(count_free(&bitmap, 10), Some(2));
        assert_eq!(count_free(&bitmap, 8), Some(1));
        assert_eq!(count_free(&bitmap, 17), None);
        assert_eq!(bit_state(&bitmap, 4), Allocation::Free);
        assert_eq!(bit_state(&bitmap, 5), Allocation::Allocated);
        assert_eq!(bit_state(&bitmap, 16), Allocation::Unknown);
    }

    #[test]
    fn adjacent_metadata_roles_can_coalesce_but_overlaps_are_ambiguous() {
        let roles = MetadataRoles::new(vec![10..12, 1..3, 3..5]).unwrap();
        for b in [1, 2, 3, 4, 10, 11] {
            assert!(roles.contains(b));
        }
        for b in [0, 5, 9, 12] {
            assert!(!roles.contains(b));
        }
        assert_eq!(roles.block_count(), 6);
        assert!(MetadataRoles::new(vec![1..4, 3..5]).is_none());
        assert!(MetadataRoles::new(vec![1..4, 1..4]).is_none());
    }

    #[test]
    fn block_bitmap_must_mark_local_fixed_metadata_allocated() {
        let roles = MetadataRoles::new(vec![1..3, 8..10, 12..13]).unwrap();
        // The role spanning the group boundary covers local bits 0 and 1.
        assert!(roles.marked_allocated(8..16, &[0b0001_0011]));
        assert!(!roles.marked_allocated(8..16, &[0b0001_0010]));
        assert!(!roles.marked_allocated(8..16, &[0b0000_0011]));
        assert!(roles.marked_allocated(9..12, &[0b0000_0001]));
    }

    #[test]
    fn closed_preflight_charges_only_uncached_bitmaps_at_exact_limits() {
        let mut cache = BitmapCache {
            attempted: MAX_BITMAP_ATTEMPTS - 2,
            retained: MAX_BITMAP_BYTES - 6,
            ..BitmapCache::default()
        };
        for (group, kind, bytes) in [(0, BitmapKind::Block, 4), (1, BitmapKind::Inode, 2)] {
            cache
                .entries
                .insert((group, kind), Some(vec![0; bytes].into_boxed_slice()));
        }
        assert!(cache.preflight_closed(2, 4, 2));
        assert_eq!(cache.attempted, MAX_BITMAP_ATTEMPTS - 2);
        assert_eq!(cache.retained, MAX_BITMAP_BYTES - 6);
        assert!(!cache.exhausted);

        cache.retained += 1;
        assert!(!cache.preflight_closed(2, 4, 2));
        assert!(!cache.exhausted);
        cache.retained -= 1;
        assert!(!cache.preflight_closed(2, 4, 2));
        assert_eq!(cache.attempted, MAX_BITMAP_ATTEMPTS - 2);
    }

    #[test]
    fn closed_preflight_rejects_known_invalid_and_unaffordable_groups() {
        let mut cache = BitmapCache::default();
        cache.entries.insert((1, BitmapKind::Inode), None);
        assert!(!cache.preflight_closed(2, 4, 2));
        assert!(!cache.exhausted);

        let mut cache = BitmapCache::default();
        assert!(!cache.preflight_closed(MAX_BITMAP_ATTEMPTS / 2 + 1, 4, 2));
        assert!(!cache.exhausted);
        assert_eq!(cache.attempted, 0);
        assert_eq!(cache.retained, 0);
        assert_eq!(
            cache.lookup((0, BitmapKind::Inode), 0, 2, || Some(Box::from([1u8, 0]))),
            Allocation::Allocated
        );
        assert!(!cache.exhausted);
    }

    #[test]
    fn exhausted_bitmap_budget_preserves_only_cached_results() {
        let mut cache = BitmapCache::default();
        let mut loads = 0;
        let mut allocated = || {
            loads += 1;
            Some(Box::from([1u8]))
        };
        assert_eq!(
            cache.lookup((0, BitmapKind::Block), 0, 1, &mut allocated),
            Allocation::Allocated
        );
        cache.attempted = MAX_BITMAP_ATTEMPTS;
        assert_eq!(
            cache.lookup((0, BitmapKind::Block), 0, 1, &mut allocated),
            Allocation::Allocated
        );
        assert!(!cache.exhausted);
        assert_eq!(
            cache.lookup((1, BitmapKind::Block), 0, 1, &mut allocated),
            Allocation::Unknown
        );
        assert!(cache.exhausted);
        assert_eq!(
            cache.lookup((0, BitmapKind::Block), 0, 1, &mut allocated),
            Allocation::Allocated
        );
        assert!(cache.exhausted);
        assert_eq!(loads, 1);
    }

    #[test]
    fn byte_budget_exhaustion_latches_on_the_first_denied_bitmap() {
        let mut cache = BitmapCache {
            retained: MAX_BITMAP_BYTES - 1,
            ..BitmapCache::default()
        };
        assert_eq!(
            cache.lookup((0, BitmapKind::Inode), 0, 1, || Some(Box::from([1u8]))),
            Allocation::Allocated
        );
        assert_eq!(cache.retained, MAX_BITMAP_BYTES);
        assert!(!cache.exhausted);
        assert_eq!(
            cache.lookup((1, BitmapKind::Inode), 0, 1, || unreachable!()),
            Allocation::Unknown
        );
        assert!(cache.exhausted);
        assert_eq!(cache.attempted, 1);
    }

    #[test]
    fn exhausted_bitmap_budget_rejects_even_smaller_uncached_reads() {
        let mut cache = BitmapCache {
            retained: MAX_BITMAP_BYTES - 1,
            ..BitmapCache::default()
        };
        assert_eq!(
            cache.lookup((0, BitmapKind::Block), 0, 2, || unreachable!()),
            Allocation::Unknown
        );
        assert_eq!(
            cache.lookup((0, BitmapKind::Inode), 0, 1, || unreachable!()),
            Allocation::Unknown
        );
        assert!(cache.exhausted);
        assert_eq!(cache.attempted, 0);
    }

    #[test]
    fn failed_bitmap_validation_is_cached_without_retaining_bitmap_bytes() {
        let mut cache = BitmapCache::default();
        assert_eq!(
            cache.lookup((0, BitmapKind::Inode), 0, 1, || None),
            Allocation::Unknown
        );
        assert_eq!(
            cache.lookup((0, BitmapKind::Inode), 0, 1, || unreachable!()),
            Allocation::Unknown
        );
        assert_eq!(cache.attempted, 1);
        assert_eq!(cache.retained, 0);
        assert!(!cache.exhausted);
    }
}
