//! Bounded, closed evidence for ext4 live shared blocks. Reconcile the typed
//! live namespace and every physical role against corroborated bitmap totals;
//! permissive scan claims, historical mappings and slack are not witnesses.
//! This is structural corroboration, not authentication or provenance proof.

use std::{
    collections::{hash_map::Entry, HashMap, HashSet, VecDeque},
    fmt::Write as _,
};

use sutram_io::le;

use crate::{
    allocation_evidence::{Allocation, AllocationEvidence, ClosedTotals, EvidenceProfile},
    dirent::{self, DirectoryEvidence},
    extent::{self, BlockRun},
    inode::{self, Inode},
    superblock::{COMPAT_HAS_JOURNAL, INCOMPAT_FILETYPE},
};

use super::Ext4Fs;

const ROOT: u32 = 2;
const FIRST_ORDINARY_INO: u32 = 11;
const COMPAT_RESIZE_INODE: u32 = 0x0010;
// Other inode flags can change the mapping or directory format. Admit only
// extents and the ordinary sync, immutable, append, nodump, noatime, dirsync
// and topdir flags, none of which references additional allocated objects.
const SUPPORTED_INODE_FLAGS: u32 = inode::EXT4_EXTENTS_FL | 0x0003_00f8;
const MAX_DIRECTORY_BYTES: u64 = 1024 * 1024;
const MAX_DIRECTORY_READ_BYTES: u64 = 32 * 1024 * 1024;
const MAX_METADATA_READS: u64 = 65_536;
const MAX_METADATA_READ_BYTES: u64 = 64 * 1024 * 1024;
const MAX_EXTENT_RECORDS: u64 = 1_048_576;
const MAX_BLOCK_VISITS: u64 = 1_048_576;
const MAX_DIRENT_VISITS: u64 = MAX_DIRECTORY_READ_BYTES / 12;
const MAX_INODE_LOOKUPS: u64 = 262_144;
const MAX_INODE_READ_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Record {
    parent: u32,
    ino: u32,
    disk_offset: u64,
}

pub(super) struct SharedEvidence {
    ranges: HashMap<u32, String>,
    records: HashSet<Record>,
}

impl SharedEvidence {
    pub(super) fn build(fs: &Ext4Fs) -> Option<Self> {
        // The reserved-slot proof below is specific to the canonical layout
        // without journal or resize mappings. Require typed directory edges.
        if !fs.shared_blocks_enabled()
            || fs.sb.first_ino != FIRST_ORDINARY_INO
            || fs.sb.feature_compat & (COMPAT_HAS_JOURNAL | COMPAT_RESIZE_INODE) != 0
            || fs.sb.feature_incompat & INCOMPAT_FILETYPE == 0
        {
            return None;
        }
        let alloc = AllocationEvidence::new(fs.src.as_ref(), &fs.sb, &fs.groups)?;
        // Positive annotations are enabled only for the supported legacy
        // profile; this does not affect checksummed live-read safeguards.
        if alloc.profile() != EvidenceProfile::LegacyGdt {
            return None;
        }
        let totals = alloc.closed_totals()?;
        if totals.inodes > MAX_INODE_LOOKUPS
            || totals.blocks.checked_sub(totals.fixed_blocks)? > MAX_BLOCK_VISITS
        {
            return None;
        }
        let mut builder = Builder {
            fs,
            alloc,
            budget: Budget::default(),
            pending: VecDeque::new(),
            directory_records: HashMap::new(),
            regular_records: Vec::new(),
            owners: HashMap::new(),
            roles: Roles::default(),
        };
        let reserved = builder.reserved()?;
        builder.visit_inode(ROOT, ROOT, dirent::FT_DIR)?;
        while let Some((record, file_type)) = builder.pending.pop_front() {
            if record.ino < FIRST_ORDINARY_INO {
                return None;
            }
            builder.visit_inode(record.ino, record.parent, file_type)?;
            match file_type {
                dirent::FT_DIR => {
                    builder.directory_records.insert(record.ino, record);
                }
                dirent::FT_REG => builder.regular_records.push(record),
                _ => {}
            }
        }
        builder.finish(&totals, reserved)
    }

    pub(super) fn shared_ranges(&self, ino: u32) -> Option<&str> {
        self.ranges.get(&ino).map(String::as_str)
    }

    /// Checks this edge, not the reachability of a *permissive* path to
    /// `parent`. Walk callers must also carry the verified parent chain.
    pub(super) fn allows_record(&self, parent: u32, ino: u32, disk_offset: u64) -> bool {
        self.records.contains(&Record {
            parent,
            ino,
            disk_offset,
        })
    }
}

#[derive(Default)]
struct Budget {
    directory_bytes: u64,
    metadata_reads: u64,
    metadata_bytes: u64,
    extent_records: u64,
    block_visits: u64,
    dirent_visits: u64,
    candidates: u64,
    inode_lookups: u64,
    inode_bytes: u64,
    exhausted: bool,
}

impl Budget {
    fn reserve(&mut self, counter: Work, count: u64) -> Option<()> {
        let (used, limit) = match counter {
            Work::Directory => (&mut self.directory_bytes, MAX_DIRECTORY_READ_BYTES),
            Work::MetadataRead => (&mut self.metadata_reads, MAX_METADATA_READS),
            Work::MetadataBytes => (&mut self.metadata_bytes, MAX_METADATA_READ_BYTES),
            Work::ExtentRecord => (&mut self.extent_records, MAX_EXTENT_RECORDS),
            Work::Block => (&mut self.block_visits, MAX_BLOCK_VISITS),
            Work::Dirent => (&mut self.dirent_visits, MAX_DIRENT_VISITS),
            Work::Candidate => (&mut self.candidates, MAX_INODE_LOOKUPS),
            Work::Inode => (&mut self.inode_lookups, MAX_INODE_LOOKUPS),
            Work::InodeBytes => (&mut self.inode_bytes, MAX_INODE_READ_BYTES),
        };
        if self.exhausted || count > limit - *used {
            self.exhausted = true;
            return None;
        }
        *used += count;
        Some(())
    }

    fn reserve_metadata_read(&mut self, bytes: u64) -> Option<()> {
        self.reserve(Work::MetadataRead, 1)?;
        self.reserve(Work::MetadataBytes, bytes)
    }
}

#[derive(Clone, Copy)]
enum Work {
    Directory,
    MetadataRead,
    MetadataBytes,
    ExtentRecord,
    Block,
    Dirent,
    Candidate,
    Inode,
    InodeBytes,
}

#[derive(Clone, Copy)]
enum Role {
    Regular(u32),
    Directory,
    ExtentNode,
    Xattr,
}

#[derive(Default)]
struct Roles {
    // The first role for each distinct block also accounts for its allocation.
    blocks: HashMap<u64, Role>,
    // Only blocks with at least two distinct regular-file owners enter here.
    shared: HashSet<(u64, u32)>,
}

impl Roles {
    /// Directory and extent-node positions are exclusive even within a
    /// single inode's map.
    fn record(&mut self, block: u64, role: Role) -> Option<()> {
        match self.blocks.entry(block) {
            Entry::Vacant(entry) => {
                entry.insert(role);
                Some(())
            }
            Entry::Occupied(entry) => match (*entry.get(), role) {
                (Role::Regular(first), Role::Regular(ino)) => {
                    if first != ino {
                        self.shared.insert((block, first));
                        self.shared.insert((block, ino));
                    }
                    Some(())
                }
                (Role::Xattr, Role::Xattr) => Some(()),
                _ => None,
            },
        }
    }

    fn shared_ranges(self, block_size: u64) -> HashMap<u32, String> {
        // At most one pair per charged block visit. Sort once to make the
        // output deterministic and coalesce adjacent positions per owner.
        let mut shared: Vec<_> = self.shared.into_iter().map(|(b, i)| (i, b)).collect();
        shared.sort_unstable();
        let mut ranges = HashMap::<u32, String>::new();
        let mut pairs = shared.into_iter().peekable();
        while let Some((ino, first)) = pairs.next() {
            let mut end = first + 1;
            while pairs.next_if_eq(&(ino, end)).is_some() {
                end += 1;
            }
            let ranges = ranges.entry(ino).or_default();
            if !ranges.is_empty() {
                ranges.push(',');
            }
            // Geometry already bounds absolute byte positions by the source.
            write!(
                ranges,
                "{:#x}:{}",
                first * block_size,
                (end - first) * block_size
            )
            .expect("writing to a String cannot fail");
        }
        ranges
    }
}

struct Builder<'a> {
    fs: &'a Ext4Fs,
    alloc: AllocationEvidence<'a>,
    budget: Budget,
    pending: VecDeque<(Record, u8)>,
    directory_records: HashMap<u32, Record>,
    regular_records: Vec<Record>,
    owners: HashMap<u32, u8>,
    roles: Roles,
}

impl Builder<'_> {
    fn read_allocated_inode(&mut self, ino: u32) -> Option<Option<Inode>> {
        self.budget.reserve(Work::Inode, 1)?;
        match self.alloc.inode(ino) {
            Allocation::Allocated => {}
            Allocation::Free => return Some(None),
            Allocation::Unknown => return None,
        }
        self.budget
            .reserve(Work::InodeBytes, u64::from(self.fs.sb.inode_size))?;
        let inode = self.fs.read_inode_checked(ino).ok()?;
        let extra = usize::from(inode.extra_isize);
        if inode.raw.len() != usize::from(self.fs.sb.inode_size)
            || extra % 4 != 0
            || extra > inode.raw.len() - inode::MIN_INODE_SIZE
        {
            return None;
        }
        Some(Some(inode))
    }

    fn reserved(&mut self) -> Option<u64> {
        let mut allocated = 0;
        for ino in (1..FIRST_ORDINARY_INO).filter(|&ino| ino != ROOT) {
            let Some(inode) = self.read_allocated_inode(ino)? else {
                continue; // Confirmed free; not included in either census.
            };
            // Allocated reserved slots need not be byte-zero (timestamps and
            // extra fields are common), but cannot carry any supported role.
            if inode.mode != 0
                || inode.size != 0
                || le::u32(&inode.raw, 0x6c) != Some(0)
                || inode.dtime != 0
                || inode.links_count != 0
                || inode.blocks_512 != 0
                || inode.flags != 0
                || inode.file_acl != 0
                || inode.block60 != [0; 60]
            {
                return None;
            }
            allocated += 1;
        }
        Some(allocated)
    }

    fn claim(&mut self, block: u64, role: Role) -> Option<()> {
        if !self.alloc.data_position(block) || self.alloc.block(block) != Allocation::Allocated {
            return None;
        }
        self.roles.record(block, role)
    }

    fn xattr(&mut self, inode: &Inode) -> Option<()> {
        let block = inode.file_acl;
        if block == 0 {
            return Some(());
        }
        self.budget.reserve(Work::Block, 1)?;
        // The allocated inode's external-xattr pointer is a metadata veto,
        // not proof of any xattr value. Its block cannot also be file data.
        self.claim(block, Role::Xattr)
    }

    fn runs(&mut self, inode: &Inode) -> Option<Vec<BlockRun>> {
        if !inode.has_extents() {
            return None;
        }
        let sb = &self.fs.sb;
        let blocks = u64::from(sb.first_data_block)..sb.blocks_count;
        // Root holds at most four records. Charge the worst-case number of
        // records examined/allocated in each external node before its read.
        self.budget.reserve(Work::ExtentRecord, 4)?;
        let evidence =
            extent::evidence_runs(&inode.block60, sb.block_size as usize, blocks, |block| {
                self.budget.reserve(Work::Block, 1)?;
                self.budget
                    .reserve(Work::ExtentRecord, sb.block_size / 12)?;
                self.budget.reserve_metadata_read(sb.block_size)?;
                if !self.alloc.data_position(block)
                    || self.alloc.block(block) != Allocation::Allocated
                    || self.roles.blocks.contains_key(&block)
                {
                    return None;
                }
                self.fs.read_block(block).ok()
            })?;
        // Reads/role positions were charged above. Only the successful
        // complete tree contributes its external-node roles.
        for block in evidence.external_nodes {
            self.roles.record(block, Role::ExtentNode)?;
        }
        Some(evidence.runs)
    }

    fn visit_inode(&mut self, ino: u32, parent: u32, declared: u8) -> Option<()> {
        if let Some(&file_type) = self.owners.get(&ino) {
            return (file_type == declared && declared != dirent::FT_DIR).then_some(());
        }
        let inode = self.read_allocated_inode(ino)??;
        if inode.dtime != 0
            || inode.links_count == 0
            || inode.flags & !SUPPORTED_INODE_FLAGS != 0
            || (!inode.is_reg() && le::u32(&inode.raw, 0x6c) != Some(0))
        {
            return None;
        }
        self.xattr(&inode)?;
        match declared {
            dirent::FT_DIR if inode.is_dir() => self.directory(&inode, parent)?,
            dirent::FT_REG if inode.is_reg() => {
                let runs = self.runs(&inode)?;
                self.regular(&inode, &runs)?;
            }
            dirent::FT_SYMLINK if self.fast_symlink(&inode) => {}
            _ => return None,
        }
        self.owners.insert(ino, declared);
        Some(())
    }

    fn fast_symlink(&self, inode: &Inode) -> bool {
        let xattr_sectors = if inode.file_acl == 0 {
            0
        } else {
            self.fs.sb.block_size / 512
        };
        // i_block is inline target bytes, not a block map.
        inode.is_symlink()
            && !inode.has_extents()
            && (1..=inode.block60.len() as u64).contains(&inode.size)
            && inode.blocks_512 == xattr_sectors
    }

    fn directory(&mut self, inode: &Inode, parent: u32) -> Option<()> {
        let block_size = self.fs.sb.block_size;
        if inode.size > MAX_DIRECTORY_BYTES {
            return None;
        }
        let runs = self.runs(inode)?;
        if !covers_linear(&runs, inode.size, block_size) {
            return None;
        }
        let context = DirectoryEvidence {
            block_size: block_size as usize,
            size: inode.size,
            inode: inode.ino,
            parent,
            inodes_count: self.fs.sb.inodes_count,
            file_type: true,
        };
        let mut names = HashSet::new();
        for run in runs {
            self.budget.reserve(Work::Block, run.len)?;
            for delta in 0..run.len {
                let block = run.phys + delta;
                self.claim(block, Role::Directory)?;
                self.budget.reserve(Work::Directory, block_size)?;
                // Count even free records before the leaf parser runs.
                self.budget.reserve(Work::Dirent, block_size / 12)?;
                let bytes = self.fs.read_block(block).ok()?;
                for entry in dirent::evidence_leaf(&bytes, run.logical + delta, context)? {
                    self.budget.reserve(Work::Candidate, 1)?;
                    if !names.insert(entry.name_raw.to_vec()) {
                        return None;
                    }
                    self.pending.push_back((
                        Record {
                            parent: inode.ino,
                            ino: entry.ino,
                            disk_offset: self.fs.block_off(block) + entry.pos as u64,
                        },
                        entry.file_type,
                    ));
                }
            }
        }
        Some(())
    }

    fn regular(&mut self, inode: &Inode, runs: &[BlockRun]) -> Option<()> {
        let expected = inode.size.div_ceil(self.fs.sb.block_size);
        if expected > 1 << 32 {
            return None;
        }
        // Holes do not reference blocks. Do not accept unwritten extents or
        // allocation beyond EOF: their non-data roles are not modelled here.
        for run in runs {
            if run.unwritten || run.logical + run.len > expected {
                return None;
            }
            self.budget.reserve(Work::Block, run.len)?;
            for block in run.phys..run.phys + run.len {
                self.claim(block, Role::Regular(inode.ino))?;
            }
        }
        Some(())
    }

    fn finish(self, totals: &ClosedTotals, reserved: u64) -> Option<SharedEvidence> {
        if !closed_coverage(
            totals,
            reserved + self.owners.len() as u64,
            self.roles.blocks.len() as u64,
        ) {
            return None;
        }
        let ranges = self.roles.shared_ranges(self.fs.sb.block_size);
        let records = published_records(&self.directory_records, self.regular_records, |ino| {
            ranges.contains_key(&ino)
        })?;
        Some(SharedEvidence { ranges, records })
    }
}

fn published_records(
    directories: &HashMap<u32, Record>,
    regular: Vec<Record>,
    shared: impl Fn(u32) -> bool,
) -> Option<HashSet<Record>> {
    let mut records = HashSet::new();
    for file in regular.into_iter().filter(|record| shared(record.ino)) {
        records.insert(file);
        let mut parent = file.parent;
        while parent != ROOT {
            let record = *directories.get(&parent)?;
            if !records.insert(record) {
                break; // An earlier file already published this ancestor chain.
            }
            parent = record.parent;
        }
    }
    // At most one iteration per charged regular record and directory record;
    // branches unrelated to sharing are not needed after the census closes.
    Some(records)
}

fn closed_coverage(totals: &ClosedTotals, inodes: u64, dynamic_blocks: u64) -> bool {
    // Every counted member is positively allocated; roles are distinct and
    // dynamic positions exclude all fixed roles. Equality therefore rules out
    // any allocated inode or physical block hidden from the supported census.
    totals.inodes == inodes
        && totals.blocks.checked_sub(totals.fixed_blocks) == Some(dynamic_blocks)
}

fn covers_linear(runs: &[BlockRun], size: u64, block_size: u64) -> bool {
    if size == 0 || size % block_size != 0 {
        return false;
    }
    let mut cursor = 0;
    for run in runs {
        if run.unwritten || run.logical != cursor {
            return false;
        }
        cursor += run.len;
    }
    cursor == size / block_size
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closure_requires_every_allocated_inode_and_block() {
        let mut totals = ClosedTotals {
            inodes: 3,
            blocks: 5,
            fixed_blocks: 2,
        };
        assert!(closed_coverage(&totals, 3, 3));
        assert!(!closed_coverage(&totals, 2, 3));
        assert!(!closed_coverage(&totals, 3, 2));
        assert!(!closed_coverage(&totals, 3, 4));
        totals.fixed_blocks = 6;
        assert!(!closed_coverage(&totals, 3, 3));
    }

    #[test]
    fn only_distinct_regular_owners_produce_coalesced_physical_ranges() {
        let mut roles = Roles::default();
        for (block, ino) in [
            (10, 11),
            (6, 12),
            (5, 12),
            (10, 11),
            (6, 11),
            (5, 11),
            (5, 12),
        ] {
            roles.record(block, Role::Regular(ino)).unwrap();
        }
        assert_eq!(roles.blocks.len(), 3);
        let ranges = roles.shared_ranges(1024);
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[&11], "0x1400:2048");
        assert_eq!(ranges[&12], "0x1400:2048");
    }

    #[test]
    fn repeated_xattrs_are_compatible_but_other_metadata_roles_are_exclusive() {
        let mut roles = Roles::default();
        assert_eq!(roles.record(5, Role::Xattr), Some(()));
        assert_eq!(roles.record(5, Role::Xattr), Some(()));
        assert_eq!(roles.record(5, Role::Regular(11)), None);
        assert_eq!(roles.record(6, Role::Directory), Some(()));
        assert_eq!(roles.record(6, Role::Directory), None);
        assert_eq!(roles.record(7, Role::ExtentNode), Some(()));
        assert_eq!(roles.record(7, Role::Directory), None);
    }

    #[test]
    fn work_budget_is_charged_before_expansion_and_exhaustion_is_sticky() {
        let mut budget = Budget::default();
        assert_eq!(budget.reserve(Work::Block, MAX_BLOCK_VISITS), Some(()));
        assert_eq!(budget.reserve(Work::Block, 1), None);
        assert_eq!(budget.block_visits, MAX_BLOCK_VISITS);
        assert!(budget.exhausted);
        assert_eq!(budget.reserve(Work::Directory, 1), None);
        assert_eq!(budget.directory_bytes, 0);
    }
}
