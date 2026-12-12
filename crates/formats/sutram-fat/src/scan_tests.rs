use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;

use sutram_fs::resolve::{resolve, Query};
use sutram_fs::{FileSystem, FsError, MountOptions};
use sutram_io::{ByteSource, CachedSource};

use crate::fs::FatScan;
use crate::{FatFs, FatType};

const SECTOR: usize = 512;

#[derive(Clone, Copy)]
enum Fault {
    None,
    PageError,
    EntryError,
    ExactEntryError,
}

struct CountingSource {
    prefix: Vec<u8>,
    len: AtomicU64,
    fat_end: u64,
    fat_reads: AtomicUsize,
    max_fat_read: AtomicUsize,
    fault: Fault,
    fault_at: u64,
}

impl ByteSource for CountingSource {
    fn len(&self) -> u64 {
        self.len.load(Relaxed)
    }

    fn supports_read_ahead(&self) -> bool {
        !matches!(self.fault, Fault::ExactEntryError)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if (SECTOR as u64..self.fat_end).contains(&offset) {
            self.fat_reads.fetch_add(1, Relaxed);
            self.max_fat_read.fetch_max(buf.len(), Relaxed);
            match self.fault {
                Fault::PageError if buf.len() > 4 => {
                    return Err(io::Error::other("page read rejected"))
                }
                Fault::ExactEntryError if offset == self.fault_at - 1 && buf.len() == 2 => {
                    return Err(io::Error::other("exact FAT slot read failed"));
                }
                _ => {}
            }
        }
        let n = self.len().saturating_sub(offset).min(buf.len() as u64) as usize;
        if matches!(self.fault, Fault::EntryError)
            && (offset..offset + n as u64).contains(&self.fault_at)
        {
            return Err(io::Error::other(format!(
                "unreadable FAT byte at {:#x}",
                self.fault_at
            )));
        }
        let backed = self.prefix.len().saturating_sub(offset as usize).min(n);
        if backed != 0 {
            buf[..backed].copy_from_slice(&self.prefix[offset as usize..][..backed]);
        }
        buf[backed..n].fill(0);
        Ok(n)
    }
}

fn write_entry(image: &mut [u8], variant: FatType, c: u32, value: u32) {
    let off = SECTOR + (c * variant.entry_bits() / 8) as usize;
    match variant {
        FatType::Fat12 => {
            let old = u16::from_le_bytes([image[off], image[off + 1]]);
            let new = if c % 2 == 0 {
                (old & 0xF000) | value as u16
            } else {
                (old & 0x000F) | ((value as u16) << 4)
            };
            image[off..off + 2].copy_from_slice(&new.to_le_bytes());
        }
        FatType::Fat16 => image[off..off + 2].copy_from_slice(&(value as u16).to_le_bytes()),
        FatType::Fat32 => image[off..off + 4].copy_from_slice(&value.to_le_bytes()),
    }
}

fn mount(variant: FatType, fault: Fault, opts: MountOptions) -> (FatFs, Arc<CountingSource>) {
    mount_source(variant, fault, opts, false)
}

fn mount_source(
    variant: FatType,
    fault: Fault,
    opts: MountOptions,
    cached: bool,
) -> (FatFs, Arc<CountingSource>) {
    let clusters: u32 = match variant {
        FatType::Fat12 => 4000,
        FatType::Fat16 => 5000,
        FatType::Fat32 => 66_000,
    };
    let bits = variant.entry_bits();
    let fat_sectors = ((clusters + 2) * bits).div_ceil(8 * SECTOR as u32);
    let fat_end = (fat_sectors as usize + 1) * SECTOR;
    let mut prefix = vec![0; fat_end + SECTOR];
    prefix[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    prefix[13] = 1; // sectors per cluster
    prefix[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved sectors
    prefix[16] = 1; // FATs
    prefix[510..512].copy_from_slice(&[0x55, 0xAA]);
    let total_sectors = if variant == FatType::Fat32 {
        let total = 1 + fat_sectors + clusters;
        prefix[32..36].copy_from_slice(&total.to_le_bytes());
        prefix[36..40].copy_from_slice(&fat_sectors.to_le_bytes());
        prefix[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster
        write_entry(&mut prefix, variant, 2, variant.eoc());
        total
    } else {
        let total = 2 + fat_sectors + clusters;
        prefix[17..19].copy_from_slice(&16u16.to_le_bytes()); // root entries
        prefix[19..21].copy_from_slice(&(total as u16).to_le_bytes());
        prefix[22..24].copy_from_slice(&(fat_sectors as u16).to_le_bytes());
        total
    };
    prefix[fat_end..fat_end + 11].copy_from_slice(b"HELLO   TXT");

    // FAT12 cluster 2730 starts at byte 4095; its second byte shares
    // nibbles with the next (odd) cluster. FAT16/32 start a slot at 4096.
    let boundary = 4096 * 8 / bits;
    let high = if variant == FatType::Fat32 {
        0xA000_0000
    } else {
        0
    };
    for (c, v) in [
        (4, 6),
        (6, variant.eoc()),
        (8, variant.bad()),
        (10, variant.eoc()),
        (boundary - 1, variant.bad()),
        (boundary, boundary + 2),
        (boundary + 1, 0),
        (boundary + 2, variant.eoc()),
        (clusters, variant.eoc()),
        (clusters + 1, 0),
    ] {
        write_entry(&mut prefix, variant, c, high | v);
    }
    let fault_cluster = if matches!(fault, Fault::ExactEntryError) {
        5
    } else {
        6
    };
    let src = Arc::new(CountingSource {
        prefix,
        len: AtomicU64::new(total_sectors as u64 * SECTOR as u64),
        fat_end: fat_end as u64,
        fat_reads: AtomicUsize::new(0),
        max_fat_read: AtomicUsize::new(0),
        fault,
        // Fault on the chosen cluster's last byte, inside the first page.
        fault_at: SECTOR as u64
            + (fault_cluster * bits / 8) as u64
            + if bits == 32 { 3 } else { 1 },
    });
    let source: Arc<dyn ByteSource> = if cached {
        Arc::new(CachedSource::new(src.clone()))
    } else {
        src.clone()
    };
    let fs = FatFs::mount(source, opts).unwrap();
    src.fat_reads.store(0, Relaxed);
    src.max_fat_read.store(0, Relaxed);
    (fs, src)
}

fn reference_free_ranges(fs: &FatFs) -> (u64, Vec<(u64, u64)>) {
    let mut free = 0u64;
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for c in 2..fs.bs.count_of_clusters as u32 + 2 {
        if matches!(fs.fat_entry(c), Ok(0)) {
            free += 1;
            let (off, len) = fs.cluster_range(c);
            if let Some((start, run_len)) = ranges.last_mut() {
                if *start + *run_len == off {
                    *run_len += len;
                    continue;
                }
            }
            ranges.push((off, len));
        }
    }
    (free, ranges)
}

#[test]
fn fat_variants_scan_with_far_fewer_reads_than_individual_entries() {
    for variant in [FatType::Fat12, FatType::Fat16, FatType::Fat32] {
        let (fs, src) = mount(variant, Fault::None, MountOptions::default());
        let (free, ranges) = reference_free_ranges(&fs);
        assert_eq!(
            src.fat_reads.swap(0, Relaxed) as u64,
            fs.bs.count_of_clusters
        );
        let budget = (fs.bs.count_of_clusters / 256) as usize;

        assert_eq!(fs.info().free_blocks, Some(free), "{variant:?}");
        assert!(src.fat_reads.swap(0, Relaxed) < budget, "{variant:?}");
        assert_eq!(fs.unallocated_ranges(), ranges, "{variant:?}");
        assert!(src.fat_reads.swap(0, Relaxed) < budget, "{variant:?}");

        let boundary = 4096 * 8 / variant.entry_bits();
        let mut walk = fs
            .walk()
            .map(|item| item.unwrap())
            .filter(|e| e.meta.contains_key("orphan"));
        let first = walk.next().unwrap();
        let before_resume = src.fat_reads.load(Relaxed);
        let second = walk.next().unwrap();
        // The two orphans are in the same page. Resuming reads only the
        // second orphan's one-link chain (still a random entry read).
        assert_eq!(src.fat_reads.load(Relaxed) - before_resume, 1);
        let orphans: Vec<_> = [first, second].into_iter().chain(walk).collect();
        let expected = [4, 10, boundary, fs.bs.count_of_clusters as u32];
        assert_eq!(
            orphans.iter().map(|e| e.entry_id).collect::<Vec<_>>(),
            expected.map(u64::from)
        );
        assert_eq!(
            orphans[0].allocated_ranges,
            [fs.cluster_range(4), fs.cluster_range(6)]
        );
        assert_eq!(
            orphans[2].allocated_ranges,
            [fs.cluster_range(boundary), fs.cluster_range(boundary + 2)]
        );
        assert_eq!(
            orphans[2].disk_offset,
            SECTOR as u64 + (boundary * variant.entry_bits() / 8) as u64
        );
        assert!(src.fat_reads.swap(0, Relaxed) < budget, "{variant:?}");
        assert!(src.max_fat_read.load(Relaxed) <= 4097, "{variant:?}");
    }
}

#[test]
fn fat_page_failures_do_not_hide_readable_entries() {
    let (fs, src) = mount(FatType::Fat12, Fault::PageError, MountOptions::strict());
    let (free, ranges) = reference_free_ranges(&fs);
    src.max_fat_read.store(0, Relaxed);
    assert_eq!(fs.info().free_blocks, Some(free));
    assert_eq!(fs.unallocated_ranges(), ranges);
    let entries = fs.walk().collect::<sutram_fs::Result<Vec<_>>>().unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.meta.contains_key("orphan"))
            .count(),
        4
    );
    assert!(
        src.max_fat_read.load(Relaxed) > 4,
        "did not exercise a page read"
    );
}

#[test]
fn fat_short_page_preserves_entry_truncation_diagnostics() {
    let (fs, src) = mount(FatType::Fat12, Fault::None, MountOptions::default());
    // Simulate a source truncated after mounting. A page read now
    // returns only the prefix of the first page.
    src.len.store(src.fault_at, Relaxed);
    let (cluster, entry) = FatScan::new(&fs).nth(4).unwrap();
    assert_eq!(cluster, 6);
    assert!(
        matches!(entry, Err(FsError::Truncated { offset, needed: 2, available: 1 }) if offset == src.fault_at - 1)
    );
    assert_eq!(fs.info().free_blocks, None);
    assert_eq!(fs.unallocated_ranges(), reference_free_ranges(&fs).1);
}

#[test]
fn fat_entry_errors_preserve_scan_policies_and_diagnostics() {
    let (mut fs, _) = mount(FatType::Fat12, Fault::EntryError, MountOptions::default());
    assert_eq!(fs.info().free_blocks, None);
    assert_eq!(fs.unallocated_ranges(), reference_free_ranges(&fs).1);

    // The orphan chain from 4 hits 6, then the scan hits 6 and 7 (both
    // entries overlap the inaccessible byte). Lenient errors stay queued
    // behind the next orphan returned by the scan.
    let expected = [6, 6, 7].map(|c| fs.fat_entry(c).unwrap_err().to_string());
    let items: Vec<_> = fs
        .walk()
        .skip(2)
        .map(|item| match item {
            Ok(e) => e.name,
            Err(e) => e.to_string(),
        })
        .collect();
    assert_eq!(
        items,
        [
            "chain_10".into(),
            expected[0].clone(),
            expected[1].clone(),
            expected[2].clone(),
            "chain_2730".into(),
            "chain_4000".into()
        ]
    );

    fs.opts.strict = true;
    let mut walk = fs.walk();
    assert_eq!(walk.next().unwrap().unwrap().path, "/");
    assert_eq!(walk.next().unwrap().unwrap().path, "/HELLO.TXT");
    assert_eq!(walk.next().unwrap().unwrap_err().to_string(), expected[0]);
    assert!(walk.next().is_none());
}

#[test]
fn cached_damaged_fat_preserves_scan_results_and_errors() {
    for opts in [MountOptions::default(), MountOptions::strict()] {
        let (direct, _) = mount(FatType::Fat12, Fault::EntryError, opts.clone());
        let (cached, _) = mount_source(FatType::Fat12, Fault::EntryError, opts, true);
        assert!(cached.src.supports_read_ahead());
        assert_eq!(cached.info().free_blocks, direct.info().free_blocks);
        assert_eq!(cached.unallocated_ranges(), direct.unallocated_ranges());
        let walk = |fs: &FatFs| {
            fs.walk()
                .map(|item| {
                    item.map(|entry| (entry.path, entry.disk_offset, entry.allocated_ranges))
                        .map_err(|e| e.to_string())
                })
                .collect::<Vec<_>>()
        };
        let expected = walk(&direct);
        assert!(expected.iter().any(Result::is_err));
        assert_eq!(walk(&cached), expected);
    }
}

#[test]
fn non_opted_in_source_preserves_exact_slot_errors() {
    let (fs, src) = mount(
        FatType::Fat12,
        Fault::ExactEntryError,
        MountOptions::strict(),
    );
    // A FAT page containing the unreadable slot can itself be read.
    assert_eq!(src.read_slice(SECTOR as u64 + 3, 4094).unwrap().len(), 4094);
    let expected = fs.fat_entry(5).unwrap_err().to_string();
    src.max_fat_read.store(0, Relaxed);

    assert_eq!(fs.info().free_blocks, None);
    assert_eq!(fs.unallocated_ranges(), reference_free_ranges(&fs).1);
    let mut walk = fs.walk().skip(2);
    assert_eq!(walk.next().unwrap().unwrap().name, "chain_4");
    assert_eq!(walk.next().unwrap().unwrap_err().to_string(), expected);
    assert!(walk.next().is_none());
    assert_eq!(src.max_fat_read.load(Relaxed), 2);
}

#[test]
fn type_lookup_and_case_fallback_do_not_read_fat() {
    let opts = MountOptions {
        include_orphans: false,
        ..MountOptions::default()
    };
    let (fs, src) = mount(FatType::Fat12, Fault::None, opts);
    let fs: &dyn FileSystem = &fs;
    assert_eq!(fs.fs_type(), "FAT12");
    assert_eq!(src.fat_reads.load(Relaxed), 0);
    assert_eq!(
        resolve(fs, &Query::Path("/hello.txt")).unwrap().entry.path,
        "/HELLO.TXT"
    );
    assert_eq!(src.fat_reads.load(Relaxed), 0);
}
