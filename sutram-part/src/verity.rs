//! Read-only AVB dm-verity v1 consistency checks against a supplied SHA-256 root.

use std::{io, thread};

use sha2::{Digest, Sha256};
use sutram_io::ByteSource;

use crate::{FsError, Result, VbmetaDescriptor};

const DIGEST_SIZE: usize = 32;
const MIN_BLOCK_SIZE: u32 = 512;
const MAX_BLOCK_SIZE: u32 = 65536;
const MAX_READ_BYTES: usize = 1 << 20;
const MAX_WORKERS: usize = 4;
const MIN_BYTES_PER_WORKER: u64 = 2 << 20;

/// Whether the protected data and hash tree agree with the supplied root digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerityStatus {
    /// Every protected data block and all tree blocks match their expected digests.
    Match,
    /// At least one data or tree block disagrees with its expected digest.
    Mismatch,
}

/// Findings from a complete traversal of the reachable dm-verity tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerityReport {
    /// Consistency with the descriptor, not an authenticity or boot-policy verdict.
    pub status: VerityStatus,
    /// Lowest zero-based index of a data block that failed an authenticated check.
    pub first_data_mismatch: Option<u64>,
    /// Number of data blocks that failed an authenticated check. If coverage is
    /// partial, this is a lower bound, not a count for the whole partition.
    pub data_mismatch_count: u64,
    /// Data blocks compared with digests authenticated by the supplied root.
    pub data_blocks_checked: u64,
    /// Data blocks in the descriptor's protected image range.
    pub data_blocks_total: u64,
    /// Partition-relative byte offset of the first failed hash block encountered
    /// in traversal order. Its descendants are not checked against its digests.
    pub first_tree_mismatch_offset: Option<u64>,
    /// Whether the descriptor declares a FEC region. FEC bytes are never read.
    pub fec_present: bool,
}

/// Check an explicitly supplied partition against an AVB SHA-256 hashtree descriptor.
///
/// **This checks consistency only. It does not authenticate vbmeta, its public
/// key, the descriptor, or the partition name.** A caller making authenticity
/// claims must establish trust in the descriptor separately. Supply a stable,
/// partition-relative view (sparse-decoded if needed); names are not used to
/// locate or open a source. Declared FEC extents are validated; parity bytes
/// are never read. No bytes are changed.
///
/// Large scans may read disjoint ranges concurrently. An error does not cancel
/// other workers; all are joined before returning, so a blocked read can delay
/// an error result. Read errors are returned in subtree traversal order.
///
/// Returns [`VerityStatus::Mismatch`] only for a digest comparison that failed.
/// Unsupported algorithms/versions, persistent roots, invalid geometry, and
/// incomplete reads are errors rather than mismatch verdicts.
pub fn verify_verity(src: &dyn ByteSource, descriptor: &VbmetaDescriptor) -> Result<VerityReport> {
    verify_verity_with_workers(src, descriptor, worker_count)
}

fn verify_verity_with_workers(
    src: &dyn ByteSource,
    descriptor: &VbmetaDescriptor,
    choose_workers: impl FnOnce(u64) -> usize,
) -> Result<VerityReport> {
    let VbmetaDescriptor::Hashtree {
        dm_verity_version,
        image_size,
        tree_offset,
        tree_size,
        data_block_size,
        hash_block_size,
        fec_num_roots,
        fec_offset,
        fec_size,
        hash_algorithm,
        salt_len,
        salt,
        root_digest_len,
        root_digest,
        ..
    } = descriptor
    else {
        return Err(FsError::InvalidInput {
            msg: "dm-verity verification requires a hashtree descriptor".into(),
        });
    };
    if *dm_verity_version != 1 || hash_algorithm != "sha256" {
        return Err(FsError::Unsupported {
            msg: format!(
                "unsupported dm-verity version/algorithm: {dm_verity_version}/{hash_algorithm}"
            ),
        });
    }
    if *salt_len as usize != salt.len() || *root_digest_len as usize != root_digest.len() {
        return Err(FsError::corrupt(
            0,
            "dm-verity salt or root length disagrees with descriptor",
        ));
    }
    if root_digest.is_empty() {
        return Err(FsError::Unsupported {
            msg: "dm-verity descriptor has no inline root (persistent root digest)".into(),
        });
    }
    if root_digest.len() != DIGEST_SIZE {
        return Err(FsError::corrupt(
            0,
            "dm-verity SHA-256 root must be 32 bytes",
        ));
    }
    for size in [*data_block_size, *hash_block_size] {
        if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&size) || !size.is_power_of_two() {
            return Err(FsError::corrupt(
                0,
                "invalid dm-verity data or hash block size",
            ));
        }
    }
    let data_size = u64::from(*data_block_size);
    let hash_size = u64::from(*hash_block_size);
    if *image_size == 0 || image_size % data_size != 0 {
        return Err(FsError::corrupt(
            0,
            "dm-verity image size is not a nonzero multiple of the data block size",
        ));
    }
    if tree_offset < image_size || (*tree_size != 0 && tree_offset % hash_size != 0) {
        return Err(FsError::corrupt(
            *tree_offset,
            "dm-verity tree overlaps protected data or is unaligned",
        ));
    }
    let tree_end = checked_end(*tree_offset, *tree_size)?;
    let data_blocks = *image_size / data_size;
    if data_blocks > 1 && *tree_size == 0 {
        return Err(FsError::Unsupported {
            msg: "dm-verity hash tree is not stored in the partition".into(),
        });
    }
    let digests_per_block = hash_size / DIGEST_SIZE as u64;
    // Derive each level bottom-up, reserving its exact span from the end
    // so levels can then be visited top-down in AVB's reverse on-disk order.
    let mut level_end = tree_end;
    let mut digest_count = data_blocks;
    let mut levels = Vec::new();
    while digest_count > 1 {
        let blocks = digest_count.div_ceil(digests_per_block);
        let offset = blocks
            .checked_mul(hash_size)
            .and_then(|bytes| level_end.checked_sub(bytes))
            .filter(|&offset| offset >= *tree_offset)
            .ok_or_else(|| {
                FsError::corrupt(*tree_offset, "dm-verity tree is smaller than its geometry")
            })?;
        // Each step shrinks by at least a factor of 16 aside from rounding;
        // the u64 data block count bounds both tree depth and buffer count.
        levels.push(Level {
            offset,
            digest_count,
            block: vec![0; hash_size as usize],
        });
        level_end = offset;
        digest_count = blocks;
    }
    if level_end != *tree_offset {
        return Err(FsError::corrupt(
            *tree_offset,
            "dm-verity tree is larger than its geometry",
        ));
    }
    levels.reverse();

    let fec_present = *fec_num_roots != 0;
    if fec_present {
        if *fec_size == 0 || *fec_offset < tree_end {
            return Err(FsError::corrupt(
                *fec_offset,
                "dm-verity FEC region is empty or overlaps protected data/tree",
            ));
        }
        checked_end(*fec_offset, *fec_size)?;
    } else if *fec_size != 0 || *fec_offset != 0 {
        return Err(FsError::corrupt(
            *fec_offset,
            "dm-verity FEC region declared without FEC roots",
        ));
    }
    let source_len = src.len();
    check_range(source_len, 0, *image_size)?;
    check_range(source_len, *tree_offset, *tree_size)?;
    if fec_present {
        check_range(source_len, *fec_offset, *fec_size)?;
    }

    let data_size = data_size as usize;
    let chunk_blocks = if levels.is_empty() {
        1
    } else {
        (MAX_READ_BYTES / data_size).min(digests_per_block as usize)
    };
    let mut verifier = Verifier {
        src,
        salted: Sha256::new_with_prefix(salt),
        data_size,
        data: vec![0; chunk_blocks * data_size],
        report: VerityReport {
            status: VerityStatus::Match,
            first_data_mismatch: None,
            data_mismatch_count: 0,
            data_blocks_checked: 0,
            data_blocks_total: data_blocks,
            first_tree_mismatch_offset: None,
            fec_present,
        },
    };
    if let Some((root, children)) = levels.split_first_mut() {
        if let Some((_, digests)) = verifier.read_tree(root, 0, root_digest)? {
            let workers = choose_workers(*image_size).min(digests.len() / DIGEST_SIZE);
            if children.is_empty() {
                verifier.check_data(0, digests)?;
            } else if workers > 1 {
                verifier.check_children_parallel(children, digests, workers)?;
            } else {
                verifier.check_children(children, 0, digests)?;
            }
        }
    } else {
        // avbtool commits a single data block directly, with no tree on disk.
        verifier.check_data(0, root_digest)?;
    }
    Ok(verifier.report)
}

fn checked_end(offset: u64, size: u64) -> Result<u64> {
    offset
        .checked_add(size)
        .ok_or_else(|| FsError::corrupt(offset, "dm-verity region end overflows"))
}

fn check_range(source_len: u64, offset: u64, size: u64) -> Result<()> {
    let available = source_len.saturating_sub(offset);
    if offset > source_len || size > available {
        return Err(FsError::truncated(offset, size, available));
    }
    Ok(())
}

fn worker_count(image_size: u64) -> usize {
    let useful = (image_size / MIN_BYTES_PER_WORKER).clamp(1, MAX_WORKERS as u64) as usize;
    if useful == 1 {
        return 1;
    }
    useful.min(thread::available_parallelism().map_or(1, usize::from))
}

#[derive(Clone)]
struct Level {
    offset: u64,
    /// Number of actual digest slots in this level (excludes padding).
    digest_count: u64,
    block: Vec<u8>,
}

#[derive(Clone)]
struct Verifier<'a> {
    src: &'a dyn ByteSource,
    salted: Sha256,
    data_size: usize,
    data: Vec<u8>,
    report: VerityReport,
}

fn hash(salted: &Sha256, block: &[u8]) -> [u8; DIGEST_SIZE] {
    let mut state = salted.clone();
    state.update(block);
    state.finalize().into()
}

impl Verifier<'_> {
    fn read_tree<'level>(
        &mut self,
        level: &'level mut Level,
        index: u64,
        expected: &[u8],
    ) -> Result<Option<(u64, &'level [u8])>> {
        // Only called with block indexes and spans from the checked geometry.
        let block_size = level.block.len();
        let offset = level.offset + index * block_size as u64;
        self.src
            .read_exact_at(offset, &mut level.block)
            .map_err(FsError::Io)?;
        if hash(&self.salted, &level.block) != expected {
            self.report.status = VerityStatus::Mismatch;
            self.report.first_tree_mismatch_offset.get_or_insert(offset);
            return Ok(None);
        }
        let slots = block_size / DIGEST_SIZE;
        let first = index * slots as u64;
        let len = (level.digest_count - first).min(slots as u64) as usize;
        Ok(Some((first, &level.block[..len * DIGEST_SIZE])))
    }

    fn check_children(&mut self, levels: &mut [Level], first: u64, digests: &[u8]) -> Result<()> {
        let Some((level, children)) = levels.split_first_mut() else {
            return self.check_data(first, digests);
        };
        for (i, expected) in digests.chunks_exact(DIGEST_SIZE).enumerate() {
            if let Some((next, digests)) = self.read_tree(level, first + i as u64, expected)? {
                self.check_children(children, next, digests)?;
            }
        }
        Ok(())
    }

    fn check_children_parallel(
        &mut self,
        levels: &[Level],
        digests: &[u8],
        workers: usize,
    ) -> Result<()> {
        let slots_per_worker = (digests.len() / DIGEST_SIZE).div_ceil(workers);
        thread::scope(|scope| {
            let mut pending = Vec::with_capacity(workers);
            // The root was read and authenticated once. Each worker owns a
            // disjoint, contiguous range of its child subtrees and scratch.
            for (i, digests) in digests.chunks(slots_per_worker * DIGEST_SIZE).enumerate() {
                let mut worker = self.clone();
                let mut levels = levels.to_vec();
                let first = (i * slots_per_worker) as u64;
                let handle =
                    thread::Builder::new().spawn_scoped(scope, move || -> Result<VerityReport> {
                        worker.check_children(&mut levels, first, digests)?;
                        Ok(worker.report)
                    });
                let failed = handle.is_err();
                pending.push(handle);
                if failed {
                    break;
                }
            }
            // Join in subtree order, so first findings are identical to a
            // serial depth-first scan even when a later worker finishes first.
            // Join all launched workers even after an I/O or spawn failure.
            let mut first_error = None;
            for handle in pending {
                let finished = handle.map_err(FsError::Io).and_then(|handle| {
                    handle
                        .join()
                        .map_err(|_| FsError::Io(io::Error::other("dm-verity worker panicked")))?
                });
                let other = match finished {
                    Ok(report) => report,
                    Err(err) => {
                        first_error.get_or_insert(err);
                        continue;
                    }
                };
                if other.status == VerityStatus::Mismatch {
                    self.report.status = VerityStatus::Mismatch;
                }
                self.report.first_tree_mismatch_offset = self
                    .report
                    .first_tree_mismatch_offset
                    .or(other.first_tree_mismatch_offset);
                self.report.first_data_mismatch = self
                    .report
                    .first_data_mismatch
                    .or(other.first_data_mismatch);
                self.report.data_mismatch_count += other.data_mismatch_count;
                self.report.data_blocks_checked += other.data_blocks_checked;
            }
            first_error.map_or(Ok(()), Err)
        })
    }

    fn check_data(&mut self, mut index: u64, expected: &[u8]) -> Result<()> {
        let chunk_digests = (self.data.len() / self.data_size) * DIGEST_SIZE;
        for digests in expected.chunks(chunk_digests) {
            let len = digests.len() / DIGEST_SIZE;
            let bytes = &mut self.data[..len * self.data_size];
            self.src
                .read_exact_at(index * self.data_size as u64, bytes)
                .map_err(FsError::Io)?;
            for (i, (block, digest)) in bytes
                .chunks_exact(self.data_size)
                .zip(digests.chunks_exact(DIGEST_SIZE))
                .enumerate()
            {
                if hash(&self.salted, block) != digest {
                    self.report.status = VerityStatus::Mismatch;
                    self.report
                        .first_data_mismatch
                        .get_or_insert(index + i as u64);
                    self.report.data_mismatch_count += 1;
                }
            }
            self.report.data_blocks_checked += len as u64;
            index += len as u64;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
