use sutram_io::ByteSource;

use crate::Result;

/// Slot resolution for AVB partition names.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AvbSlot {
    /// Resolve descriptor names exactly, as in a factory image package.
    #[default]
    Unslotted,
    /// Append `_a` unless the descriptor sets `DO_NOT_USE_AB`.
    A,
    /// Append `_b` unless the descriptor sets `DO_NOT_USE_AB`.
    B,
}

/// Whether a partition's protected bytes agree with a supplied hash descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashDescriptorStatus {
    /// The computed digest equals the descriptor's digest.
    Match,
    /// The computed digest differs from the descriptor's digest.
    Mismatch,
}

/// One whole-image hash comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashDescriptorReport {
    /// Resolved name of the protected partition.
    pub partition_name: String,
    /// Resolved name of the partition holding the descriptor.
    pub vbmeta_partition: String,
    /// Number of protected bytes compared, starting at offset zero.
    pub image_size: u64,
    /// Comparison result; not an authenticity verdict.
    pub status: HashDescriptorStatus,
}

/// Location of a visited vbmeta blob (root or chained).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VbmetaNode {
    /// Resolved name of the partition holding the metadata.
    pub partition_name: String,
    /// Number of chain edges from the root.
    pub depth: usize,
    /// Partition-relative byte offset of the vbmeta blob.
    pub vbmeta_offset: u64,
}

/// Read-only findings about AVB metadata and whole-image hash consistency.
#[derive(Debug)]
pub struct VbmetaHashReport {
    /// Metadata nodes visited in depth-first descriptor order.
    pub nodes: Vec<VbmetaNode>,
    /// Hash comparisons in depth-first descriptor order.
    pub hashes: Vec<HashDescriptorReport>,
    /// Number of descriptors with unrecognized tags; none were checked.
    pub unknown_descriptors: usize,
}

impl VbmetaHashReport {
    /// Whether at least one hash was checked, every hash matched and no unknown tags were seen.
    pub fn all_hashes_match(&self) -> bool {
        todo!("FSS-278 aggregate findings")
    }
}

/// Follow AVB chains and compare whole-image hashes using only the supplied sources.
pub fn verify_vbmeta_hashes(
    _root: &str,
    _partitions: &[(&str, &dyn ByteSource)],
    _slot: AvbSlot,
) -> Result<VbmetaHashReport> {
    todo!("FSS-278 chain and hash verification")
}
