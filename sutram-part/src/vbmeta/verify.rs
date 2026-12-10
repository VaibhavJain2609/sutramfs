use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use sha2::{Digest, Sha256, Sha512};
use sutram_io::{le, ByteSource};

use super::{
    decode_footer_tail, parse_descriptors, VbmetaDescriptor, FOOTER_SCAN_BYTES, FOOTER_SIZE,
    MAX_PARTITION_NAME_BYTES, MAX_VBMETA_BYTES, VBMETA_HEADER_SIZE, VBMETA_MAGIC,
};
use crate::{FsError, Result};

const MAX_CHAIN_DEPTH: usize = 8;
const MAX_VBMETA_NODES: usize = 64;
const MAX_METADATA_BYTES: u64 = 32 << 20;
const HASH_CHUNK_BYTES: usize = 64 << 10;
const DO_NOT_USE_AB: u32 = 1;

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
    /// Number of hashtree descriptors skipped by this whole-image hash check.
    pub skipped_hashtrees: usize,
}

impl VbmetaHashReport {
    /// Whether at least one whole-image hash was checked, every such hash matched
    /// and no unknown tags were seen. Skipped hashtrees do not affect this verdict.
    pub fn all_hashes_match(&self) -> bool {
        !self.hashes.is_empty()
            && self.unknown_descriptors == 0
            && self
                .hashes
                .iter()
                .all(|finding| finding.status == HashDescriptorStatus::Match)
    }
}

/// Follow AVB chains and compare whole-image hashes using only the supplied sources.
///
/// `root` names an exact entry in `partitions`. Sources must be stable, decoded,
/// partition-relative views. The selected slot applies only to nonempty descriptor
/// names without `DO_NOT_USE_AB`. Empty hash names bind to the originating partition
/// only if it contains footer-located vbmeta; an empty chain name is invalid.
/// The root, bindings, and descriptor partition names are limited to 31 UTF-8
/// bytes, including any slot suffix applied when resolving a name.
///
/// Metadata is resolved from a recognized footer or, if no footer is found, from
/// offset zero. A malformed footer never falls back to offset zero. Each child
/// must contain the same public key bytes as its delegating descriptor. **This
/// is not signature, boot policy, rollback protection, or root-of-trust validation.**
/// Hashtree descriptors are not checked by this function.
///
/// The first lookup, parse, support or read error terminates the walk without
/// an aggregate report. A hash mismatch is a finding, not an error; subsequent
/// comparisons still run. The walk rejects duplicate references to vbmeta nodes
/// or hash targets and caps traversal at eight edges, 64 nodes and 32 MiB of
/// metadata (charged for each declared blob plus its footer scan).
pub fn verify_vbmeta_hashes(
    root: &str,
    partitions: &[(&str, &dyn ByteSource)],
    slot: AvbSlot,
) -> Result<VbmetaHashReport> {
    validate_binding_name(root)?;
    let mut sources = BTreeMap::new();
    for &(name, source) in partitions {
        validate_binding_name(name)?;
        if sources.insert(name, source).is_some() {
            return Err(FsError::InvalidInput {
                msg: format!("duplicate partition binding {name:?}"),
            });
        }
    }
    let mut walk = Walker {
        sources,
        slot,
        metadata_left: MAX_METADATA_BYTES,
        seen_nodes: BTreeSet::new(),
        ancestors: Vec::new(),
        seen_hashes: BTreeSet::new(),
        report: VbmetaHashReport {
            nodes: Vec::new(),
            hashes: Vec::new(),
            unknown_descriptors: 0,
            skipped_hashtrees: 0,
        },
    };
    walk.visit(root, None)?;
    Ok(walk.report)
}

fn validate_binding_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_PARTITION_NAME_BYTES || name.contains(char::is_control) {
        return Err(FsError::InvalidInput {
            msg: format!("partition names must be nonempty, at most {MAX_PARTITION_NAME_BYTES} UTF-8 bytes, and contain no control characters"),
        });
    }
    Ok(())
}

struct Walker<'a> {
    sources: BTreeMap<&'a str, &'a dyn ByteSource>,
    slot: AvbSlot,
    metadata_left: u64,
    seen_nodes: BTreeSet<&'a str>,
    ancestors: Vec<&'a str>,
    seen_hashes: BTreeSet<&'a str>,
    report: VbmetaHashReport,
}

impl<'a> Walker<'a> {
    fn lookup(&self, name: &str) -> Result<(&'a str, &'a dyn ByteSource)> {
        self.sources
            .get_key_value(name)
            .map(|(&name, &source)| (name, source))
            .ok_or_else(|| FsError::NotFound {
                path: name.to_owned(),
            })
    }

    fn resolve_name(&self, name: &str, flags: u32, vbmeta_offset: u64) -> Result<String> {
        if flags & !DO_NOT_USE_AB != 0 {
            return Err(FsError::unsupported(format!(
                "{name:?}: AVB descriptor flags {flags:#x}"
            )));
        }
        let suffix = if flags & DO_NOT_USE_AB != 0 || name.is_empty() {
            ""
        } else {
            match self.slot {
                AvbSlot::Unslotted => "",
                AvbSlot::A => "_a",
                AvbSlot::B => "_b",
            }
        };
        if name.len() + suffix.len() > MAX_PARTITION_NAME_BYTES {
            return Err(FsError::corrupt(
                vbmeta_offset,
                format!("resolved partition name exceeds {MAX_PARTITION_NAME_BYTES} bytes: {name:?}{suffix}"),
            ));
        }
        Ok(format!("{name}{suffix}"))
    }

    fn visit(&mut self, name: &str, delegated_key: Option<&[u8]>) -> Result<()> {
        let depth = self.ancestors.len();
        if depth > MAX_CHAIN_DEPTH {
            return Err(FsError::unsupported(format!(
                "{name:?}: vbmeta chain depth exceeds {MAX_CHAIN_DEPTH}"
            )));
        }
        let (name, source) = self.lookup(name)?;
        if self.ancestors.contains(&name) {
            return Err(FsError::corrupt(
                0,
                format!("vbmeta chain cycle at {name:?}"),
            ));
        }
        if !self.seen_nodes.insert(name) {
            return Err(FsError::corrupt(
                0,
                format!("duplicate vbmeta node {name:?}"),
            ));
        }
        if self.seen_nodes.len() > MAX_VBMETA_NODES {
            return Err(FsError::unsupported(format!(
                "vbmeta chain exceeds {MAX_VBMETA_NODES} nodes"
            )));
        }

        let node = read_node(source, name, delegated_key, &mut self.metadata_left)?;
        self.report.nodes.push(VbmetaNode {
            partition_name: name.to_owned(),
            depth,
            vbmeta_offset: node.offset,
        });
        self.ancestors.push(name);
        for descriptor in node.descriptors {
            match descriptor {
                VbmetaDescriptor::ChainPartition {
                    partition_name,
                    public_key,
                    flags,
                    ..
                } => {
                    if partition_name.is_empty() || public_key.is_empty() {
                        return Err(FsError::corrupt(node.offset, format!("{name:?}: chain descriptor lacks a partition name or delegated key")));
                    }
                    let target = self.resolve_name(&partition_name, flags, node.offset)?;
                    self.visit(&target, Some(&public_key))?;
                }
                VbmetaDescriptor::Hash {
                    partition_name,
                    image_size,
                    hash_algorithm,
                    salt,
                    digest,
                    flags,
                    ..
                } => {
                    let target = self.resolve_name(&partition_name, flags, node.offset)?;
                    if target.is_empty() && node.original_size.is_none() {
                        return Err(FsError::unsupported(format!(
                            "{name:?}: unnamed hash needs a footer-bearing partition image"
                        )));
                    }
                    let (target_name, target_source) = if target.is_empty() {
                        (name, source)
                    } else {
                        self.lookup(&target)?
                    };
                    if target_name == name
                        && node.original_size.is_some_and(|size| image_size > size)
                    {
                        return Err(FsError::corrupt(
                            node.offset,
                            format!(
                                "{name:?}: hash exceeds original image size declared by its footer"
                            ),
                        ));
                    }
                    if !self.seen_hashes.insert(target_name) {
                        return Err(FsError::corrupt(
                            node.offset,
                            format!("duplicate hash descriptor for {target_name:?}"),
                        ));
                    }
                    let status = compare_hash(
                        target_name,
                        target_source,
                        image_size,
                        &hash_algorithm,
                        &salt,
                        &digest,
                    )?;
                    self.report.hashes.push(HashDescriptorReport {
                        partition_name: target_name.to_owned(),
                        vbmeta_partition: name.to_owned(),
                        image_size,
                        status,
                    });
                }
                VbmetaDescriptor::Hashtree { .. } => self.report.skipped_hashtrees += 1,
                VbmetaDescriptor::Unknown { .. } => self.report.unknown_descriptors += 1,
                VbmetaDescriptor::Property { .. } | VbmetaDescriptor::KernelCmdline { .. } => {}
            }
        }
        self.ancestors.pop();
        Ok(())
    }
}

struct Node {
    offset: u64,
    original_size: Option<u64>,
    descriptors: Vec<VbmetaDescriptor>,
}

fn charge(remaining: &mut u64, bytes: u64) -> Result<()> {
    *remaining = remaining
        .checked_sub(bytes)
        .ok_or_else(|| FsError::unsupported("vbmeta chain exceeds 32 MiB metadata budget"))?;
    Ok(())
}

fn read_node(
    source: &dyn ByteSource,
    name: &str,
    delegated_key: Option<&[u8]>,
    metadata_left: &mut u64,
) -> Result<Node> {
    let len = source.len();
    let footer = if len >= FOOTER_SIZE {
        let scan = len.min(FOOTER_SCAN_BYTES);
        charge(metadata_left, scan)?;
        let mut tail = [0u8; FOOTER_SCAN_BYTES as usize];
        let start = len - scan;
        let tail = &mut tail[..scan as usize];
        source.read_exact_at(start, tail)?;
        decode_footer_tail(tail, start)
    } else {
        None
    };
    let (offset, extent, original_size) = if let Some(footer) = footer {
        if footer.version.0 != 1 {
            return Err(FsError::unsupported(format!(
                "{name:?}: AVB footer version {:?}",
                footer.version
            )));
        }
        if footer.vbmeta_size < VBMETA_HEADER_SIZE
            || footer.vbmeta_size > MAX_VBMETA_BYTES
            || footer.original_image_size > footer.vbmeta_offset
            || footer
                .vbmeta_offset
                .checked_add(footer.vbmeta_size)
                .is_none_or(|end| end > footer.footer_offset)
        {
            return Err(FsError::corrupt(
                footer.footer_offset,
                format!("{name:?}: invalid AVB footer vbmeta extent"),
            ));
        }
        (
            footer.vbmeta_offset,
            footer.vbmeta_size,
            Some(footer.original_image_size),
        )
    } else {
        (0, len, None)
    };

    // All subsequent ranges are validated inside the chosen extent first.
    // In particular, a short footer-declared extent cannot borrow bytes
    // from padding, another partition, or the footer itself.
    if extent < VBMETA_HEADER_SIZE {
        return Err(FsError::truncated(offset, VBMETA_HEADER_SIZE, extent));
    }
    charge(metadata_left, VBMETA_HEADER_SIZE)?;
    let mut header = [0u8; VBMETA_HEADER_SIZE as usize];
    source.read_exact_at(offset, &mut header)?;
    if !header.starts_with(VBMETA_MAGIC) {
        return Err(FsError::corrupt(
            offset,
            format!("{name:?}: no vbmeta AVB0 magic"),
        ));
    }
    let major = le::u32_be(&header, 4).unwrap_or(0);
    let minor = le::u32_be(&header, 8).unwrap_or(0);
    // AVB_VERSION_MAJOR/MINOR from AOSP android-15.0.0_r1 (1.3).
    if major != 1 || minor > 3 {
        return Err(FsError::unsupported(format!(
            "{name:?}: vbmeta requires libavb version {major}.{minor}"
        )));
    }
    let field = |at| le::u64_be(&header, at).unwrap_or(0);
    let auth = field(12);
    let aux = field(20);
    let Some(total) = VBMETA_HEADER_SIZE
        .checked_add(auth)
        .and_then(|n| n.checked_add(aux))
    else {
        return Err(FsError::corrupt(
            offset,
            format!("{name:?}: vbmeta size overflow"),
        ));
    };
    if total > MAX_VBMETA_BYTES || auth % 64 != 0 || aux % 64 != 0 {
        return Err(FsError::corrupt(
            offset,
            format!("{name:?}: invalid vbmeta block sizes"),
        ));
    }
    if total > extent {
        return Err(FsError::truncated(offset, total, extent));
    }
    charge(metadata_left, total - VBMETA_HEADER_SIZE)?;
    // Validate layout only; the authentication block and key metadata are
    // never interpreted, and no signature is checked.
    let region = |at, extent, label| {
        let start = field(at);
        let size = field(at + 8);
        start
            .checked_add(size)
            .filter(|&end| end <= extent)
            .map(|end| start..end)
            .ok_or_else(|| {
                FsError::corrupt(
                    offset + at as u64,
                    format!("{name:?}: {label} exceeds its vbmeta block"),
                )
            })
    };
    let hash = region(32, auth, "authentication hash")?;
    let sig = region(48, auth, "signature")?;
    if ranges_overlap(&hash, &sig) {
        return Err(FsError::corrupt(
            offset + 48,
            format!("{name:?}: signature overlaps authentication hash"),
        ));
    }
    let key = region(64, aux, "public key")?;
    let key_metadata = region(80, aux, "public key metadata")?;
    let desc = region(96, aux, "descriptors")?;
    if ranges_overlap(&key, &desc)
        || ranges_overlap(&key_metadata, &desc)
        || ranges_overlap(&key, &key_metadata)
    {
        return Err(FsError::corrupt(
            offset + 64,
            format!("{name:?}: overlapping auxiliary block regions"),
        ));
    }
    let aux_base = offset + VBMETA_HEADER_SIZE + auth;
    if let Some(expected) = delegated_key {
        let at = aux_base + key.start;
        if key.is_empty() || key.end - key.start != expected.len() as u64 {
            return Err(FsError::corrupt(
                at,
                format!("{name:?}: missing public key or key size differs from delegation"),
            ));
        }
        let mut key = vec![0; expected.len()];
        source.read_exact_at(at, &mut key)?;
        if key != expected {
            return Err(FsError::corrupt(
                at,
                format!("{name:?}: public key bytes differ from delegation"),
            ));
        }
    }
    let desc_at = aux_base + desc.start;
    let mut bytes = vec![0; (desc.end - desc.start) as usize];
    source.read_exact_at(desc_at, &mut bytes)?;
    let mut warnings = Vec::new();
    let descriptors = parse_descriptors(&bytes, desc_at, &mut warnings, true);
    if let Some(issue) = warnings.into_iter().next() {
        return Err(FsError::corrupt(desc_at, format!("{name:?}: {issue}")));
    }
    Ok(Node {
        offset,
        original_size,
        descriptors,
    })
}

fn ranges_overlap(a: &Range<u64>, b: &Range<u64>) -> bool {
    !a.is_empty() && !b.is_empty() && a.start < b.end && b.start < a.end
}

fn compare_hash(
    name: &str,
    source: &dyn ByteSource,
    image_size: u64,
    algorithm: &str,
    salt: &[u8],
    expected: &[u8],
) -> Result<HashDescriptorStatus> {
    if expected.is_empty() {
        return Err(FsError::unsupported(format!(
            "{name:?}: persistent AVB hash digest is not in the descriptor"
        )));
    }
    let matches = match algorithm {
        "sha256" => hash_matches::<Sha256>(source, image_size, salt, expected)?,
        "sha512" => hash_matches::<Sha512>(source, image_size, salt, expected)?,
        _ => {
            return Err(FsError::unsupported(format!(
                "{name:?}: AVB hash algorithm {algorithm:?}"
            )))
        }
    };
    Ok(if matches {
        HashDescriptorStatus::Match
    } else {
        HashDescriptorStatus::Mismatch
    })
}

fn hash_matches<D: Digest>(
    source: &dyn ByteSource,
    image_size: u64,
    salt: &[u8],
    expected: &[u8],
) -> Result<bool> {
    let len = source.len();
    if image_size > len {
        return Err(FsError::truncated(0, image_size, len));
    }
    let mut h = D::new();
    h.update(salt);
    let mut buffer = vec![0; image_size.min(HASH_CHUNK_BYTES as u64) as usize];
    let mut offset = 0;
    while offset < image_size {
        let n = (image_size - offset).min(buffer.len() as u64) as usize;
        source.read_exact_at(offset, &mut buffer[..n])?;
        h.update(&buffer[..n]);
        offset += n as u64;
    }
    Ok(h.finalize()[..] == *expected)
}
