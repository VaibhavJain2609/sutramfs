//! Read-only evidence for Android userdata metadata encryption.
//!
//! The expected AOSP vold key paths are corroboration, not cryptographic proof
//! that the key pair belongs to this userdata. Only standard ext-family and F2FS
//! superblock locations are checked. Stale or reused metadata, other filesystems,
//! or damage that destroys all recognizable signatures can look the same as
//! encryption.

use sutram_fs::{DetectConfidence, EntryKind, FileSystem, FsEntryStatus, FsParser};
use sutram_io::ByteSource;

const KEY_DIRS: [&str; 3] = [
    "/vold",
    "/vold/metadata_encryption",
    "/vold/metadata_encryption/key",
];
const KEY_PATHS: [&str; 2] = [
    "/vold/metadata_encryption/key/encrypted_key",
    "/vold/metadata_encryption/key/keymaster_key_blob",
];
const MAX_ENTRIES: usize = 4096;
const PROBE_BYTES: usize = 8192;

/// Availability of corroborating evidence in the metadata partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataKeys {
    /// The walker reported both expected nonempty regular files and their parent
    /// directories as live, with no reported inode warnings on the matched records.
    Found,
    /// No partition was identified as metadata.
    MissingPartition,
    /// More than one metadata partition was identified; no association was assumed.
    AmbiguousPartition,
    /// There is no corresponding enabled userdata partition to examine.
    NotExamined,
    /// The metadata partition exceeds the layout assessment's size limit.
    PartitionTooLarge,
    /// No suitable parser could read the metadata filesystem or its directory records.
    Unreadable,
    /// No complete live pair was found in the expected directory.
    InsufficientArtifacts,
    /// The directory-entry budget was exceeded before the pair was found.
    ScanLimitReached,
}

impl MetadataKeys {
    /// Paths relative to the metadata filesystem root, not the host filesystem.
    pub fn paths(self) -> &'static [&'static str] {
        if self == Self::Found {
            &KEY_PATHS
        } else {
            &[]
        }
    }

    /// Short evidence description suitable for a report.
    pub fn description(self) -> &'static str {
        match self {
            Self::Found => "vold key paths reported live by the filesystem parser",
            Self::MissingPartition => "no metadata partition",
            Self::AmbiguousPartition => "multiple metadata partitions; cannot associate keys",
            Self::NotExamined => {
                "no corresponding enabled userdata partition; metadata not examined"
            }
            Self::PartitionTooLarge => "metadata partition exceeds the 128 MiB assessment limit",
            Self::Unreadable => "metadata filesystem is unreadable with the supplied parsers",
            Self::InsufficientArtifacts => {
                "no complete live vold key pair in the expected directory"
            }
            Self::ScanLimitReached => "metadata directory scan limit reached",
        }
    }
}

/// Inspect at most 4096 filesystem entries for the standard vold key pair.
///
/// Use a mount with content/magic checks and orphan discovery disabled. This
/// function consumes entry records only, never opens files or follows links.
/// Underlying filesystem/container reads can include inline data or cache a
/// larger block; this function never inspects or emits those payload bytes.
/// The entry limit does not bound the caller's mount or internal parser work.
/// A `Live` record is not proof of intact directory ancestry. The ext4 walker
/// can report mapped directory entries past the parent inode's declared size;
/// the F2FS walker can report directory entries from blocks not confirmed live
/// by the Segment Information Table (SIT). Such records can still corroborate.
/// This check does not infer how keys are protected or validate their contents
/// or usability.
pub fn discover_metadata_keys(fs: &dyn FileSystem) -> MetadataKeys {
    let mut dirs = [false; KEY_DIRS.len()];
    let mut keys = [false; KEY_PATHS.len()];
    for (i, entry) in fs.walk().enumerate() {
        if i == MAX_ENTRIES {
            return MetadataKeys::ScanLimitReached;
        }
        let Ok(entry) = entry else {
            return MetadataKeys::Unreadable;
        };
        if entry.status != FsEntryStatus::Live {
            continue;
        }
        // Ext4 can emit a live record even when its inode is unallocated or
        // fails its checksum. Neither is corroboration.
        if entry.meta.get("inode_unallocated").map(String::as_str) == Some("true")
            || entry.meta.get("inode_csum").map(String::as_str) == Some("bad")
        {
            // Ext4 and F2FS emit the root before its children. An explicit
            // root warning disqualifies every path; a root record is optional.
            if entry.path == "/" {
                return MetadataKeys::InsufficientArtifacts;
            }
            continue;
        }
        match entry.kind {
            EntryKind::Directory => {
                if let Some(i) = KEY_DIRS.iter().position(|p| *p == entry.path) {
                    dirs[i] = true;
                }
            }
            EntryKind::File if entry.size > 0 => {
                if let Some(i) = KEY_PATHS.iter().position(|p| *p == entry.path) {
                    keys[i] = true;
                }
            }
            _ => {}
        }
        if dirs.into_iter().all(|found| found) && keys.into_iter().all(|found| found) {
            return MetadataKeys::Found;
        }
    }
    MetadataKeys::InsufficientArtifacts
}

/// Why the evidence could not classify userdata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownReason {
    /// Empty, too short, truncated, or I/O error at the probe locations.
    IncompleteUserdataProbe,
    /// The probe region is uniform or contains only zero/erased bytes.
    BlankUserdata,
    /// Ext-family/F2FS magic is visible but its superblock was not validated.
    UnvalidatedSuperblock,
    /// No supported signature and no qualifying live metadata key pair.
    NoCorroboratingKeys,
    /// A slotted metadata partition does not match the userdata slot.
    MetadataSlotMismatch,
}

/// Assessment of the userdata filesystem layer (not its individual files).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserdataState {
    /// A supplied parser confidently recognized a plaintext superblock; files may still use FBE.
    Plaintext(&'static str),
    /// No recognizable plaintext superblock, with corroborating vold key paths
    /// reported as live by the filesystem parser.
    MetadataEncrypted,
    /// Evidence is incomplete or inconclusive.
    Unknown(UnknownReason),
}

impl UserdataState {
    /// Stable label for text output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plaintext(_) => "Plaintext",
            Self::MetadataEncrypted => "MetadataEncrypted",
            Self::Unknown(_) => "Unknown",
        }
    }
}

impl std::fmt::Display for UserdataState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plaintext(fs) => write!(f, "plaintext {fs} superblock; does not rule out file-based encryption"),
            Self::MetadataEncrypted => f.write_str("consistent with metadata encryption (no plaintext ext/F2FS superblock; not cryptographic proof)"),
            Self::Unknown(UnknownReason::IncompleteUserdataProbe) => f.write_str("userdata probe incomplete or unreadable"),
            Self::Unknown(UnknownReason::BlankUserdata) => f.write_str("userdata probe is blank or uniform"),
            Self::Unknown(UnknownReason::UnvalidatedSuperblock) => f.write_str("unvalidated ext/F2FS superblock signature (damaged, truncated, or unsupported)"),
            Self::Unknown(UnknownReason::NoCorroboratingKeys) => f.write_str("no plaintext ext/F2FS superblock and no corroborating metadata keys"),
            Self::Unknown(UnknownReason::MetadataSlotMismatch) => f.write_str("metadata partition slot does not match userdata"),
        }
    }
}

/// Classify an identified Android userdata source. The caller supplies the
/// `ext4` and `f2fs` parsers for plaintext validation; known signatures block
/// an encrypted finding even without a matching parser or on a short read.
/// A populated-looking probe is not an entropy test or evidence on its own.
pub fn classify_userdata(
    src: &dyn ByteSource,
    parsers: &[&dyn FsParser],
    keys: MetadataKeys,
) -> UserdataState {
    use UnknownReason::*;
    use UserdataState::*;

    let Ok(head) = src.read_slice(0, PROBE_BYTES) else {
        return Unknown(IncompleteUserdataProbe);
    };
    let ext = head.get(0x438..0x43a) == Some(&[0x53, 0xef]);
    let f2fs = [0x400, 0x1400]
        .into_iter()
        .any(|off| head.get(off..off + 4) == Some(&[0x10, 0x20, 0xf5, 0xf2]));
    for parser in parsers {
        if ((ext && parser.name() == "ext4") || (f2fs && parser.name() == "f2fs"))
            && parser.detect(src) == DetectConfidence::Certain
        {
            return Plaintext(parser.name());
        }
    }
    if ext || f2fs {
        return Unknown(UnvalidatedSuperblock);
    }
    if head.len() < PROBE_BYTES {
        return Unknown(IncompleteUserdataProbe);
    }
    if head.iter().all(|&b| b == head[0]) || head.iter().all(|&b| matches!(b, 0 | 0xff)) {
        return Unknown(BlankUserdata);
    }
    if keys != MetadataKeys::Found {
        return Unknown(NoCorroboratingKeys);
    }
    // GPT views can claim bytes past the end of a truncated acquisition.
    if src.read_exact_at(src.len() - 1, &mut [0]).is_err() {
        return Unknown(IncompleteUserdataProbe);
    }
    MetadataEncrypted
}

/// One assessment for a named userdata partition.
#[derive(Debug, PartialEq, Eq)]
pub struct UserdataFinding {
    /// Partition label.
    pub partition: String,
    /// Outcome at the filesystem layer.
    pub state: UserdataState,
}

/// Optional filesystem-aware assessment, separate from `AndroidLayout::crypto`.
#[derive(Debug, PartialEq, Eq)]
pub struct MetadataEncryptionReport {
    /// Metadata partition examined, if there was exactly one candidate.
    pub metadata_partition: Option<String>,
    /// Result of looking for the standard vold key pair.
    pub keys: MetadataKeys,
    /// A finding for each identified, enabled userdata partition, in layout order.
    pub userdata: Vec<UserdataFinding>,
}
