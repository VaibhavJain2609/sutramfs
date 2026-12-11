//! # sutram-f2fs
//!
//! F2FS (Flash-Friendly File System) forensic parser — the filesystem used
//! on modern Android userdata partitions. Implements the SUTRAM-FS
//! contract (`sutram-fs` traits over `sutram-io` sources).
//!
//! Forensic features:
//!
//! * Streaming `walk()` — one [`FsEntry`] at a time; directories are read a
//!   dentry block at a time, never the whole filesystem.
//! * **Log-structured recovery** — F2FS never overwrites in place, so old
//!   copies persist: the *stale* SIT/NAT copies (previous checkpoint) still
//!   map deleted nids and earlier node versions; free segments still hold
//!   old node blocks. The walk scans all three sources.
//! * **Deleted artefacts** — dentry residue (bitmap-clear slots), stale-NAT
//!   nids, checkpoint orphan inodes, and inode nodes found in SIT-free
//!   segments are all emitted with `RecoveryState` assessment per extent
//!   (`Intact` / `PartiallyOverwritten` / `Unrecoverable` / `Unknown`).
//! * **Prior versions** — node blocks superseded by a newer checkpoint are
//!   emitted under `/$ORPHANED/` when their old block survives.
//! * **Provenance** — `disk_offset` is the dentry slot / node block that
//!   produced the entry; `allocated_ranges` are absolute byte extents.
//! * **Timestamps** — nsec-granularity atime/ctime/mtime plus `crtime`
//!   (when `EXTRA_ATTR` covers it) → `FsTimestamp`.
//! * **fscrypt metadata** — v1/v2 contexts from inline areas and external
//!   xattr nodes; canonical ciphertext names are preserved as Base64. Both
//!   per-file lookup and the bounded key inventory use the checkpoint-selected
//!   NAT table, not NAT journal overrides. See [`sutram_fs::fscrypt`] for
//!   metadata keys.
//! * **Magic verdicts** — bounded 4 KiB header check via `sutram-magic`.
//! * **Remnant carving** — [`scan_remnants`] sweeps SIT-free segments for
//!   stale blocks wholesale: inode nodes (deleted inode metadata + prior
//!   versions), non-inode nodes, and dentry blocks (dead directories'
//!   name tables); JSONL via [`scan_to_jsonl`].
//! * Lenient by default; `MountOptions::strict` aborts on first error.

#![forbid(unsafe_code)]

mod checkpoint;
mod crc32;
mod dentry;
mod fs;
mod node;
pub mod remnants;
mod sb;
mod tables;
mod walk;

pub use fs::{F2fsFs, F2fsParser};
pub use remnants::{
    scan_remnants, scan_to_jsonl, to_jsonl, F2fsRemnant, F2fsRemnantKind, RemnantStats,
};

#[cfg(test)]
mod tests;
