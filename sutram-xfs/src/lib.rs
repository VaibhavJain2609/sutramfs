//! # sutram-xfs
//!
//! Forensic, read-only **XFS** parser for the SUTRAM-FS ecosystem.
//!
//! ## Scope
//!
//! * XFS v5 (CRC-enabled) superblocks, AGF/AGI/AGFL allocation-group
//!   headers, v4 structures recognised where the layout is stable.
//! * Per-AG **inobt**/**finobt** walks — allocated, free and
//!   recently-freed inode chunks; freed inode slots with residual content
//!   become deleted entries.
//! * Inode cores (v3 + legacy), `local`/`extents`/`btree` forks,
//!   BMBT extent decode (with unwritten-extent flags).
//! * Directories: shortform, block (`XD2B`/`XDB3`), multi-block data
//!   (`XD2D`/`XDD3`) with leaf/node/btree layouts — data blocks are
//!   scanned directly so freed-region residue is recovered.
//! * Remote symlinks (`XSLM`), local + leaf extended attributes (`XARM`
//!   remote values), free-space trees (`bnobt`) → `unallocated_ranges`.
//! * v5 metadata **CRC32C** validation on every CRC-bearing block.
//!
//! ## Endianness
//!
//! XFS on-disk metadata is **big-endian**. Every field is decoded through
//! explicit `u16_be`/`u32_be`/`u64_be` reads — no host-order assumptions,
//! no unsafe code. CRC fields are mixed-endian: `__le32` on the
//! superblock, inodes and btree blocks, but `__be32` on AGF/AGI/AGFL
//! sector headers and dir3/attr3/symlink block headers (see
//! `xfs_format.h`, `xfs_da_format.h`).
//!
//! ## Known limitations
//!
//! * **Journal (log) replay is not implemented.** The internal log scan
//!   stays within the declared log and acquired source. The inherited
//!   record signature differs from standard XFS; record, operation and
//!   CRC decoding are verified only against synthetic scanner fixtures.
//!   `journal_events()` and `/$XFSLOG/` entries are not validated standard
//!   journal evidence. A CRC mismatch is not proof of corruption.
//! * v4 filesystems parse core structures; v5 dir3/attr3 CRC blocks are
//!   validated, v4 variants are decoded without CRC.
//! * Leaf/btree directory index blocks are skipped in favour of scanning
//!   data blocks directly (equivalent content, plus residue).
//! * Realtime files, reflink/shared extents and quota inodes are noted
//!   but not fully interpreted.
//!
//! ```rust,no_run
//! use std::sync::Arc;
//! use sutram_fs::{FileSystem, FsParser, MountOptions};
//! use sutram_io::into_arc;
//! use sutram_io::FileSource;
//! use sutram_xfs::XfsParser;
//!
//! let src = into_arc(FileSource::open("image.raw").unwrap());
//! let parser = XfsParser;
//! let fs = parser.mount(src).unwrap();
//! for entry in fs.walk().flatten() {
//!     println!("{} {} deleted={}", entry.path, entry.size, entry.is_deleted());
//! }
//! ```

#![forbid(unsafe_code)]

mod attr;
mod btree;
mod crc;
mod dir;
mod extent;
mod fs;
mod inode;
pub mod journal;
mod sb;
mod walk;

pub use fs::{XfsFs, XfsParser};
pub use journal::{LogOp, LogRecord};

#[cfg(test)]
mod tests;
