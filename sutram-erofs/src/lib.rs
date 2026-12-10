#![forbid(unsafe_code)]

//! Read-only forensic parser for single-device, uncompressed EROFS images.
//!
//! Supports compact and extended inodes, directory blocks, and plain, inline,
//! and chunk-based data. Compressed inodes are reported as unsupported.

mod budget;
mod data;
mod dirent;
mod disk;
mod fs;
mod inode;
mod superblock;
mod walk;

pub use fs::{ErofsFs, ErofsParser};
