#![forbid(unsafe_code)]

//! Read-only forensic parser for single-device EROFS images.
//!
//! Supports compact and extended inodes, directory blocks, and plain, inline,
//! chunk-based and standard LZ4-compressed file data.

mod budget;
mod compressed;
mod data;
mod dirent;
mod disk;
mod fs;
mod inode;
mod superblock;
mod walk;

pub use fs::{ErofsFs, ErofsParser};
