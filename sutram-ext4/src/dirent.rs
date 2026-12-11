//! ext4 directory decoding.
//!
//! Directories are sequences of `ext4_dir_entry_2` records inside the
//! directory's data blocks (one record never crosses a block boundary):
//!
//! ```text
//! u32 inode | u16 rec_len | u8 name_len | u8 file_type | name[name_len]
//! ```
//!
//! `rec_len` covers the entry plus padding to the next entry. When ext4
//! deletes an entry it merges its `rec_len` into the previous entry (or
//! zeroes `inode` for the first entry of a block) — the bytes survive as
//! **dirent slack**, which [`carve_slack`] scans for deleted names.
//!
//! HTree (dir_index): indexed directories store their leaf blocks in the
//! same linear dirent format — a linear scan of all directory blocks is
//! *correct*, merely slower than hash lookup. The `dx_root`/`dx_node`
//! interior blocks contain `ext4_dx_entry` hash tables, not dirents; they
//! are parsed as such (skipped — `inode`/`rec_len` look like garbage) which
//! is safe because parsing is lenient. See README "Known limitations".

use std::collections::HashSet;

use sutram_fs::util;
use sutram_io::le;

/// `file_type` values (ext2_ft / ext4_ft).
pub(crate) const FT_REG: u8 = 1;
pub(crate) const FT_DIR: u8 = 2;
pub(crate) const FT_SYMLINK: u8 = 7;
pub(crate) const FT_MAX: u8 = 7;

/// A raw decoded dirent (live or slack-carved).
#[derive(Debug, Clone)]
pub(crate) struct RawDirent {
    /// Offset of this record within the directory-data buffer.
    pub pos: usize,
    /// Referenced inode (0 = inode field cleared on delete).
    pub ino: u32,
    pub rec_len: u16,
    pub file_type: u8,
    /// Sanitised lossy name.
    pub name: String,
    /// Exact bytes, before display-name conversion.
    pub name_raw: Vec<u8>,
    /// Dead space inside this entry's `rec_len` (offset,len within the
    /// dir-data buffer) that may hold carved deleted dirents.
    pub slack: Option<(usize, usize)>,
}

#[inline]
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Minimal dirent footprint for a name of `name_len` bytes.
fn min_rec_len(name_len: u8) -> usize {
    align4(8 + name_len as usize)
}

/// Try to decode a dirent header at `pos`, requiring it to fit inside
/// `end`. Returns the fields and name bounds on success.
fn header_at(buf: &[u8], pos: usize, end: usize) -> Option<(u32, u16, u8, u8)> {
    if pos + 8 > end || pos + 8 > buf.len() {
        return None;
    }
    let ino = le::u32(buf, pos)?;
    let rec_len = le::u16(buf, pos + 4)?;
    let name_len = le::u8(buf, pos + 6)?;
    let file_type = le::u8(buf, pos + 7)?;
    if rec_len < 8 || rec_len % 4 != 0 {
        return None;
    }
    if pos + rec_len as usize > end {
        return None;
    }
    Some((ino, rec_len, name_len, file_type))
}

/// Decode one live-format dirent at `pos` (block-relative). `end` is the
/// containing block's end offset in `buf`.
pub(crate) fn dirent_at(buf: &[u8], pos: usize, end: usize) -> Option<RawDirent> {
    let (ino, rec_len, name_len, file_type) = header_at(buf, pos, end)?;
    if name_len as usize > rec_len as usize - 8 {
        return None;
    }
    let name_raw = le::get(buf, pos + 8, name_len as usize)?;
    let name = util::sanitize_name(&String::from_utf8_lossy(name_raw));
    let min = min_rec_len(name_len);
    let slack = if rec_len as usize > min + 8 {
        Some((pos + min, rec_len as usize - min))
    } else {
        None
    };
    Some(RawDirent {
        pos,
        ino,
        rec_len,
        file_type,
        name,
        name_raw: name_raw.to_vec(),
        slack,
    })
}

/// Context for a corroborated ordinary (non-indexed) directory block.
#[derive(Clone, Copy)]
pub(crate) struct DirectoryEvidence {
    pub block_size: usize,
    pub size: u64,
    pub inode: u32,
    pub parent: u32,
    pub inodes_count: u32,
    pub file_type: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct EvidenceDirent<'a> {
    /// Offset of the dirent within its validated leaf block.
    pub pos: usize,
    pub ino: u32,
    pub file_type: u8,
    pub name_raw: &'a [u8],
}

/// Validate a complete, in-size legacy leaf block without interpreting slack.
/// Only used for the supported profile, with no metadata checksum tail.
/// The caller must already have corroborated the directory inode and physical
/// mapping. Indexed, inline, indirect, encrypted and casefolded directories
/// aren't covered. The caller must check raw-name uniqueness across blocks.
/// The first block must begin with the actual directory/parent identities;
/// later blocks cannot introduce either dot record.
pub(crate) fn evidence_leaf(
    buf: &[u8],
    logical: u64,
    directory: DirectoryEvidence,
) -> Option<Vec<EvidenceDirent<'_>>> {
    let DirectoryEvidence {
        block_size,
        size,
        inode,
        parent,
        inodes_count,
        file_type,
    } = directory;
    if !(1024..=65536).contains(&block_size)
        || !block_size.is_power_of_two()
        || buf.len() != block_size
        || size % block_size as u64 != 0
        || logical >= size / block_size as u64
        || !(1..=inodes_count).contains(&inode)
        || !(1..=inodes_count).contains(&parent)
    {
        return None;
    }
    let end = block_size;
    let mut pos = 0;
    let mut record = 0;
    let mut entries = Vec::new();
    let mut names = HashSet::new();
    while pos < end {
        let ino = le::u32(buf, pos)?;
        let rec_len_disk = le::u16(buf, pos + 4)?;
        let len = if block_size == 65536 && matches!(rec_len_disk, 0 | u16::MAX) {
            block_size
        } else {
            usize::from(rec_len_disk)
        };
        let name_len = le::u8(buf, pos + 6)?;
        let raw_type = le::u8(buf, pos + 7)?;
        if len < min_rec_len(name_len).max(12) || len % 4 != 0 || pos + len > end {
            return None;
        }
        let dot = logical == 0 && record < 2;
        if ino == 0 {
            if dot {
                return None;
            }
        } else {
            if ino > inodes_count
                || (file_type && raw_type > FT_MAX)
                || (!file_type && raw_type != 0)
            {
                return None;
            }
            let name_raw = le::get(buf, pos + 8, usize::from(name_len))?;
            if dot {
                let (want_ino, want_name) = if record == 0 {
                    (inode, b".".as_slice())
                } else {
                    (parent, b"..".as_slice())
                };
                if ino != want_ino || name_raw != want_name || !matches!(raw_type, 0 | FT_DIR) {
                    return None;
                }
            } else {
                if name_raw.is_empty()
                    || name_raw == b"."
                    || name_raw == b".."
                    || name_raw.iter().any(|&b| b == 0 || b == b'/')
                    || !names.insert(name_raw)
                {
                    return None;
                }
                entries.push(EvidenceDirent {
                    pos,
                    ino,
                    file_type: raw_type,
                    name_raw,
                });
            }
        }
        pos += len;
        record += 1;
    }
    (logical != 0 || record >= 2).then_some(entries)
}

/// Does a name look like a plausible dirent name? Reject bytes ext4 can
/// never store (`NUL`, `/`) and pure-control names — keeps slack carving
/// honest without forbidding UTF-8.
fn plausible_name(raw: &[u8]) -> bool {
    !raw.is_empty() && raw.iter().all(|&b| b != 0 && b != b'/') && raw.iter().any(|&b| b >= 0x20)
}

/// Scan a slack region `[start, start+len)` inside a directory block for
/// deleted dirents. Candidates must validate as dirents whose `rec_len`
/// stays inside `block_end` (stale `rec_len`s never crossed the original
/// block boundary). Advances by 4 bytes; a hit skips ahead by its rec_len
/// so a carved entry's interior can't re-match.
pub(crate) fn carve_slack(
    buf: &[u8],
    start: usize,
    len: usize,
    block_end: usize,
) -> Vec<RawDirent> {
    let mut out = Vec::new();
    let slack_end = start.saturating_add(len).min(block_end).min(buf.len());
    let mut p = start;
    while p + 12 <= slack_end {
        match header_at(buf, p, block_end) {
            Some((ino, rec_len, name_len, file_type))
                if rec_len >= 12
                    && name_len >= 1
                    && (name_len as usize) <= rec_len as usize - 8
                    && file_type <= FT_MAX =>
            {
                let name_raw = &buf[p + 8..p + 8 + name_len as usize];
                if plausible_name(name_raw) {
                    out.push(RawDirent {
                        pos: p,
                        ino,
                        rec_len,
                        file_type,
                        name: util::sanitize_name(&String::from_utf8_lossy(name_raw)),
                        name_raw: name_raw.to_vec(),
                        slack: None,
                    });
                    p += rec_len as usize;
                    continue;
                }
                p += 4;
            }
            _ => p += 4,
        }
    }
    out
}

#[cfg(test)]
mod evidence_tests {
    use super::*;

    fn put_entry(block: &mut [u8], pos: usize, ino: u32, len: u16, ty: u8, name: &[u8]) {
        block[pos..pos + 4].copy_from_slice(&ino.to_le_bytes());
        block[pos + 4..pos + 6].copy_from_slice(&len.to_le_bytes());
        block[pos + 6] = name.len() as u8;
        block[pos + 7] = ty;
        block[pos + 8..pos + 8 + name.len()].copy_from_slice(name);
    }

    #[test]
    fn evidence_directory_leaf_preserves_raw_names_without_slack() {
        let mut block = [0u8; 1024];
        put_entry(&mut block, 0, 7, 12, FT_DIR, b".");
        put_entry(&mut block, 12, 2, 12, FT_DIR, b"..");
        put_entry(&mut block, 24, 12, 1000, FT_REG, b"file\xff");
        put_entry(&mut block, 40, 13, 16, FT_REG, b"deleted");

        let directory = DirectoryEvidence {
            block_size: 1024,
            size: 2048,
            inode: 7,
            parent: 2,
            inodes_count: 100,
            file_type: true,
        };
        let entries = evidence_leaf(&block, 0, directory).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].pos, 24);
        assert_eq!(entries[0].ino, 12);
        assert_eq!(entries[0].file_type, FT_REG);
        assert_eq!(entries[0].name_raw, b"file\xff");
        assert!(evidence_leaf(&block, 1, directory).is_none());
        assert!(evidence_leaf(
            &block,
            0,
            DirectoryEvidence {
                parent: 3,
                ..directory
            }
        )
        .is_none());
        assert!(evidence_leaf(&block[..1023], 0, directory).is_none());
    }

    #[test]
    fn evidence_requires_a_complete_leaf_within_directory_size() {
        let mut block = [0u8; 1024];
        put_entry(&mut block, 0, 14, 1024, 0, b"next");
        let directory = DirectoryEvidence {
            block_size: 1024,
            size: 2048,
            inode: 7,
            parent: 2,
            inodes_count: 100,
            file_type: false,
        };
        assert_eq!(
            evidence_leaf(&block, 1, directory).unwrap()[0].name_raw,
            b"next"
        );
        assert!(evidence_leaf(&block, 2, directory).is_none());
        assert!(evidence_leaf(
            &block,
            1,
            DirectoryEvidence {
                size: 2047,
                ..directory
            }
        )
        .is_none());
    }
}
