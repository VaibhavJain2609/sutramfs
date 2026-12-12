//! Each directory block starts with a packed 12-byte record array, with the
//! first record's name offset marking the end of that array.

use sutram_fs::{util, FsError, Result};

use crate::disk::Fields;

pub(crate) const RECORD_SIZE: usize = 12;
const MAX_NAME_LEN: usize = 255;

pub(crate) struct Dirent {
    pub(crate) nid: u64,
    pub(crate) offset: u64,
    pub(crate) file_type: u8,
    pub(crate) name: String,
}

pub(crate) fn name_area(block: &[u8], disk: u64) -> Result<usize> {
    let first = usize::from(Fields(block, disk).u16(8)?);
    if first < RECORD_SIZE || first >= block.len() || first % RECORD_SIZE != 0 {
        return Err(FsError::corrupt(
            disk + 8,
            "invalid EROFS directory name area",
        ));
    }
    Ok(first)
}

pub(crate) fn decode(block: &[u8], disk: u64, start: usize, record: usize) -> Result<Dirent> {
    let f = Fields(block, disk);
    let offset = disk + record as u64;
    let name = usize::from(f.u16(record + 8)?);
    let next = record + RECORD_SIZE;
    let last = next == start;
    let end = if last {
        block.len()
    } else {
        usize::from(f.u16(next + 8)?)
    };
    if name < start || name >= end || end > block.len() {
        return Err(FsError::corrupt(
            offset + 8,
            "invalid EROFS directory name offsets",
        ));
    }
    let raw = f.bytes(name, end - name)?;
    // Only the last name in the block may have NUL padding.
    let raw = if last {
        raw.split(|&b| b == 0).next().unwrap_or_default()
    } else {
        raw
    };
    if raw.is_empty() || raw.len() > MAX_NAME_LEN || raw.contains(&0) {
        return Err(FsError::corrupt(
            disk + name as u64,
            "invalid EROFS directory name",
        ));
    }
    let file_type = f.u8(record + 10)?;
    if file_type > 7 {
        return Err(FsError::corrupt(
            offset + 10,
            "invalid EROFS directory file type",
        ));
    }
    Ok(Dirent {
        nid: f.u64(record)?,
        offset,
        file_type,
        name: util::sanitize_name(&String::from_utf8_lossy(raw)),
    })
}

pub(crate) fn matches_mode(file_type: u8, mode: u16) -> bool {
    file_type == 0
        || matches!(
            (file_type, mode >> 12),
            (1, 0x8) | (2, 0x4) | (3, 0x2) | (4, 0x6) | (5, 0x1) | (6, 0xc) | (7, 0xa)
        )
}
