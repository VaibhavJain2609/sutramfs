pub const BLOCK: usize = 4096;
pub const SUPER: usize = 1024;
pub const BLOCKS: usize = 12;
pub const ROOT: u64 = 0;
pub const PLAIN: u64 = 8;
pub const INLINE: u64 = 12;
pub const CHUNK: u64 = 16;
pub const INDEXED: u64 = 20;
pub const SUBDIR: u64 = 24;
pub const SYMLINK: u64 = 28;
pub const EMPTY: u64 = 32;
pub const SPARSE: u64 = 36;
pub const EPOCH: u64 = 1_700_000_000;

pub const fn inode_off(nid: u64) -> usize {
    BLOCK + nid as usize * 32
}

pub fn w16(data: &mut [u8], at: usize, value: u16) {
    data[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

pub fn w32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn w64(data: &mut [u8], at: usize, value: u64) {
    data[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

pub fn superblock(data: &mut [u8], log_block: u8, blocks: u32, meta: u32, root: u16) {
    w32(data, SUPER, 0xe0f5e1e2);
    w32(data, SUPER + 8, 2);
    data[SUPER + 12] = log_block;
    w16(data, SUPER + 14, root);
    w64(data, SUPER + 16, 9);
    w64(data, SUPER + 24, EPOCH);
    w32(data, SUPER + 32, 123);
    w32(data, SUPER + 36, blocks);
    w32(data, SUPER + 40, meta);
    data[SUPER + 48..SUPER + 64]
        .copy_from_slice(b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f");
    data[SUPER + 64..SUPER + 70].copy_from_slice(b"sample");
}

pub fn compact(data: &mut [u8], at: usize, layout: u16, mode: u16, size: u32, addr: u32) {
    w16(data, at, layout << 1);
    w16(data, at + 4, mode);
    w16(data, at + 6, 2);
    w32(data, at + 8, size);
    w32(data, at + 16, addr);
    w32(data, at + 20, 77); // i_ino is NOT the NID.
    w16(data, at + 24, 1234);
    w16(data, at + 26, 4321);
}

pub fn extended(data: &mut [u8], at: usize, layout: u16, mode: u16, size: u64, addr: u32) {
    w16(data, at, (layout << 1) | 1);
    w16(data, at + 4, mode);
    w64(data, at + 8, size);
    w32(data, at + 16, addr);
    w32(data, at + 20, 88);
    w32(data, at + 24, 70_000);
    w32(data, at + 28, 80_000);
    w64(data, at + 32, EPOCH + 2);
    w32(data, at + 40, 456);
    w32(data, at + 44, 1);
}

pub fn directory(data: &mut [u8], at: usize, entries: &[(u64, u8, &str)]) -> usize {
    let mut name_at = entries.len() * 12;
    for (index, &(nid, file_type, name)) in entries.iter().enumerate() {
        let record = at + index * 12;
        w64(data, record, nid);
        w16(data, record + 8, name_at as u16);
        data[record + 10] = file_type;
        data[at + name_at..at + name_at + name.len()].copy_from_slice(name.as_bytes());
        name_at += name.len();
    }
    name_at
}

pub fn image() -> Vec<u8> {
    let mut data = vec![0; BLOCKS * BLOCK];
    superblock(&mut data, 12, BLOCKS as u32, 1, ROOT as u16);
    w32(&mut data, SUPER + 80, 4); // CHUNKED_FILE
    let root_len = directory(
        &mut data,
        2 * BLOCK,
        &[
            (ROOT, 2, "."),
            (ROOT, 2, ".."),
            (CHUNK, 1, "chunk.bin"),
            (INDEXED, 1, "indexed.bin"),
            (INLINE, 1, "inline.docx"),
            (SYMLINK, 7, "link"),
            (PLAIN, 1, "plain.pdf"),
            (SPARSE, 1, "sparse"),
            (SUBDIR, 2, "財務"),
        ],
    );
    compact(&mut data, inode_off(ROOT), 0, 0o40755, root_len as u32, 2);
    compact(&mut data, inode_off(PLAIN), 0, 0o100644, 8, 3);
    data[3 * BLOCK..3 * BLOCK + 8].copy_from_slice(b"MZsample");
    extended(
        &mut data,
        inode_off(INLINE),
        2,
        0o100644,
        (BLOCK + 4) as u64,
        4,
    );
    w16(&mut data, inode_off(INLINE) + 2, 2); // 12-byte header + 4 bytes
    data[4 * BLOCK..4 * BLOCK + 4].copy_from_slice(b"PK\x03\x04");
    data[inode_off(INLINE) + 80..inode_off(INLINE) + 84].copy_from_slice(b"tail");
    compact(
        &mut data,
        inode_off(CHUNK),
        4,
        0o100644,
        (2 * BLOCK + 4) as u32,
        0,
    );
    w32(&mut data, inode_off(CHUNK) + 32, 7);
    w32(&mut data, inode_off(CHUNK) + 36, u32::MAX);
    w32(&mut data, inode_off(CHUNK) + 40, 6);
    data[7 * BLOCK..8 * BLOCK].fill(b'X');
    data[6 * BLOCK..6 * BLOCK + 4].copy_from_slice(b"last");
    compact(
        &mut data,
        inode_off(INDEXED),
        4,
        0o100644,
        (2 * BLOCK + 3) as u32,
        0x21,
    );
    w16(&mut data, inode_off(INDEXED) + 2, 1); // 12-byte ibody, 4 bytes of alignment
    w32(&mut data, inode_off(INDEXED) + 52, 8);
    w32(&mut data, inode_off(INDEXED) + 60, 6);
    data[8 * BLOCK..10 * BLOCK].fill(b'I');
    let len = directory(
        &mut data,
        inode_off(SUBDIR) + 32,
        &[(ROOT, 2, ".."), (EMPTY, 1, "zero")],
    );
    compact(
        &mut data,
        inode_off(SUBDIR),
        2,
        0o40755,
        len as u32,
        u32::MAX,
    );
    w16(&mut data, inode_off(SUBDIR), (2 << 1) | 0x10); // dot omitted
    compact(&mut data, inode_off(SYMLINK), 2, 0o120777, 9, u32::MAX);
    data[inode_off(SYMLINK) + 32..inode_off(SYMLINK) + 41].copy_from_slice(b"plain.pdf");
    compact(&mut data, inode_off(EMPTY), 0, 0o100644, 0, u32::MAX);
    compact(&mut data, inode_off(SPARSE), 0, 0o100644, 7, u32::MAX);
    data
}
