//! Fixed-output compression indexes (Linux v6.18 `fs/erofs/erofs_fs.h`,
//! `zmap.c` and `decompressor.c`). No inline, shared-partial or external data.

use sutram_compress::lz4::decompress_block;
use sutram_fs::{FsError, Result};
use sutram_io::ByteSource;

use crate::budget::WalkBudget;
use crate::disk::{read_exact, within, Fields};
use crate::inode::Inode;
use crate::superblock::SuperBlock;

const MAX_PHYSICAL: u64 = 1024 * 1024;
const MAX_DECODED: u64 = 12 * 1024 * 1024;
const ZERO_PADDING: u32 = 1;
const COMPRESSION_CONFIGS: u32 = 2;
const COMPACT_2B: u16 = 1;
const BIG_HEAD1: u16 = 2;
const BIG_PLAIN: u16 = 4;
const BIG_FLAGS: u16 = BIG_HEAD1 | BIG_PLAIN;
const INLINE: u16 = 0x08;
const INTERLACED: u16 = 0x10;
const FRAGMENT: u16 = 0x20;
const BLOCK_COUNT: u16 = 1 << 11;

fn unsupported(at: u64, what: &str) -> FsError {
    FsError::unsupported(format!("EROFS compression: {what} at {at:#x}"))
}

#[derive(Clone, Copy)]
enum Index {
    Full,
    Compact { initial_4b: u64, middle_2b: u64 },
}

#[derive(Clone, Copy)]
pub(crate) struct CompressedMap {
    index: Index,
    table: u64,
    table_end: u64,
    size: u64,
    lcluster: u64,
    block_size: u64,
    volume_len: u64,
    inode_offset: u64,
    config_end: u64,
    max_blocks: u64,
    big: u16,
    zero_padding: bool,
}

#[derive(Clone, Copy)]
enum Record {
    Head {
        offset: u64,
        block: u64,
        plain: bool,
    },
    Nonhead {
        back: u64,
        blocks: Option<u64>,
    },
}

pub(crate) struct Cluster {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) disk: u64,
    pub(crate) physical_len: u64,
    plain: bool,
}

impl CompressedMap {
    pub(crate) fn new(
        src: &dyn ByteSource,
        sb: &SuperBlock,
        inode: &Inode,
        compact: bool,
    ) -> Result<Self> {
        let header = inode.payload.next_multiple_of(8);
        sb.check_inode_range(header, 8, inode.payload)?;
        let mut bytes = [0; 8];
        read_exact(src, header, &mut bytes)?;
        let f = Fields(&bytes, header);
        let shift = f.u8(7)?;
        let flags = f.u16(4)?;
        if shift & 0x80 != 0 || flags & FRAGMENT != 0 {
            return Err(unsupported(header, "file or tail fragment"));
        }
        if !compact && flags & COMPACT_2B != 0 {
            return Err(unsupported(header, "extent-record layout"));
        }
        if flags & INLINE != 0 {
            return Err(unsupported(header, "inline pcluster (tailpacking)"));
        }
        if flags & INTERLACED != 0 {
            return Err(unsupported(header, "interlaced pcluster"));
        }
        if flags & !(COMPACT_2B | BIG_FLAGS) != 0 || shift & 0x70 != 0 {
            return Err(unsupported(header, "unrecognized map flags"));
        }
        if f.u8(6)? & 0x0f != 0 {
            return Err(unsupported(header + 6, "non-LZ4 HEAD1 algorithm"));
        }
        let big = flags & BIG_FLAGS;
        if big != 0 && sb.incompat & COMPRESSION_CONFIGS == 0
            || compact && big != 0 && big != BIG_FLAGS
        {
            return Err(FsError::corrupt(
                header + 4,
                "inconsistent EROFS big pcluster flags",
            ));
        }
        let lcluster = sb.block_size << (shift & 0x0f);
        // This compact mapper handles the block-sized logical index variant.
        if lcluster > 65536 || compact && lcluster != sb.block_size {
            return Err(unsupported(header + 7, "logical cluster size"));
        }
        let count = inode.size.div_ceil(lcluster);
        let (index, table, len) = if compact {
            let table = header + 8;
            let (initial_4b, middle_2b) = if flags & COMPACT_2B != 0 {
                let initial = (32 - table % 32) % 32 / 4;
                (initial, count.saturating_sub(initial) / 16 * 16)
            } else {
                (0, 0)
            };
            let len = (count - middle_2b).next_multiple_of(2) * 4 + middle_2b * 2;
            (
                Index::Compact {
                    initial_4b,
                    middle_2b,
                },
                table,
                len,
            )
        } else {
            (Index::Full, header + 16, count * 8)
        };
        sb.check_inode_range(header, table - header + len, header)?;
        let (max_blocks, config_end) = lz4_config(src, sb)?;
        Ok(Self {
            index,
            table,
            table_end: table + len,
            size: inode.size,
            lcluster,
            block_size: sb.block_size,
            volume_len: sb.volume_len,
            inode_offset: inode.offset,
            config_end,
            max_blocks,
            big,
            zero_padding: sb.incompat & ZERO_PADDING != 0,
        })
    }

    fn record(
        &self,
        src: &dyn ByteSource,
        lcn: u64,
        budget: &mut WalkBudget,
    ) -> Result<(u64, Record)> {
        let (at, record) = match self.index {
            Index::Full => {
                let at = self.table + lcn * 8;
                budget.charge(at)?;
                let mut bytes = [0; 8];
                read_exact(src, at, &mut bytes)?;
                let f = Fields(&bytes, at);
                let flags = f.u16(0)?;
                if flags & !3 != 0 {
                    return Err(unsupported(
                        at,
                        "partial reference or unrecognized index flags",
                    ));
                }
                let kind = flags & 3;
                let record = if kind == 2 {
                    self.nonhead(at, f.u16(4)?)?
                } else {
                    head(at, kind, f.u16(2)?, u64::from(f.u32(4)?))?
                };
                (at, record)
            }
            Index::Compact {
                initial_4b,
                middle_2b,
            } => {
                let (slot, count) = if lcn < initial_4b {
                    (self.table + lcn * 4, 2)
                } else if lcn - initial_4b < middle_2b {
                    (self.table + initial_4b * 4 + (lcn - initial_4b) * 2, 16)
                } else {
                    (self.table + (lcn - middle_2b) * 4 + middle_2b * 2, 2)
                };
                let bytes = count * if count == 2 { 4 } else { 2 };
                let at = slot - slot % bytes;
                let i = ((slot - at) * count / bytes) as usize;
                budget.charge(at)?;
                let mut pack = [0; 32];
                read_exact(src, at, &mut pack[..bytes as usize])?;
                let width = if count == 2 { 16 } else { 14 };
                let unpack = |i: usize| {
                    let pos = i * width;
                    let byte = pos / 8;
                    let word = u32::from_le_bytes([pack[byte], pack[byte + 1], pack[byte + 2], 0]);
                    let value = (word >> (pos % 8)) as u16;
                    (value >> 12 & 3, value & 0xfff)
                };
                // The final NONHEAD slot carries delta1 (except when it
                // carries a block count). Recover delta0 from its predecessor.
                let (kind, lo) = unpack(i);
                let record = if kind == 2 {
                    let back = if lo & BLOCK_COUNT == 0 && i + 1 == count as usize {
                        let (previous, value) = unpack(i - 1);
                        match (previous == 2, value & BLOCK_COUNT != 0) {
                            (false, _) => 1,
                            (true, true) => 2,
                            (true, false) => {
                                // Keep a reconstructed distance a distance, even if
                                // incrementing it would set the block-count bit.
                                if value == 0 {
                                    return Err(FsError::corrupt(
                                        at,
                                        "zero EROFS lookback distance",
                                    ));
                                }
                                u64::from(value) + 1
                            }
                        }
                    } else {
                        return self.nonhead(at, lo).map(|r| (at, r));
                    };
                    Record::Nonhead { back, blocks: None }
                } else {
                    let base = Fields(&pack, at).u32(bytes as usize - 4)?;
                    let mut blocks = u64::from(self.big == 0);
                    let mut j = i;
                    while j != 0 {
                        j -= 1;
                        let (kind, lo) = unpack(j);
                        if kind != 2 {
                            blocks += 1;
                        } else if self.big != 0 && lo & BLOCK_COUNT != 0 {
                            blocks += self.block_count(at, lo)?;
                            // A block count is in the slot immediately after its head.
                            j = j.saturating_sub(1);
                        } else {
                            if lo == 0 || lo & BLOCK_COUNT != 0 || self.big != 0 && lo == 1 {
                                return Err(FsError::corrupt(at, "invalid EROFS compact lookback"));
                            }
                            let distance = usize::from(lo);
                            // Big-pcluster packs step towards the block-count
                            // record (one slot after the head) and inspect it next.
                            if self.big != 0 {
                                j = (j + 2).saturating_sub(distance);
                            } else if let Some(head) = j.checked_sub(distance) {
                                j = head;
                                blocks += 1;
                            } else {
                                break;
                            }
                        }
                    }
                    let block = u64::from(base) + blocks;
                    if block > u64::from(u32::MAX) {
                        return Err(FsError::corrupt(
                            at,
                            "EROFS compact block address overflows",
                        ));
                    }
                    head(at, kind, lo, block)?
                };
                (at, record)
            }
        };
        if let Record::Head { offset, .. } = record {
            if offset >= self.lcluster {
                return Err(FsError::corrupt(
                    at,
                    "EROFS head offset exceeds logical cluster",
                ));
            }
        }
        Ok((at, record))
    }

    fn block_count(&self, at: u64, value: u16) -> Result<u64> {
        let blocks = u64::from(value & !BLOCK_COUNT);
        if self.big == 0 || blocks == 0 || blocks > self.max_blocks {
            return Err(FsError::corrupt(at, "invalid EROFS pcluster block count"));
        }
        Ok(blocks)
    }

    fn nonhead(&self, at: u64, value: u16) -> Result<Record> {
        let (back, blocks) = if value & BLOCK_COUNT != 0 {
            (1, Some(self.block_count(at, value)?))
        } else if value != 0 {
            (u64::from(value), None)
        } else {
            return Err(FsError::corrupt(at, "zero EROFS lookback distance"));
        };
        Ok(Record::Nonhead { back, blocks })
    }

    pub(crate) fn cluster(
        &self,
        src: &dyn ByteSource,
        pos: u64,
        budget: &mut WalkBudget,
    ) -> Result<Cluster> {
        let mut lcn = pos / self.lcluster;
        let corrupt = |at| FsError::corrupt(at, "invalid EROFS compression extent");
        let (at, start, block, plain) = loop {
            let base = lcn * self.lcluster;
            if pos.saturating_sub(base + self.lcluster - 1) >= MAX_DECODED {
                return Err(unsupported(self.table, "decoded pcluster exceeds 12 MiB"));
            }
            let (at, record) = self.record(src, lcn, budget)?;
            let step = match record {
                Record::Head {
                    offset,
                    block,
                    plain,
                } if base + offset <= pos => {
                    break (at, base + offset, block, plain);
                }
                Record::Head { .. } => 1,
                Record::Nonhead { back, .. } => back,
            };
            lcn = lcn.checked_sub(step).ok_or_else(|| corrupt(at))?;
        };

        let big_flag = if plain { BIG_PLAIN } else { BIG_HEAD1 };
        let mut blocks = 1;
        let mut next = lcn + 1;
        let end = loop {
            let base = next * self.lcluster;
            if base >= self.size {
                break self.size;
            }
            if base - start > MAX_DECODED {
                return Err(unsupported(at, "decoded pcluster exceeds 12 MiB"));
            }
            let (next_at, record) = self.record(src, next, budget)?;
            match record {
                Record::Head { offset, .. } => {
                    let end = base + offset;
                    if end > self.size {
                        return Err(corrupt(next_at));
                    }
                    break end;
                }
                Record::Nonhead {
                    back,
                    blocks: count,
                } => {
                    // All backward steps must stay within this extent. Scanning
                    // instead of jumping delta1 also tolerates old zero delta1s,
                    // without skipping a real head or unsupported record.
                    if back > next - lcn {
                        return Err(corrupt(next_at));
                    }
                    if let Some(count) = count {
                        // Full indexes can carry a one-block count for PLAIN
                        // when only HEAD1 has variable physical lengths.
                        if next != lcn + 1 || self.big & big_flag == 0 && count != 1 {
                            return Err(corrupt(next_at));
                        }
                        blocks = count;
                    } else if next == lcn + 1 && self.big & big_flag != 0 {
                        return Err(FsError::corrupt(
                            next_at,
                            "missing EROFS pcluster block count",
                        ));
                    }
                }
            }
            next += 1;
        };
        if end <= pos {
            return Err(corrupt(at));
        }
        let physical_len = blocks * self.block_size;
        if physical_len > MAX_PHYSICAL || end - start > MAX_DECODED {
            return Err(unsupported(at, "pcluster exceeds size limit"));
        }
        if plain && end - start > physical_len {
            return Err(corrupt(at));
        }
        let disk = block * self.block_size;
        within(disk, physical_len, self.volume_len, at)?;
        if disk < self.config_end
            || disk < self.table_end && disk + physical_len > self.inode_offset
        {
            return Err(FsError::corrupt(
                at,
                "EROFS pcluster overlaps known metadata",
            ));
        }
        Ok(Cluster {
            start,
            end,
            disk,
            physical_len,
            plain,
        })
    }

    pub(crate) fn decode(&self, src: &dyn ByteSource, cluster: &Cluster) -> Result<Vec<u8>> {
        let output_len = (cluster.end - cluster.start) as usize;
        let data = Self::read_payload(src, cluster)?;
        if cluster.plain {
            return Ok(data);
        }
        let (input, disk) = self.lz4_input(cluster, &data)?;
        let end = inspect_lz4(input, output_len, disk, self.zero_padding, &mut [])?;
        let output = decompress_block(&input[..end], output_len)
            .map_err(|err| FsError::corrupt(disk, format!("EROFS LZ4 pcluster: {err}")))?;
        if output.len() != output_len {
            return Err(FsError::corrupt(disk, "EROFS LZ4 decoded length mismatch"));
        }
        Ok(output)
    }

    pub(crate) fn preview(
        &self,
        src: &dyn ByteSource,
        cluster: &Cluster,
        prefix: &mut [u8],
        budget: &mut WalkBudget,
    ) -> Result<()> {
        let output_len = cluster.end - cluster.start;
        // Validation scans the full compressed input, but expands only the
        // bytes needed by the caller. Stored extents still read the whole
        // logical payload so a strict preview detects the same read errors.
        let bytes = if cluster.plain {
            cluster.physical_len + output_len
        } else {
            cluster.physical_len + prefix.len() as u64
        };
        budget.charge_units(cluster.disk, bytes.div_ceil(512))?;
        let data = Self::read_payload(src, cluster)?;
        if cluster.plain {
            prefix.copy_from_slice(&data[..prefix.len()]);
        } else {
            let (input, disk) = self.lz4_input(cluster, &data)?;
            inspect_lz4(input, output_len as usize, disk, self.zero_padding, prefix)?;
        }
        Ok(())
    }

    fn read_payload(src: &dyn ByteSource, cluster: &Cluster) -> Result<Vec<u8>> {
        let len = if cluster.plain {
            cluster.end - cluster.start
        } else {
            cluster.physical_len
        };
        let mut data = vec![0; len as usize];
        read_exact(src, cluster.disk, &mut data)?;
        Ok(data)
    }

    fn lz4_input<'a>(&self, cluster: &Cluster, data: &'a [u8]) -> Result<(&'a [u8], u64)> {
        let start = if self.zero_padding {
            data[..self.block_size as usize]
                .iter()
                .position(|&b| b != 0)
                .ok_or_else(|| FsError::corrupt(cluster.disk, "empty EROFS LZ4 pcluster"))?
        } else {
            0
        };
        Ok((&data[start..], cluster.disk + start as u64))
    }
}

fn head(at: u64, kind: u16, offset: u16, block: u64) -> Result<Record> {
    if kind == 3 {
        return Err(unsupported(at, "HEAD2 index"));
    }
    Ok(Record::Head {
        offset: u64::from(offset),
        block,
        plain: kind == 0,
    })
}

fn lz4_config(src: &dyn ByteSource, sb: &SuperBlock) -> Result<(u64, u64)> {
    if sb.incompat & COMPRESSION_CONFIGS == 0 {
        return Ok((1, sb.super_end));
    }
    if sb.compression_algorithms & 1 == 0 {
        return Err(unsupported(
            sb.super_end,
            "LZ4 not advertised by superblock",
        ));
    }
    // LZ4 is algorithm 0, so its length-prefixed descriptor comes first.
    let mut config = [0; 6];
    let at = sb.super_end;
    within(at, 6, sb.volume_len, at)?;
    read_exact(src, at, &mut config)?;
    let f = Fields(&config, at);
    let len = match f.u16(0)? {
        0 => 65536,
        len => u64::from(len),
    };
    if len < 14 {
        return Err(FsError::corrupt(at, "short EROFS LZ4 configuration"));
    }
    within(at, len + 2, sb.volume_len, at)?;
    let available = src.len().saturating_sub(at);
    if available < len + 2 {
        return Err(FsError::truncated(at, len + 2, available));
    }
    let max_blocks = u64::from(f.u16(4)?).max(1);
    if max_blocks * sb.block_size > MAX_PHYSICAL {
        return Err(unsupported(
            at,
            "configured physical pcluster exceeds 1 MiB",
        ));
    }
    Ok((max_blocks, at + len + 2))
}

// Find the exact raw block boundary, validate every sequence, and optionally
// expand a prefix. Validation after the prefix requires only the logical byte
// count: LZ4 match offsets depend on the amount emitted, not on byte values.
fn inspect_lz4(
    input: &[u8],
    expected: usize,
    at: u64,
    zero_padding: bool,
    prefix: &mut [u8],
) -> Result<usize> {
    let invalid = || FsError::corrupt(at, "EROFS LZ4 stream does not match extent length");
    let overshoot = || {
        if zero_padding {
            invalid()
        } else {
            unsupported(at, "legacy LZ4 extent needs partial decoding")
        }
    };
    let mut pos = 0;
    let mut decoded = 0;
    let mut last_match = None;
    let mut bad_match = None;
    let length = |pos: &mut usize, mut len: usize| -> Result<usize> {
        if len == 15 {
            loop {
                let b = *input.get(*pos).ok_or_else(invalid)?;
                *pos += 1;
                len += usize::from(b);
                if b != 255 {
                    break;
                }
            }
        }
        Ok(len)
    };
    loop {
        let token = *input.get(pos).ok_or_else(invalid)?;
        pos += 1;
        let literals = length(&mut pos, usize::from(token >> 4))?;
        let source = pos;
        let dest = decoded;
        pos += literals;
        decoded += literals;
        if pos > input.len() {
            return Err(invalid());
        }
        if decoded > expected {
            return Err(overshoot());
        }
        if bad_match.is_none() && dest < prefix.len() {
            let len = literals.min(prefix.len() - dest);
            prefix[dest..dest + len].copy_from_slice(&input[source..source + len]);
        }
        if decoded == expected {
            // A match cannot terminate a raw block, including when the next
            // zero byte on a legacy image is actually physical padding.
            if last_match.is_some_and(|start| literals < 5 || expected - start < 12) {
                return Err(invalid());
            }
            if pos == input.len() || !zero_padding && input[pos..].iter().all(|&b| b == 0) {
                return match bad_match {
                    Some((off, decoded)) => Err(FsError::corrupt(
                        at,
                        format!("EROFS LZ4 pcluster: invalid match offset {off} ({decoded} bytes emitted)"),
                    )),
                    None => Ok(pos),
                };
            }
            return Err(if zero_padding {
                invalid()
            } else {
                unsupported(at, "ambiguous trailing data in legacy LZ4 extent")
            });
        }
        if input.len() - pos < 2 {
            return Err(invalid());
        }
        let off = usize::from(u16::from_le_bytes([input[pos], input[pos + 1]]));
        pos += 2;
        let dest = decoded;
        last_match = Some(dest);
        decoded += length(&mut pos, usize::from(token & 15))? + 4;
        if decoded > expected {
            return Err(overshoot());
        }
        if off == 0 || off > dest {
            // Keep framing errors (including legacy partial decoding) ahead
            // of match offset errors, as when the checks used separate passes.
            bad_match.get_or_insert((off, dest));
        } else if bad_match.is_none() {
            for i in dest..decoded.min(prefix.len()) {
                prefix[i] = prefix[i - off];
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_partial_lz4_classifies_literal_overshoot_as_unsupported() {
        let valid_lz4 = b"\x60abcdef";
        assert_eq!(
            inspect_lz4(valid_lz4, 6, 0, false, &mut []).unwrap(),
            valid_lz4.len()
        );
        assert!(matches!(
            inspect_lz4(valid_lz4, 5, 0, false, &mut []),
            Err(FsError::Unsupported { .. })
        ));
        assert!(matches!(
            inspect_lz4(valid_lz4, 5, 0, true, &mut []),
            Err(FsError::Corrupt { .. })
        ));
    }

    #[test]
    fn prefix_expansion_matches_the_shared_decoder_across_sequence_boundaries() {
        let input = b"\x5c%PDF-\x01\0\x3cXYZ\x03\0\x5012345";
        let expected = decompress_block(input, 45).unwrap();
        assert_eq!(expected.len(), 45);
        for len in 0..=expected.len() {
            let mut prefix = vec![0; len];
            assert_eq!(
                inspect_lz4(input, expected.len(), 0, true, &mut prefix).unwrap(),
                input.len()
            );
            assert_eq!(prefix, expected[..len]);
        }
        // Checking just the signature is not enough: the full literal/match
        // structure still has to agree with the claimed length.
        let mut prefix = [0; 5];
        assert!(matches!(
            inspect_lz4(input, expected.len() + 1, 0, true, &mut prefix),
            Err(FsError::Corrupt { .. })
        ));
    }

    #[test]
    fn full_nonhead_lookup_charges_each_record_to_the_callers_budget() {
        let map = CompressedMap {
            index: Index::Full,
            table: 1024,
            table_end: 1040,
            size: 700,
            lcluster: 512,
            block_size: 512,
            volume_len: 4096,
            inode_offset: 992,
            config_end: 512,
            max_blocks: 1,
            big: 0,
            zero_padding: true,
        };
        let mut src = vec![0; 4096];
        src[1024..1040].copy_from_slice(&[
            1, 0, 0, 0, 4, 0, 0, 0, // HEAD1 at logical zero, block 4
            2, 0, 0, 0, 1, 0, 0, 0, // NONHEAD referring back one slot
        ]);
        let mut budget = WalkBudget::new(2);
        assert!(matches!(
            map.cluster(&src, 600, &mut budget),
            Err(FsError::Unsupported { .. })
        ));
        assert!(budget.exhausted());
        let cluster = map.cluster(&src, 600, &mut WalkBudget::new(3)).unwrap();
        assert_eq!(
            (
                cluster.start,
                cluster.end,
                cluster.disk,
                cluster.physical_len
            ),
            (0, 700, 2048, 512)
        );
    }
}
