//! File data and physical provenance. Holes have no physical address.

use std::io::{self, Read};
use std::sync::Arc;

use sutram_fs::{EntryKind, FsError, Result};
use sutram_io::ByteSource;

use crate::budget::WalkBudget;
use crate::compressed::{Cluster, CompressedMap};
use crate::disk::{read_exact, within, Fields};
use crate::inode::{Inode, Layout};
use crate::superblock::SuperBlock;

// FsEntry holds provenance in a Vec, so collecting it needs an explicit
// ceiling even though reading any single logical offset is constant-space.
const MAX_CHUNK_RECORDS: u64 = 262_144;

#[derive(Clone, Copy)]
struct Segment {
    disk: Option<u64>,
    len: u64,
}

#[derive(Clone, Copy)]
enum Mapping {
    Flat {
        disk: Option<u64>,
        tail: Option<(u64, u64)>,
    },
    Chunked {
        table: u64,
        chunk_size: u64,
        indexed: bool,
    },
    Compressed(CompressedMap),
}

pub(crate) struct DataRanges {
    pub(crate) ranges: Vec<(u64, u64)>,
    pub(crate) truncated: bool,
}

pub(crate) struct FileData {
    size: u64,
    block_size: u64,
    volume_len: u64,
    acquired_len: u64,
    inode_offset: u64,
    mapping: Mapping,
}

impl FileData {
    pub(crate) fn new(src: &dyn ByteSource, sb: &SuperBlock, inode: &Inode) -> Result<Self> {
        let block_size = sb.block_size;
        let size = inode.size;
        let field = inode.offset + 16;
        let mapping = match inode.layout {
            Layout::Plain(block) => {
                let disk = (size != 0 && block != u32::MAX).then(|| u64::from(block) * block_size);
                if let Some(disk) = disk {
                    within(disk, size, sb.volume_len, field)?;
                }
                Mapping::Flat { disk, tail: None }
            }
            Layout::Inline(block) => {
                // Inline packing uses the *last* block, even for a block-aligned EOF.
                let prefix = size.saturating_sub(1) / block_size * block_size;
                let disk = (prefix != 0).then(|| u64::from(block) * block_size);
                if let Some(disk) = disk {
                    within(disk, prefix, sb.volume_len, field)?;
                }
                let tail_len = size - prefix;
                if tail_len > block_size - inode.payload % block_size {
                    return Err(FsError::corrupt(
                        inode.payload,
                        "EROFS inline tail crosses a block boundary",
                    ));
                }
                sb.check_inode_range(inode.payload, tail_len, inode.payload)?;
                Mapping::Flat {
                    disk,
                    tail: Some((prefix, inode.payload)),
                }
            }
            Layout::Compressed { compact } => {
                // Directory entries require exact on-disk record offsets.
                if inode.kind == EntryKind::Directory {
                    return Err(FsError::unsupported("EROFS compressed directories"));
                }
                Mapping::Compressed(CompressedMap::new(src, sb, inode, compact)?)
            }
            Layout::Chunked {
                size: chunk_size,
                indexed,
            } => {
                let unit = if indexed { 8 } else { 4 };
                let table = inode.payload.next_multiple_of(unit);
                let count = size.div_ceil(chunk_size);
                sb.check_inode_range(table, count * unit, field)?;
                if count > MAX_CHUNK_RECORDS {
                    return Err(FsError::unsupported(format!(
                        "EROFS chunk map at {table:#x} exceeds {MAX_CHUNK_RECORDS} records"
                    )));
                }
                Mapping::Chunked {
                    table,
                    chunk_size,
                    indexed,
                }
            }
        };
        Ok(Self {
            size,
            block_size,
            volume_len: sb.volume_len,
            acquired_len: sb.acquired_len,
            inode_offset: inode.offset,
            mapping,
        })
    }

    /// Map a single logical position before EOF; the returned length is
    /// clipped to EOF so allocations never cite physical padding.
    fn segment(&self, src: &dyn ByteSource, pos: u64) -> Result<Segment> {
        let remaining = self.size - pos;
        match self.mapping {
            Mapping::Flat { disk, tail } => match tail {
                Some((prefix, offset)) if pos >= prefix => Ok(Segment {
                    disk: Some(offset + (pos - prefix)),
                    len: remaining,
                }),
                _ => Ok(Segment {
                    disk: disk.map(|offset| offset + pos),
                    len: tail.map_or(remaining, |(prefix, _)| prefix - pos),
                }),
            },
            Mapping::Chunked {
                table,
                chunk_size,
                indexed,
            } => {
                let unit = if indexed { 8 } else { 4 };
                let offset = table + (pos / chunk_size) * unit as u64;
                let available = self.available(src, offset);
                if available < unit as u64 {
                    return Err(FsError::truncated(offset, unit as u64, available));
                }
                let mut bytes = [0; 8];
                read_exact(src, offset, &mut bytes[..unit])?;
                let f = Fields(&bytes, offset);
                let block = f.u32(if indexed { 4 } else { 0 })?;
                let within_chunk = pos % chunk_size;
                let mapped_len = chunk_size.min(remaining + within_chunk);
                let len = mapped_len - within_chunk;
                let disk = if block == u32::MAX {
                    None
                } else {
                    if indexed && f.u16(2)? != 0 {
                        return Err(FsError::unsupported(format!(
                            "EROFS external chunk device at {:#x}",
                            offset + 2
                        )));
                    }
                    let disk = u64::from(block) * self.block_size;
                    within(disk, mapped_len, self.volume_len, offset)?;
                    Some(disk + within_chunk)
                };
                Ok(Segment { disk, len })
            }
            Mapping::Compressed(_) => unreachable!("compressed data uses physical clusters"),
        }
    }

    fn available(&self, src: &dyn ByteSource, offset: u64) -> u64 {
        self.acquired_len.min(src.len()).saturating_sub(offset)
    }

    fn segment_end(&self, pos: u64) -> u64 {
        match self.mapping {
            Mapping::Flat {
                tail: Some((prefix, _)),
                ..
            } if pos < prefix => prefix,
            Mapping::Flat { .. } | Mapping::Compressed(_) => self.size,
            Mapping::Chunked { chunk_size, .. } => {
                self.size.min(pos + (chunk_size - pos % chunk_size))
            }
        }
    }

    pub(crate) fn ranges(
        &self,
        src: &dyn ByteSource,
        strict: bool,
        budget: &mut WalkBudget,
    ) -> Result<DataRanges> {
        let mut ranges = Vec::new();
        let mut truncated = false;
        let mut pos = 0;
        let mut preceding_mapped = false;
        while pos < self.size {
            budget.charge(self.inode_offset)?;
            let mapped = match self.mapping {
                Mapping::Compressed(map) => map.cluster(src, pos, budget).map(|cluster| {
                    (
                        Segment {
                            disk: Some(cluster.disk),
                            len: cluster.physical_len,
                        },
                        cluster.end,
                    )
                }),
                _ => self
                    .segment(src, pos)
                    .map(|segment| (segment, pos + segment.len)),
            };
            let (segment, next) = match mapped {
                // A short index is at the end of the acquired extent table:
                // there is no subsequent index to decode safely.
                Err(FsError::Truncated { .. }) if !strict => {
                    truncated = true;
                    break;
                }
                result => result?,
            };
            preceding_mapped = if let Some(offset) = segment.disk {
                let available = self.available(src, offset);
                let valid = segment.len.min(available);
                if valid < segment.len {
                    if strict {
                        return Err(FsError::truncated(offset, segment.len, available));
                    }
                    truncated = true;
                }
                if valid != 0 {
                    if let Some((_, len)) = ranges
                        .last_mut()
                        .filter(|(start, len)| preceding_mapped && *start + *len == offset)
                    {
                        *len += valid;
                    } else {
                        if ranges.len() as u64 >= MAX_CHUNK_RECORDS {
                            return Err(FsError::unsupported(
                                "EROFS physical provenance range limit",
                            ));
                        }
                        ranges.push((offset, valid));
                    }
                }
                valid == segment.len
            } else {
                false
            };
            pos = next;
        }
        Ok(DataRanges { ranges, truncated })
    }

    pub(crate) fn directory_block(
        &self,
        src: &dyn ByteSource,
        pos: u64,
        buf: &mut [u8],
    ) -> std::result::Result<u64, (u64, FsError)> {
        let segment_end = self.segment_end(pos);
        let segment = self.segment(src, pos).map_err(|err| {
            let next = if matches!(err, FsError::Io(_) | FsError::Truncated { .. }) {
                self.size
            } else {
                segment_end
            };
            (next, err)
        })?;
        let offset = segment.disk.ok_or_else(|| {
            (
                segment_end,
                FsError::corrupt(self.inode_offset, "EROFS directory has a data hole"),
            )
        })?;
        if segment.len < buf.len() as u64 {
            return Err((
                segment_end,
                FsError::corrupt(offset, "EROFS directory block crosses a mapped segment"),
            ));
        }
        let available = self.available(src, offset);
        if (buf.len() as u64) > available {
            return Err((
                segment_end,
                FsError::truncated(offset, buf.len() as u64, available),
            ));
        }
        read_exact(src, offset, buf).map_err(|err| (segment_end, err))?;
        Ok(offset)
    }

    fn require_acquired_cluster(&self, src: &dyn ByteSource, cluster: &Cluster) -> Result<()> {
        let available = self.available(src, cluster.disk);
        if available < cluster.physical_len {
            return Err(FsError::truncated(
                cluster.disk,
                cluster.physical_len,
                available,
            ));
        }
        Ok(())
    }

    fn read_segment(
        &self,
        src: &dyn ByteSource,
        pos: u64,
        buf: &mut [u8],
        budget: &mut WalkBudget,
        cache: &mut Option<DecodedCluster>,
    ) -> Result<usize> {
        if buf.is_empty() || pos >= self.size {
            return Ok(0);
        }
        if let Mapping::Compressed(map) = self.mapping {
            if let Some(cached) = cache.as_ref().filter(|c| c.start <= pos && pos < c.end) {
                return Ok(cached.copy(pos, buf));
            }
            // Keep only one decoded cluster at a time, including across errors.
            *cache = None;
            let cluster = map.cluster(src, pos, budget)?;
            self.require_acquired_cluster(src, &cluster)?;
            // Full reads decode one cluster at a time and cache it.
            let bytes = cluster.physical_len + cluster.end - cluster.start;
            budget.charge_units(cluster.disk, bytes.div_ceil(512))?;
            let decoded = DecodedCluster {
                start: cluster.start,
                end: cluster.end,
                bytes: map.decode(src, &cluster)?,
            };
            let len = decoded.copy(pos, buf);
            *cache = Some(decoded);
            return Ok(len);
        }
        let segment = self.segment(src, pos)?;
        let mut len = segment.len.min(buf.len() as u64);
        match segment.disk {
            Some(offset) => {
                let available = self.available(src, offset);
                if available == 0 {
                    return Err(FsError::truncated(offset, len, 0));
                }
                len = len.min(available);
                read_exact(src, offset, &mut buf[..len as usize])?;
            }
            None => buf[..len as usize].fill(0),
        }
        Ok(len as usize)
    }

    pub(crate) fn read_at(&self, src: &dyn ByteSource, pos: u64, buf: &mut [u8]) -> Result<usize> {
        self.fill_at(src, pos, buf, true, &mut WalkBudget::new(WalkBudget::LIMIT))
    }

    pub(crate) fn preview(
        &self,
        src: &dyn ByteSource,
        buf: &mut [u8],
        budget: &mut WalkBudget,
    ) -> Result<usize> {
        budget.charge(self.inode_offset)?;
        if let Mapping::Compressed(map) = self.mapping {
            let mut filled = 0;
            while filled < buf.len() && (filled as u64) < self.size {
                let cluster = map.cluster(src, filled as u64, budget)?;
                if cluster.start != filled as u64 {
                    return Err(FsError::corrupt(
                        cluster.disk,
                        "EROFS preview is not at a cluster boundary",
                    ));
                }
                self.require_acquired_cluster(src, &cluster)?;
                let len = ((cluster.end - cluster.start) as usize).min(buf.len() - filled);
                map.preview(src, &cluster, &mut buf[filled..filled + len], budget)?;
                filled += len;
            }
            return Ok(filled);
        }
        self.fill_at(src, 0, buf, false, budget)
    }

    fn fill_at(
        &self,
        src: &dyn ByteSource,
        pos: u64,
        buf: &mut [u8],
        allow_truncated_prefix: bool,
        budget: &mut WalkBudget,
    ) -> Result<usize> {
        let mut cache = None;
        let mut filled = 0;
        while filled < buf.len() {
            let Some(cursor) = pos.checked_add(filled as u64) else {
                break;
            };
            let count = match self.read_segment(src, cursor, &mut buf[filled..], budget, &mut cache)
            {
                Err(FsError::Truncated { .. }) if allow_truncated_prefix && filled != 0 => break,
                result => result?,
            };
            if count == 0 {
                break;
            }
            filled += count;
        }
        Ok(filled)
    }

    pub(crate) fn into_reader(self, src: Arc<dyn ByteSource>) -> impl Read + Send {
        FileReader {
            data: self,
            src,
            pos: 0,
            failed: None,
            cache: None,
        }
    }
}

struct DecodedCluster {
    start: u64,
    end: u64,
    bytes: Vec<u8>,
}

impl DecodedCluster {
    fn copy(&self, pos: u64, buf: &mut [u8]) -> usize {
        let len = ((self.end - pos) as usize).min(buf.len());
        let start = (pos - self.start) as usize;
        buf[..len].copy_from_slice(&self.bytes[start..start + len]);
        len
    }
}

struct FileReader {
    data: FileData,
    src: Arc<dyn ByteSource>,
    pos: u64,
    failed: Option<io::ErrorKind>,
    cache: Option<DecodedCluster>,
}

impl Read for FileReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(kind) = self.failed {
            return Err(io::Error::new(
                kind,
                "EROFS sequential reader stopped at an unreadable span",
            ));
        }
        let mut budget = WalkBudget::new(WalkBudget::LIMIT);
        match self.data.read_segment(
            self.src.as_ref(),
            self.pos,
            buf,
            &mut budget,
            &mut self.cache,
        ) {
            Ok(read) => {
                self.pos += read as u64;
                Ok(read)
            }
            Err(err) => {
                let error = match err {
                    FsError::Io(error) => error,
                    FsError::Truncated { .. } => io::Error::new(io::ErrorKind::UnexpectedEof, err),
                    _ => io::Error::new(io::ErrorKind::InvalidData, err),
                };
                if error.kind() != io::ErrorKind::Interrupted {
                    self.failed = Some(error.kind());
                }
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapped(size: u64, mapping: Mapping) -> FileData {
        FileData {
            size,
            block_size: 512,
            volume_len: 4096,
            acquired_len: 4096,
            inode_offset: 0,
            mapping,
        }
    }

    #[test]
    fn repeated_provenance_for_one_inode_charges_the_shared_budget_each_time() {
        let src = vec![0; 4096];
        let data = mapped(
            1024,
            Mapping::Chunked {
                table: 0,
                chunk_size: 512,
                indexed: false,
            },
        );
        let mut budget = WalkBudget::new(3);
        assert_eq!(
            data.ranges(&src, false, &mut budget).unwrap().ranges,
            [(0, 512), (0, 512)]
        );
        assert!(matches!(
            data.ranges(&src, false, &mut budget),
            Err(FsError::Unsupported { .. })
        ));
        assert!(budget.exhausted());
    }

    #[test]
    fn unreadable_prefix_skips_to_inline_tail_on_a_directory_read() {
        struct Faulty;
        impl ByteSource for Faulty {
            fn len(&self) -> u64 {
                4096
            }

            fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
                if offset < 2048 {
                    return Err(io::Error::other("unreadable span"));
                }
                buf.fill(7);
                Ok(buf.len())
            }
        }
        let data = mapped(
            1028,
            Mapping::Flat {
                disk: Some(512),
                tail: Some((1024, 2048)),
            },
        );
        let mut block = [0; 512];
        let (next, err) = data.directory_block(&Faulty, 0, &mut block).unwrap_err();
        assert_eq!(next, 1024);
        assert!(matches!(err, FsError::Io(_)));
        assert_eq!(
            data.directory_block(&Faulty, next, &mut block[..4])
                .unwrap(),
            2048
        );
        assert_eq!(&block[..4], &[7; 4]);
    }
}
