//! Raw Snappy block decompression (not the Snappy framing format).
//!
//! See the [Snappy format description](https://github.com/google/snappy/blob/1.2.2/format_description.txt).

use crate::{CompError, Result};

/// Decompress exactly one raw Snappy block, producing at most `max_out` bytes.
///
/// The block starts with a u32 varint giving the exact decoded size. The
/// caller's limit is checked before allocating, and the output grows lazily
/// as complete literals and valid copies are encountered.
///
/// Returns [`CompError::OutputLimit`] if the declared size exceeds `max_out`,
/// [`CompError::Truncated`] if the header or block ends early, or
/// [`CompError::Corrupt`] for invalid fields, trailing bytes, or an output
/// allocation failure.
pub fn decompress(mut src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    let declared = usize::try_from(read_size(&mut src)?)
        .map_err(|_| CompError::corrupt("snappy declared length does not fit usize"))?;
    if declared > max_out {
        return Err(CompError::OutputLimit {
            limit: max_out as u64,
        });
    }

    let mut out = Vec::new();
    while out.len() < declared {
        let tag = read_byte(&mut src)?;
        if tag & 3 == 0 {
            let len = literal_len(tag, &mut src)?;
            let end = output_end(&out, len, declared)?;
            let literal = take(&mut src, len)?;
            reserve(&mut out, end, declared)?;
            out.extend_from_slice(literal);
        } else {
            let (len, offset) = copy_fields(tag, &mut src)?;
            if offset == 0 || offset > out.len() {
                return Err(CompError::corrupt("snappy copy offset out of range"));
            }
            let end = output_end(&out, len, declared)?;
            reserve(&mut out, end, declared)?;
            // A copy can read bytes emitted earlier by the same copy.
            while out.len() < end {
                let byte = out[out.len() - offset];
                out.push(byte);
            }
        }
    }
    if !src.is_empty() {
        return Err(CompError::corrupt("trailing bytes after raw snappy block"));
    }
    Ok(out)
}

fn read_size(src: &mut &[u8]) -> Result<u32> {
    let mut value = 0;
    for shift in (0..35).step_by(7) {
        let byte = read_byte(src)?;
        // The fifth byte has just four usable value bits and cannot continue.
        if shift == 28 && byte > 0x0f {
            break;
        }
        value |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(CompError::corrupt("snappy length varint exceeds u32"))
}

fn literal_len(tag: u8, src: &mut &[u8]) -> Result<usize> {
    let size_code = tag >> 2;
    if size_code < 60 {
        return Ok(usize::from(size_code) + 1);
    }
    read_le(src, usize::from(size_code - 59))?
        .checked_add(1)
        .and_then(|len| usize::try_from(len).ok())
        .ok_or_else(|| CompError::corrupt("snappy literal length overflows"))
}

fn copy_fields(tag: u8, src: &mut &[u8]) -> Result<(usize, usize)> {
    if tag & 3 == 1 {
        let len = usize::from((tag >> 2) & 7) + 4;
        let offset = (usize::from(tag & 0xe0) << 3) | usize::from(read_byte(src)?);
        return Ok((len, offset));
    }
    let len = usize::from(tag >> 2) + 1;
    let width = if tag & 3 == 2 { 2 } else { 4 };
    let offset = usize::try_from(read_le(src, width)?)
        .map_err(|_| CompError::corrupt("snappy copy offset does not fit usize"))?;
    Ok((len, offset))
}

fn read_le(src: &mut &[u8], width: usize) -> Result<u32> {
    let mut bytes = [0; 4];
    bytes[..width].copy_from_slice(take(src, width)?);
    Ok(u32::from_le_bytes(bytes))
}

fn read_byte(src: &mut &[u8]) -> Result<u8> {
    Ok(take(src, 1)?[0])
}

fn take<'a>(src: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (bytes, rest) = src
        .split_at_checked(len)
        .ok_or_else(|| CompError::Truncated {
            needed: (len - src.len()) as u64,
        })?;
    *src = rest;
    Ok(bytes)
}

fn output_end(out: &[u8], len: usize, declared: usize) -> Result<usize> {
    out.len()
        .checked_add(len)
        .filter(|&end| end <= declared)
        .ok_or_else(|| CompError::corrupt("snappy element exceeds declared output length"))
}

fn reserve(out: &mut Vec<u8>, end: usize, declared: usize) -> Result<()> {
    if end > out.capacity() {
        // Grow geometrically without reserving past the checked declared size.
        let capacity = out.capacity().saturating_mul(2).max(end).min(declared);
        out.try_reserve_exact(capacity - out.len())
            .map_err(|_| CompError::corrupt("snappy output allocation failed"))?;
    }
    Ok(())
}
