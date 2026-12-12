use sutram_fs::{FsError, Result};
use sutram_io::{le, ByteSource};

/// A validated range inside the declared EROFS volume (not source padding).
pub(crate) fn within(offset: u64, len: u64, end: u64, field: u64) -> Result<()> {
    if offset > end || len > end - offset {
        return Err(FsError::corrupt(field, "range exceeds EROFS volume"));
    }
    Ok(())
}

pub(crate) fn read_exact(src: &dyn ByteSource, offset: u64, buf: &mut [u8]) -> Result<()> {
    let available = src.len().saturating_sub(offset);
    if (buf.len() as u64) > available {
        return Err(FsError::truncated(offset, buf.len() as u64, available));
    }
    Ok(src.read_exact_at(offset, buf)?)
}

/// Little-endian fields, retaining the byte position on decode failure.
pub(crate) struct Fields<'a>(pub &'a [u8], pub u64);

impl<'a> Fields<'a> {
    fn field<T>(&self, at: usize, value: Option<T>) -> Result<T> {
        value.ok_or_else(|| FsError::corrupt(self.1 + at as u64, "missing EROFS field"))
    }

    pub(crate) fn u8(&self, at: usize) -> Result<u8> {
        self.field(at, le::u8(self.0, at))
    }

    pub(crate) fn u16(&self, at: usize) -> Result<u16> {
        self.field(at, le::u16(self.0, at))
    }

    pub(crate) fn u32(&self, at: usize) -> Result<u32> {
        self.field(at, le::u32(self.0, at))
    }

    pub(crate) fn u64(&self, at: usize) -> Result<u64> {
        self.field(at, le::u64(self.0, at))
    }

    pub(crate) fn bytes(&self, at: usize, len: usize) -> Result<&'a [u8]> {
        self.field(at, le::get(self.0, at, len))
    }
}
