//! Read-only fscrypt metadata shared by filesystem parsers. A key ID is
//! an on-disk descriptor or identifier, not key material. Nothing is decrypted.
//!
//! Encrypted inodes report `fscrypt_context_status` (`valid`, `missing`,
//! `invalid`, or `unreadable`). Only valid contexts have `fscrypt_version`,
//! `fscrypt_contents_mode`, `fscrypt_filenames_mode`, `fscrypt_flags`, and
//! `fscrypt_key_id`. A canonical dirent with an encrypted name has
//! `name_encrypted=true` and `name_raw_base64` (standard padded Base64).
//! `fscrypt_android_storage` is a DE/CE naming convention inferred only from a
//! recognized clear Android userdata prefix. It does not identify the key.
//!
//! `FsInfo.meta["fscrypt_key_counts"]` lists comma-separated `key_id:count`
//! pairs (empty if none observed). Treat it as partial when
//! `fscrypt_key_counts_complete` is `false`. `fscrypt_key_counts_scope`
//! identifies the allocation table used or whether the scan was skipped.
//! The parsers scan at most the first 8,192 inode/NID slots on the first
//! `info()` call, cache the result per mount, and never count dirent aliases.
//! On encrypted images, that first `info()` can incur metadata I/O up to the
//! scan limit; calls after it do not repeat the census.

use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum KeyId {
    Descriptor([u8; 8]),
    Identifier([u8; 16]),
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes: &[u8] = match self {
            Self::Descriptor(bytes) => bytes,
            Self::Identifier(bytes) => bytes,
        };
        for b in bytes {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    pub contents_mode: u8,
    pub filenames_mode: u8,
    pub flags: u8,
    pub key_id: KeyId,
    pub nonce: [u8; 16],
    /// Zero means the filesystem block size; v1 always uses that size.
    pub log2_data_unit_size: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    VersionOrSize,
    Modes,
    Flags,
    Reserved,
    DataUnitSize,
}

impl Context {
    /// Decode the on-disk xattr, not the ioctl policy structure (whose v1
    /// version byte is different). Validate the Linux mode pairs and flags;
    /// filesystem-specific policy requirements are outside this decoder.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let (version, contents_mode, filenames_mode, flags, log2_data_unit_size, key_id, nonce) =
            match bytes {
                [1, contents, filenames, flags, ..] if bytes.len() == 28 => (
                    1,
                    *contents,
                    *filenames,
                    *flags,
                    0,
                    KeyId::Descriptor(bytes[4..12].try_into().unwrap()),
                    bytes[12..28].try_into().unwrap(),
                ),
                [2, contents, filenames, flags, unit, r1, r2, r3, ..] if bytes.len() == 40 => {
                    if [*r1, *r2, *r3] != [0; 3] {
                        return Err(DecodeError::Reserved);
                    }
                    if !matches!(unit, 0 | 9..=16) {
                        return Err(DecodeError::DataUnitSize);
                    }
                    (
                        2,
                        *contents,
                        *filenames,
                        *flags,
                        *unit,
                        KeyId::Identifier(bytes[8..24].try_into().unwrap()),
                        bytes[24..40].try_into().unwrap(),
                    )
                }
                _ => return Err(DecodeError::VersionOrSize),
            };
        let valid_modes = matches!((contents_mode, filenames_mode), (1, 4) | (5, 6) | (9, 9))
            || (version == 2 && matches!((contents_mode, filenames_mode), (1, 10) | (7, 8)));
        if !valid_modes {
            return Err(DecodeError::Modes);
        }
        // Low two bits are filename padding. Direct-key and the two
        // inode-number IV schemes are mutually exclusive.
        let valid_flags = if version == 1 { 0x07 } else { 0x1f };
        if flags & !valid_flags != 0
            || !match flags & !0x03 {
                0 => true,
                0x04 => (contents_mode, filenames_mode) == (9, 9),
                0x08 | 0x10 => contents_mode == 1,
                _ => false,
            }
        {
            return Err(DecodeError::Flags);
        }
        // IV_INO_LBLK_32 requires filesystem-block-sized data units. The
        // filesystem-independent decoder only accepts the implicit size.
        if flags & 0x10 != 0 && log2_data_unit_size != 0 {
            return Err(DecodeError::DataUnitSize);
        }
        Ok(Self {
            contents_mode,
            filenames_mode,
            flags,
            key_id,
            nonce,
            log2_data_unit_size,
        })
    }

    pub fn version(self) -> u8 {
        match self.key_id {
            KeyId::Descriptor(_) => 1,
            KeyId::Identifier(_) => 2,
        }
    }
}

/// Result of looking for the context of an inode marked encrypted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContextStatus {
    Valid(Context),
    Missing,
    Invalid,
    Unreadable,
}

impl ContextStatus {
    pub fn from_xattr(bytes: Option<&[u8]>) -> Self {
        match bytes.map(Context::decode) {
            Some(Ok(context)) => Self::Valid(context),
            Some(Err(_)) => Self::Invalid,
            None => Self::Missing,
        }
    }

    /// Write decoded fields only when validated. Modes and flags use decimal
    /// Linux UAPI IDs; key IDs are lowercase hexadecimal without a prefix.
    pub fn add_meta(self, meta: &mut HashMap<String, String>) {
        let status = match self {
            Self::Valid(context) => {
                meta.insert("fscrypt_version".into(), context.version().to_string());
                meta.insert(
                    "fscrypt_contents_mode".into(),
                    context.contents_mode.to_string(),
                );
                meta.insert(
                    "fscrypt_filenames_mode".into(),
                    context.filenames_mode.to_string(),
                );
                meta.insert("fscrypt_flags".into(), context.flags.to_string());
                meta.insert("fscrypt_key_id".into(), context.key_id.to_string());
                "valid"
            }
            Self::Missing => "missing",
            Self::Invalid => "invalid",
            Self::Unreadable => "unreadable",
        };
        meta.insert("fscrypt_context_status".into(), status.into());
    }
}

/// Mark a canonical on-disk dirent name in an encrypted directory. The display
/// name/path are unchanged and can be lossy; this field preserves every byte.
pub fn add_encrypted_name(meta: &mut HashMap<String, String>, raw: &[u8]) {
    meta.insert("name_encrypted".into(), "true".into());
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(raw.len().div_ceil(3) * 4);
    for chunk in raw.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        encoded.push(char::from(ALPHABET[usize::from(a >> 2)]));
        encoded.push(char::from(ALPHABET[usize::from(((a & 3) << 4) | (b >> 4))]));
        encoded.push(if chunk.len() >= 2 {
            char::from(ALPHABET[usize::from(((b & 15) << 2) | (c >> 6))])
        } else {
            '='
        });
        encoded.push(if chunk.len() == 3 {
            char::from(ALPHABET[usize::from(c & 63)])
        } else {
            '='
        });
    }
    meta.insert("name_raw_base64".into(), encoded);
}

/// Track just the recognizable Android userdata path prefix, from exact clear
/// dirent bytes, never from lossy display paths. The label is a naming
/// convention, not proof about the key or whether it is available.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AndroidPath {
    Root,
    DataRoot,
    UserContainer(&'static str),
    UserStorage(&'static str),
    Other,
}

impl AndroidPath {
    pub fn child(self, name: &[u8], clear: bool, is_dir: bool) -> Self {
        match self {
            Self::UserStorage(_) => self,
            Self::Root if clear && is_dir && name == b"data" => Self::DataRoot,
            Self::Root | Self::DataRoot if clear && is_dir => match name {
                b"user_de" | b"system_de" | b"misc_de" | b"vendor_de" => Self::UserContainer("DE"),
                b"user" | b"system_ce" | b"misc_ce" | b"vendor_ce" => Self::UserContainer("CE"),
                _ => Self::Other,
            },
            Self::UserContainer(kind) if clear && is_dir => {
                let user_id = std::str::from_utf8(name)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok());
                if user_id.is_some_and(|id| id.to_string().as_bytes() == name) {
                    Self::UserStorage(kind)
                } else {
                    Self::Other
                }
            }
            _ => Self::Other,
        }
    }

    pub fn add_meta(self, meta: &mut HashMap<String, String>) {
        if let Self::UserStorage(kind) = self {
            meta.insert("fscrypt_android_storage".into(), kind.into());
        }
    }
}

/// Maximum number of inode/NID slots examined by a lazy `info()` inventory.
pub const KEY_SCAN_LIMIT: u32 = 8192;

/// An inventory of validated contexts. Callers enumerate each inode slot
/// once (not its dirents), so hardlinks cannot inflate counts.
pub struct KeyCounts {
    counts: BTreeMap<KeyId, u32>,
    complete: bool,
    scope: &'static str,
}

impl KeyCounts {
    pub fn new(scope: &'static str, complete: bool) -> Self {
        Self {
            counts: BTreeMap::new(),
            complete,
            scope,
        }
    }

    pub fn observe(&mut self, status: ContextStatus) {
        if let ContextStatus::Valid(context) = status {
            *self.counts.entry(context.key_id).or_default() += 1;
        } else {
            self.incomplete();
        }
    }

    pub fn incomplete(&mut self) {
        self.complete = false;
    }

    pub fn add_meta(&self, meta: &mut HashMap<String, String>) {
        let mut counts = String::new();
        for (id, count) in &self.counts {
            if !counts.is_empty() {
                counts.push(',');
            }
            write!(&mut counts, "{id}:{count}").unwrap();
        }
        meta.insert("fscrypt_key_counts".into(), counts);
        meta.insert(
            "fscrypt_key_counts_complete".into(),
            self.complete.to_string(),
        );
        meta.insert("fscrypt_key_counts_scope".into(), self.scope.into());
    }
}
