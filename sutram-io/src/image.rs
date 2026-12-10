//! Format-sniffing image open — the single entry point for disk images.
//!
//! [`open_image`] reads the first (and, for VHD, last) bytes of `path`
//! and returns the right [`ByteSource`] for the container found:
//!
//! * **EWF/E01** (`EVF` signature) — [`ewf::EwfSource`] over the `.E01`
//!   and every contiguous `.E02`, `.E03`, … sibling in the directory.
//!   EWF2 (`*.Ex01`) and logical `.L01` images surface as
//!   [`Error::Unsupported`].
//! * **VHDX** (`vhdxfile`) / **VHD** (`conectix` footer cookie) —
//!   [`vhd::VhdSource`]; differencing chains are [`Error::Unsupported`].
//! * **QCOW2** (`QFI\xFB` magic) — [`qcow2::Qcow2Source`]; backing-file
//!   and encrypted images are [`Error::Unsupported`].
//! * **Split raw** — `disk.001`/`disk.002`, `disk_aa`/`disk_ab` sibling
//!   sets are concatenated via [`ConcatSource::open_split`].
//! * Anything else is opened as **raw** (`dd`, `*.img`, `*.raw`, device
//!   files) — the historic [`FileSource`] behaviour.
//!
//! Containers that are recognisable by signature but have no reader yet
//! return [`Error::Unsupported`] instead of being opened as raw bytes,
//! which would otherwise surface later as "no filesystem found" and read
//! like a damaged image. See [`unsupported_container`]: EWF2 (`*.Ex01`,
//! `*.Lx01`), EWF-L01 logical evidence, VMDK sparse extents and
//! descriptors, classic AFF and AFF4. A VMDK *flat* extent
//! (`*-flat.vmdk`) carries no signature and is plain raw data, so it
//! still opens as raw.
//!
//! AFF4-L logical containers (`*.aff4`) hold evidence files, not a
//! disk-image byte stream — the `sutram-aff4` crate reads them; this
//! entry point reports them as unsupported disk images.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::ewf::EwfSource;
use crate::qcow2::Qcow2Source;
use crate::vhd::VhdSource;
use crate::views::{detect_split, is_split_continuation, ConcatSource};
use crate::{into_arc, ByteSource, Error, FileSource, Result};

/// Open a disk image at `path` as a [`ByteSource`], sniffing the
/// container format from its signature bytes.
///
/// A `path` that is an `.E02`+ continuation segment is still accepted:
/// sibling discovery always starts the acquisition at the `.E01` found
/// in the same directory. A raw file with no recognised signature is
/// returned as a plain [`FileSource`], preserving historical `dd`/`img`
/// behaviour.
pub fn open_image(path: impl AsRef<Path>) -> Result<Arc<dyn ByteSource>> {
    let path = path.as_ref();
    // Some platforms (macOS) open a directory like a file; reading it as a
    // raw image would only report "no filesystem found".
    if path.is_dir() {
        if path.join("file_000.aff").is_file() {
            return Err(Error::unsupported(AFD_UNSUPPORTED));
        }
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("'{}' is a directory, not a disk image", path.display()),
        )));
    }
    let src = FileSource::open(path)?;

    if EwfSource::is_ewf(&src) {
        let segs = ewf_segment_paths(path)?;
        return Ok(into_arc(EwfSource::open_segments(&segs)?));
    }

    // A later split segment starts with mid-disk data, which may itself be
    // a container file stored on the evidence; only sniff segment one.
    if !is_split_continuation(path) {
        if let Some(msg) = unsupported_container(&src) {
            return Err(Error::unsupported(msg));
        }
    }

    let arc: Arc<dyn ByteSource> = Arc::new(src);
    if VhdSource::is_vhdx(arc.as_ref()) || VhdSource::is_vhd(arc.as_ref()) {
        return Ok(Arc::new(VhdSource::open(arc)?));
    }
    if Qcow2Source::is_qcow2(arc.as_ref()) {
        return Ok(Arc::new(Qcow2Source::open(arc)?));
    }
    if detect_split(path) {
        return Ok(Arc::new(ConcatSource::open_split(path)?));
    }
    Ok(arc)
}

/// An AFD directory: a classic-AFF image split into `file_NNN.aff` segments.
const AFD_UNSUPPORTED: &str = "this is an AFD directory (classic AFF split into segment files); \
     classic AFF images are not supported yet; convert to raw first with `affconvert -r` and \
     check it with `affverify`";

/// Bytes of tail scanned for AFF4 manifest member names (matches the
/// `sutram-aff4` detector's window).
const AFF4_TAIL_WINDOW: u64 = 256 * 1024;

/// Name a container format that is recognisable from its signature but
/// that [`open_image`] cannot decode, with a conversion hint.
///
/// Returns `None` for anything without one of these signatures, so raw
/// images (including VMDK flat extents) are unaffected. Bounded: reads
/// the first 512 bytes and, for ZIP-based AFF4 only, at most
/// [`AFF4_TAIL_WINDOW`] tail bytes.
pub fn unsupported_container(src: &dyn ByteSource) -> Option<&'static str> {
    let head = src.read_slice(0, src.len().min(512) as usize).ok()?;
    let starts = |sig: &[u8]| head.starts_with(sig);

    if starts(b"EVF2\r\n\x81\x00") {
        return Some(
            "EWF2 (Ex01) images are not supported yet; export to E01 or raw first \
             with a tool that reads Ex01 (for example EnCase)",
        );
    }
    if starts(b"LEF2\r\n\x81\x00") || starts(b"LVF\x09\x0d\x0a\xff\x00") {
        return Some(
            "EWF logical evidence files (L01/Lx01) hold files, not a disk image, \
             and are not supported",
        );
    }
    if starts(b"KDMV") || starts(b"COWD") {
        return Some(
            "VMDK sparse disks are not supported yet; convert to raw first \
             (for example `qemu-img convert -O raw disk.vmdk disk.raw`)",
        );
    }
    if starts(b"# Disk DescriptorFile") {
        return Some(
            "this is a VMDK descriptor, and VMDK is not supported yet; for a flat \
             VMDK open its `-flat.vmdk` extent as a raw image, otherwise convert \
             to raw first (for example `qemu-img convert -O raw`)",
        );
    }
    if starts(b"AFF10\r\n\x00") {
        return Some(
            "classic AFF images are not supported yet; convert to raw first with \
             `affconvert -r` and check it with `affverify` (not `affcat`, which \
             drops missing pages and shifts later offsets)",
        );
    }
    if starts(b"PK\x03\x04") && is_aff4_zip(src, &head) {
        return Some(
            "AFF4 containers are not supported as disk images yet; convert to E01 \
             or raw first",
        );
    }
    None
}

/// A ZIP is treated as AFF4 when its first member or its central
/// directory names an AFF4 manifest member, or its first member is an
/// encoded `aff4://` URN. A plain ZIP is not.
fn is_aff4_zip(src: &dyn ByteSource, head: &[u8]) -> bool {
    const MARKERS: [&[u8]; 4] = [
        b"information.turtle",
        b"container.description",
        b"aff4%3A%2F%2F",
        // The ZIP archive comment holds the volume URN unencoded.
        b"aff4://",
    ];
    // `<[u8]>::len`: `ByteSource` (in scope) also gives slices a `u64` `len`.
    let has = |hay: &[u8]| {
        MARKERS
            .iter()
            .any(|m| hay.windows(<[u8]>::len(m)).any(|w| w == *m))
    };
    if has(head) {
        return true;
    }
    let len = src.len();
    let start = len.saturating_sub(AFF4_TAIL_WINDOW);
    src.read_slice(start, (len - start) as usize)
        .map(|tail| has(&tail))
        .unwrap_or(false)
}

/// Segment number encoded by an EWF extension (`E01`–`E99`, then
/// `EAA`–`EZZ`); case-insensitive. `E00` and non-EWF extensions → `None`.
fn ewf_segment_number(ext: &str) -> Option<u64> {
    let b = ext.as_bytes();
    if b.len() != 3 || !b[0].eq_ignore_ascii_case(&b'E') {
        return None;
    }
    let c1 = b[1].to_ascii_uppercase();
    let c2 = b[2].to_ascii_uppercase();
    if c1.is_ascii_digit() && c2.is_ascii_digit() {
        return Some(((c1 - b'0') * 10 + (c2 - b'0')) as u64);
    }
    if c1.is_ascii_uppercase() && c2.is_ascii_uppercase() {
        return Some(100 + (c1 - b'A') as u64 * 26 + (c2 - b'A') as u64);
    }
    None
}

/// Every EWF segment sharing `path`'s stem (`*.E01`, `*.E02`, …), in
/// acquisition order. Scanning the directory — not only the given path —
/// means a caller can hand in any segment and still get the run from
/// `.E01`. The contiguous run starting at segment 1 is what we return:
/// a gap truncates the set and [`EwfSource::open`] then reports the
/// image's own `next`-section incompleteness with a clearer error.
fn ewf_segment_paths(path: &Path) -> Result<Vec<PathBuf>> {
    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return Ok(vec![path.to_path_buf()]);
    };
    let mut found: Vec<(u64, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir).map_err(Error::Io)? {
        let entry = entry.map_err(Error::Io)?;
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(stem2) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !stem2.eq_ignore_ascii_case(stem) {
            continue;
        }
        let Some(ext) = p.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Some(n) = ewf_segment_number(ext) {
            found.push((n, p));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut segs = Vec::with_capacity(found.len());
    let mut expect = 1u64;
    for (n, p) in found {
        if n < expect {
            // Duplicate segment number (e.g. `img.E01` + `img.e01` on a
            // case-sensitive volume) — first in sorted order wins.
            continue;
        }
        if n != expect {
            break;
        }
        segs.push(p);
        expect += 1;
    }
    if segs.is_empty() {
        // Signature says EWF but the directory scan found no E01 — fall
        // back to the caller's path so EwfSource reports its own error.
        segs.push(path.to_path_buf());
    }
    Ok(segs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_number_decodes_encase_naming() {
        assert_eq!(ewf_segment_number("E01"), Some(1));
        assert_eq!(ewf_segment_number("e01"), Some(1));
        assert_eq!(ewf_segment_number("E99"), Some(99));
        assert_eq!(ewf_segment_number("EAA"), Some(100));
        assert_eq!(ewf_segment_number("EAZ"), Some(125));
        assert_eq!(ewf_segment_number("EBA"), Some(126));
        assert_eq!(ewf_segment_number("E00"), Some(0));
        assert_eq!(ewf_segment_number("E0A"), None);
        assert_eq!(ewf_segment_number("E1"), None);
        assert_eq!(ewf_segment_number("FOO"), None);
        assert_eq!(ewf_segment_number("001"), None);
    }

    #[test]
    fn segment_paths_follow_contiguous_run() {
        let dir = std::env::temp_dir().join(format!("sutram-ewf-{:x}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for name in ["img.E01", "img.E02", "img.e03", "img.E05", "other.E01"] {
            fs::write(dir.join(name), b"x").unwrap();
        }
        let segs = ewf_segment_paths(&dir.join("img.E01")).unwrap();
        let names: Vec<_> = segs
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap().to_string())
            .collect();
        // .e03 is segment 3; the E05 stops at the missing 4. `other`
        // stem excluded.
        assert_eq!(names, ["img.E01", "img.E02", "img.e03"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn open_bytes(name: &str, bytes: &[u8]) -> Result<Arc<dyn ByteSource>> {
        let dir = std::env::temp_dir().join(format!("sutram-unsupported-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        let r = open_image(&path);
        fs::remove_file(&path).unwrap();
        r
    }

    fn padded(prefix: &[u8], len: usize) -> Vec<u8> {
        let mut v = prefix.to_vec();
        v.resize(len.max(prefix.len()), 0);
        v
    }

    #[test]
    fn recognisable_unsupported_containers_are_rejected() {
        let mut aff4_tail = padded(b"PK\x03\x04\x14\x00", 4096);
        aff4_tail.extend_from_slice(b"PK\x01\x02....information.turtle");
        let cases: [(&str, Vec<u8>, &str); 9] = [
            ("disk.Ex01", padded(b"EVF2\r\n\x81\x00", 4096), "EWF2 (Ex01)"),
            ("files.Lx01", padded(b"LEF2\r\n\x81\x00", 4096), "logical evidence"),
            ("files.L01", padded(b"LVF\x09\x0d\x0a\xff\x00", 4096), "logical evidence"),
            ("disk.vmdk", padded(b"KDMV\x01\x00\x00\x00", 4096), "VMDK sparse"),
            ("esx.vmdk", padded(b"COWD\x01\x00\x00\x00", 4096), "VMDK sparse"),
            ("disk.vmdk", padded(b"# Disk DescriptorFile\nversion=1\n", 512), "VMDK descriptor"),
            ("disk.aff", padded(b"AFF10\r\n\x00AFF\x00", 4096), "classic AFF"),
            ("disk.aff4", padded(b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x12\x00\x00\x00information.turtle", 4096), "AFF4"),
            ("tail.aff4", aff4_tail, "AFF4"),
        ];
        for (name, bytes, want) in cases {
            match open_bytes(name, &bytes) {
                Err(Error::Unsupported { msg }) => assert!(msg.contains(want), "{name}: {msg}"),
                Err(e) => panic!("{name}: expected Unsupported, got {e}"),
                Ok(_) => panic!("{name}: expected Unsupported, opened as an image"),
            }
        }
    }

    #[test]
    fn directories_are_not_opened_as_raw_images() {
        let base = std::env::temp_dir().join(format!("sutram-dirs-{}", std::process::id()));
        let afd = base.join("disk.afd");
        let plain = base.join("plain");
        fs::create_dir_all(&afd).unwrap();
        fs::create_dir_all(&plain).unwrap();
        fs::write(afd.join("file_000.aff"), b"AFF10\r\n\x00").unwrap();
        let afd_r = open_image(&afd);
        let plain_r = open_image(&plain);
        fs::remove_dir_all(&base).unwrap();
        match afd_r {
            Err(Error::Unsupported { msg }) => assert!(msg.contains("AFD directory"), "{msg}"),
            Err(e) => panic!("AFD: expected Unsupported, got {e}"),
            Ok(_) => panic!("AFD: opened a directory as an image"),
        }
        match plain_r {
            Err(Error::Io(e)) => assert!(e.to_string().contains("is a directory"), "{e}"),
            Err(e) => panic!("plain dir: expected Io, got {e}"),
            Ok(_) => panic!("plain dir: opened a directory as an image"),
        }
    }

    #[test]
    fn signatureless_and_plain_zip_files_still_open_as_raw() {
        // A VMDK flat extent is raw sector data with no signature; a plain
        // ZIP has no AFF4 markers. Both stay raw byte sources.
        for (name, bytes) in [
            ("disk-flat.vmdk", padded(b"\xeb\x3c\x90MSDOS5.0", 8192)),
            (
                "archive.zip",
                padded(b"PK\x03\x04\x14\x00\x00\x00\x08\x00", 8192),
            ),
        ] {
            let src = open_bytes(name, &bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(src.len(), bytes.len() as u64, "{name}");
        }
    }

    #[test]
    fn split_continuation_segments_are_not_sniffed() {
        // Segment two starts with mid-disk bytes that happen to be a VMDK
        // stored on the evidence; the split set must still open whole.
        let dir = std::env::temp_dir().join(format!("sutram-split-sniff-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let first = padded(b"\xeb\x3c\x90MSDOS5.0", 4096);
        let second = padded(b"KDMV\x01\x00\x00\x00", 4096);
        fs::write(dir.join("disk.001"), &first).unwrap();
        fs::write(dir.join("disk.002"), &second).unwrap();
        let via_second = open_image(dir.join("disk.002")).map(|s| s.len());
        // A container in segment one is still the container itself.
        fs::write(dir.join("disk.001"), &second).unwrap();
        let first_is_vmdk = open_image(dir.join("disk.001"));
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(via_second.unwrap(), 8192);
        assert!(matches!(first_is_vmdk, Err(Error::Unsupported { .. })));
    }

    #[test]
    fn segment_paths_bare_filename() {
        const CHILD: &str = "SUTRAM_TEST_EWF_RELATIVE_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let expected = [
                Path::new(".").join("img.E01"),
                Path::new(".").join("img.E02"),
            ];
            for name in ["img.E01", "./img.E01", "img.E02"] {
                assert_eq!(
                    ewf_segment_paths(Path::new(name)).unwrap(),
                    expected,
                    "{name}"
                );
            }
            return;
        }

        // A subprocess can set its own cwd without racing other Rust tests.
        let dir = std::env::temp_dir().join(format!("sutram-ewf-relative-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        for name in ["img.E01", "img.E02", "img.E04", "other.E01"] {
            fs::write(dir.join(name), b"x").unwrap();
        }
        let module = module_path!().split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("{module}::segment_paths_bare_filename")])
            .env(CHILD, "1")
            .current_dir(&dir)
            .output();
        fs::remove_dir_all(dir).unwrap();
        let output = output.unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{stderr}"
        );
    }
}
