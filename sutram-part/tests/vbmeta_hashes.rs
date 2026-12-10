mod common;

use std::io;
use std::sync::Mutex;

use common::{boot_img_with_vbmeta, vbmeta_blob, w32be, w64be};
use sutram_io::ByteSource;
use sutram_part::vbmeta::{verify_vbmeta_hashes, AvbSlot, HashDescriptorStatus, VbmetaNode};
use sutram_part::FsError;

const KEY: &[u8] = b"opaque test key bytes";
const BOOT: &[u8] = b"BOOT partition\n";
const DTBO: &[u8] = b"DTBO overlay\n";
const CHUNKED_SIZE: usize = (128 << 10) + 17;

fn from_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn pack(tag: u64, mut payload: Vec<u8>) -> Vec<u8> {
    payload.resize(payload.len().next_multiple_of(8), 0);
    [
        tag.to_be_bytes().as_slice(),
        (payload.len() as u64).to_be_bytes().as_slice(),
        &payload,
    ]
    .concat()
}

fn chain(name: &str, key: &[u8], flags: u32) -> Vec<u8> {
    let mut data = vec![0; 76];
    w32be(&mut data, 0, 2);
    w32be(&mut data, 4, name.len() as u32);
    w32be(&mut data, 8, key.len() as u32);
    w32be(&mut data, 12, flags);
    data.extend_from_slice(name.as_bytes());
    data.extend_from_slice(key);
    pack(4, data)
}

fn hash(name: &str, alg: &str, salt: &[u8], digest_hex: &str, size: usize, flags: u32) -> Vec<u8> {
    let digest = from_hex(digest_hex);
    let mut data = vec![0; 116];
    w64be(&mut data, 0, size as u64);
    data[8..8 + alg.len()].copy_from_slice(alg.as_bytes());
    w32be(&mut data, 40, name.len() as u32);
    w32be(&mut data, 44, salt.len() as u32);
    w32be(&mut data, 48, digest.len() as u32);
    w32be(&mut data, 52, flags);
    data.extend_from_slice(name.as_bytes());
    data.extend_from_slice(salt);
    data.extend_from_slice(&digest);
    pack(2, data)
}

fn boot_hash(name: &str, flags: u32) -> Vec<u8> {
    // Independently computed with Python hashlib.sha256(salt + BOOT).
    hash(
        name,
        "sha256",
        &[0x12, 0, 0x34, 0xfe],
        "3dae4287211090c6893561b2e75ff8def90befc78a49366085fa99e882353bd8",
        BOOT.len(),
        flags,
    )
}

fn dtbo_hash(flags: u32) -> Vec<u8> {
    // Independently computed with Python hashlib.sha512(salt + DTBO).
    hash(
        "dtbo",
        "sha512",
        &[0, 0xfe, 0xdc],
        concat!(
            "1f94715170620056301eed28afb0aaaa65d2cd10bb1073f9f7e247a3d486fd44d3a",
            "130a2f89c44483de5714c4436da5f59d88c3b15b12a1e946aa8f3e932bb49"
        ),
        DTBO.len(),
        flags,
    )
}

fn vbmeta(key: &[u8], descriptors: &[u8]) -> Vec<u8> {
    let mut img = vbmeta_blob(0, 0, descriptors);
    let aux_size = (descriptors.len() + key.len()).next_multiple_of(64);
    img.resize(256 + aux_size, 0);
    w64be(&mut img, 20, aux_size as u64);
    w64be(&mut img, 64, descriptors.len() as u64);
    w64be(&mut img, 72, key.len() as u64);
    img[256 + descriptors.len()..][..key.len()].copy_from_slice(key);
    img
}

#[test]
fn vbmeta_chain_resolves_footer_and_dedicated_children_in_descriptor_order() {
    let root = vbmeta(&[], &[chain("stage", KEY, 0), dtbo_hash(0)].concat());
    let stage = boot_img_with_vbmeta(&vbmeta(KEY, &chain("secondary", KEY, 0)));
    let secondary = vbmeta(KEY, &boot_hash("boot", 0));
    let sources: &[(&str, &dyn ByteSource)] = &[
        ("vbmeta", &root),
        ("stage", &stage),
        ("secondary", &secondary),
        ("boot", &BOOT),
        ("dtbo", &DTBO),
    ];
    let report = verify_vbmeta_hashes("vbmeta", sources, AvbSlot::Unslotted).unwrap();
    assert_eq!(
        report.nodes,
        [
            VbmetaNode {
                partition_name: "vbmeta".into(),
                depth: 0,
                vbmeta_offset: 0
            },
            VbmetaNode {
                partition_name: "stage".into(),
                depth: 1,
                vbmeta_offset: 0x8000
            },
            VbmetaNode {
                partition_name: "secondary".into(),
                depth: 2,
                vbmeta_offset: 0
            },
        ]
    );
    assert_eq!(report.hashes[0].partition_name, "boot");
    assert_eq!(report.hashes[0].vbmeta_partition, "secondary");
    assert_eq!(report.hashes[1].partition_name, "dtbo");
    assert!(report.all_hashes_match());
}

#[test]
fn vbmeta_chain_reports_skipped_hashtrees_across_nodes_without_changing_hash_verdict() {
    let tree = |name: &[u8]| {
        let mut payload = vec![0; 164];
        w32be(&mut payload, 0, 1);
        w64be(&mut payload, 4, 4096);
        w32be(&mut payload, 28, 4096);
        w32be(&mut payload, 32, 4096);
        payload[56..62].copy_from_slice(b"sha256");
        w32be(&mut payload, 88, name.len() as u32);
        w32be(&mut payload, 96, 32);
        payload.extend_from_slice(name);
        payload.extend_from_slice(&[0x42; 32]);
        pack(1, payload)
    };
    let root = vbmeta(&[], &[tree(b"system"), chain("child", KEY, 0)].concat());
    let child = vbmeta(KEY, &[tree(b"vendor"), boot_hash("boot", 0)].concat());
    let report = verify_vbmeta_hashes(
        "root",
        &[("root", &root), ("child", &child), ("boot", &BOOT)],
        AvbSlot::Unslotted,
    )
    .unwrap();
    assert_eq!(report.skipped_hashtrees, 2);
    assert_eq!(report.hashes.len(), 1);
    assert!(report.all_hashes_match());
}

#[test]
fn hash_descriptor_verify_bounds_caller_binding_names_in_utf8_bytes() {
    let name = format!("{}x", "é".repeat(15));
    let oversized = "é".repeat(16);
    let root = vbmeta(&[], &boot_hash(&name, 0));
    let ok = verify_vbmeta_hashes(
        "root",
        &[("root", &root), (&name, &BOOT)],
        AvbSlot::Unslotted,
    )
    .unwrap();
    assert!(ok.all_hashes_match());
    assert_eq!(ok.hashes[0].partition_name, name);
    assert!(matches!(
        verify_vbmeta_hashes(
            "root",
            &[("root", &root), (&name, &BOOT), (&oversized, &BOOT)],
            AvbSlot::Unslotted
        ),
        Err(FsError::InvalidInput { .. })
    ));
    assert!(matches!(
        verify_vbmeta_hashes(&oversized, &[], AvbSlot::Unslotted),
        Err(FsError::InvalidInput { .. })
    ));
}

#[test]
fn vbmeta_chain_bounds_descriptor_names_and_resolved_slots() {
    let fits_with_slot = "é".repeat(14) + "x";
    let root = vbmeta(&[], &boot_hash(&fits_with_slot, 0));
    let bound = fits_with_slot + "_b";
    let report =
        verify_vbmeta_hashes("root", &[("root", &root), (&bound, &BOOT)], AvbSlot::B).unwrap();
    assert_eq!(report.hashes[0].partition_name, bound);

    for (descriptor, slot) in [
        (boot_hash(&"é".repeat(16), 0), AvbSlot::Unslotted),
        (chain(&"é".repeat(16), KEY, 0), AvbSlot::Unslotted),
        (boot_hash(&"é".repeat(15), 0), AvbSlot::B),
    ] {
        let root = vbmeta(&[], &descriptor);
        let result = verify_vbmeta_hashes("root", &[("root", &root)], slot);
        assert!(matches!(result, Err(FsError::Corrupt { .. })), "{result:?}");
        let info = sutram_part::parse_vbmeta(&root).unwrap();
        assert!(info.descriptors[0].partition_name().is_some());
    }
}

#[test]
fn vbmeta_chain_allows_eight_edges_not_nine() {
    let names: Vec<_> = (0..=9).map(|i| format!("p{i}")).collect();
    for depth in [8, 9] {
        let nodes: Vec<_> = (0..=depth)
            .map(|i| {
                let descriptor = if i < depth {
                    chain(&names[i + 1], KEY, 0)
                } else {
                    Vec::new()
                };
                vbmeta(KEY, &descriptor)
            })
            .collect();
        let sources: Vec<_> = names
            .iter()
            .zip(&nodes)
            .map(|(n, img)| (n.as_str(), img as &dyn ByteSource))
            .collect();
        let report = verify_vbmeta_hashes("p0", &sources, AvbSlot::Unslotted);
        if depth == 8 {
            assert_eq!(report.unwrap().nodes.last().unwrap().depth, 8);
        } else {
            assert!(report.unwrap_err().to_string().contains("depth"));
        }
    }
}

#[test]
fn vbmeta_chain_missing_bad_and_out_of_range_keys_are_errors() {
    let root = vbmeta(&[], &chain("child", KEY, 0));
    let mut out_of_range = vbmeta(KEY, &[]);
    w64be(&mut out_of_range, 64, 63);
    for child in [
        vbmeta(b"", &[]),
        vbmeta(&[0; KEY.len()], &[]),
        vbmeta(b"short", &[]),
        out_of_range,
    ] {
        let err = verify_vbmeta_hashes(
            "root",
            &[("root", &root), ("child", &child)],
            AvbSlot::Unslotted,
        )
        .unwrap_err();
        assert!(matches!(err, FsError::Corrupt { .. }), "{err:?}");
        assert!(err.to_string().contains("key"));
    }
    let no_delegated_key = vbmeta(&[], &chain("child", b"", 0));
    let child = vbmeta(KEY, &[]);
    assert!(matches!(
        verify_vbmeta_hashes(
            "root",
            &[("root", &no_delegated_key), ("child", &child)],
            AvbSlot::Unslotted
        ),
        Err(FsError::Corrupt { .. }),
    ));
    assert!(matches!(
        verify_vbmeta_hashes("root", &[("root", &root)], AvbSlot::Unslotted),
        Err(FsError::NotFound { path }) if path == "child",
    ));
}

#[test]
fn vbmeta_chain_rejects_cycles_repeated_nodes_and_duplicate_bindings() {
    let root = vbmeta(KEY, &chain("child", KEY, 0));
    let child = vbmeta(KEY, &chain("root", KEY, 0));
    let cycled = verify_vbmeta_hashes(
        "root",
        &[("root", &root), ("child", &child)],
        AvbSlot::Unslotted,
    )
    .unwrap_err();
    assert!(cycled.to_string().contains("cycle"));

    let root_twice = vbmeta(
        &[],
        &[chain("child", KEY, 0), chain("child", KEY, 0)].concat(),
    );
    let child = vbmeta(KEY, &[]);
    let repeated = verify_vbmeta_hashes(
        "root",
        &[("root", &root_twice), ("child", &child)],
        AvbSlot::Unslotted,
    )
    .unwrap_err();
    assert!(repeated.to_string().contains("duplicate"));
    assert!(matches!(
        verify_vbmeta_hashes(
            "root",
            &[("root", &root), ("root", &root_twice)],
            AvbSlot::Unslotted
        ),
        Err(FsError::InvalidInput { .. }),
    ));
}

#[test]
fn vbmeta_chain_rejects_bad_footer_without_falling_back_to_raw_metadata() {
    let root = vbmeta(&[], &chain("child", KEY, 0));
    let raw_child = vbmeta(KEY, &[]);
    for (field, bad_value) in [(12, 0x8001), (20, u64::MAX), (28, 256), (28, 0x1000)] {
        let mut child = boot_img_with_vbmeta(&raw_child);
        // Raw vbmeta at offset zero must not rescue an invalid recognized footer.
        child[..raw_child.len()].copy_from_slice(&raw_child);
        let at = child.len() - 64 + field;
        w64be(&mut child, at, bad_value);
        assert!(
            verify_vbmeta_hashes(
                "root",
                &[("root", &root), ("child", &child)],
                AvbSlot::Unslotted
            )
            .is_err(),
            "field {field}: {bad_value}"
        );
    }
}

#[test]
fn vbmeta_chain_checks_ab_slot_and_do_not_use_ab_flags() {
    let root = vbmeta(
        &[],
        &[chain("stage", KEY, 0), chain("other", KEY, 1)].concat(),
    );
    let stage = vbmeta(KEY, &boot_hash("boot", 0));
    let other = vbmeta(KEY, &dtbo_hash(1));
    for slot in [AvbSlot::A, AvbSlot::B] {
        let suffix = if slot == AvbSlot::A { "_a" } else { "_b" };
        let stage_name = format!("stage{suffix}");
        let boot_name = format!("boot{suffix}");
        let bound: &[(&str, &dyn ByteSource)] = &[
            ("root", &root),
            (&stage_name, &stage),
            ("other", &other),
            (&boot_name, &BOOT),
            ("dtbo", &DTBO),
        ];
        let report = verify_vbmeta_hashes("root", bound, slot).unwrap();
        assert_eq!(report.hashes[0].partition_name, boot_name);
        assert_eq!(report.hashes[1].partition_name, "dtbo");
        assert!(report.all_hashes_match());
        assert!(
            matches!(verify_vbmeta_hashes("root", bound, AvbSlot::Unslotted), Err(FsError::NotFound { path }) if path == "stage")
        );
    }
}

#[test]
fn hash_descriptor_verify_reports_named_boot_mismatch_without_losing_dtbo_match() {
    let root = vbmeta(&[], &[boot_hash("boot", 0), dtbo_hash(0)].concat());
    let boot = [BOOT, b"appended bytes are not protected"].concat();
    let mut modified = boot.clone();
    modified[4] ^= 1;
    for (image, status) in [
        (&boot, HashDescriptorStatus::Match),
        (&modified, HashDescriptorStatus::Mismatch),
    ] {
        let report = verify_vbmeta_hashes(
            "root",
            &[("root", &root), ("boot", image), ("dtbo", &DTBO)],
            AvbSlot::Unslotted,
        )
        .unwrap();
        let hashes = &report.hashes;
        assert_eq!(hashes.len(), 2);
        assert_eq!(
            (hashes[0].partition_name.as_str(), hashes[0].status),
            ("boot", status)
        );
        assert_eq!(
            (hashes[1].partition_name.as_str(), hashes[1].status),
            ("dtbo", HashDescriptorStatus::Match)
        );
        assert_eq!(hashes[0].image_size, BOOT.len() as u64);
        assert_eq!(
            report.all_hashes_match(),
            status == HashDescriptorStatus::Match
        );
    }
}

struct GuardedImage {
    reads: Mutex<Vec<(u64, usize)>>,
    fault: bool,
}

impl ByteSource for GuardedImage {
    fn len(&self) -> u64 {
        CHUNKED_SIZE as u64 + 10_000
    }

    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.reads.lock().unwrap().push((off, buf.len()));
        assert!(off + buf.len() as u64 <= CHUNKED_SIZE as u64);
        assert!(buf.len() <= 128 << 10);
        if self.fault && off > 0 {
            return Err(io::Error::other("test I/O fault"));
        }
        buf.fill(0x7b);
        Ok(buf.len())
    }
}

#[test]
fn hash_descriptor_verify_reads_exact_size_in_chunks_and_propagates_errors() {
    let hash_desc = hash(
        "boot",
        "sha256",
        b"",
        "ffbc6a1dfaa66b8be989ac56832725de5d44fdbaaa8a5c1b3917ac74e1faab9c",
        CHUNKED_SIZE,
        0,
    );
    let root = vbmeta(&[], &hash_desc);
    let image = GuardedImage {
        reads: Mutex::default(),
        fault: false,
    };
    let report = verify_vbmeta_hashes(
        "root",
        &[("root", &root), ("boot", &image)],
        AvbSlot::Unslotted,
    )
    .unwrap();
    assert!(report.all_hashes_match());
    let reads = image.reads.into_inner().unwrap();
    assert!(reads.len() > 1);
    let mut end = 0;
    for (offset, n) in reads {
        assert_eq!(offset, end);
        end += n as u64;
    }
    assert_eq!(end, CHUNKED_SIZE as u64);
    let fault = GuardedImage {
        reads: Mutex::default(),
        fault: true,
    };
    assert!(matches!(
        verify_vbmeta_hashes(
            "root",
            &[("root", &root), ("boot", &fault)],
            AvbSlot::Unslotted
        ),
        Err(FsError::Io(_))
    ));
    assert!(matches!(
        verify_vbmeta_hashes(
            "root",
            &[("root", &root), ("boot", &BOOT)],
            AvbSlot::Unslotted
        ),
        Err(FsError::Truncated { .. })
    ));
}

#[test]
fn hash_descriptor_verify_unnamed_targets_current_footer_image_only() {
    let metadata = vbmeta(KEY, &boot_hash("", 0));
    let mut child = boot_img_with_vbmeta(&metadata);
    child[..BOOT.len()].copy_from_slice(BOOT);
    let root = vbmeta(&[], &chain("child", KEY, 0));
    let report = verify_vbmeta_hashes(
        "root",
        &[("root", &root), ("child", &child)],
        AvbSlot::Unslotted,
    )
    .unwrap();
    assert_eq!(report.hashes[0].partition_name, "child");
    assert!(report.all_hashes_match());
    assert!(verify_vbmeta_hashes(
        "root",
        &[("root", &root), ("child", &metadata)],
        AvbSlot::Unslotted
    )
    .is_err());

    // The self descriptor cannot claim original bytes beyond the footer's recorded original size.
    let at = child.len() - 64 + 12;
    w64be(&mut child, at, 1);
    assert!(verify_vbmeta_hashes(
        "root",
        &[("root", &root), ("child", &child)],
        AvbSlot::Unslotted
    )
    .is_err());
}

#[test]
fn hash_descriptor_verify_rejects_malformed_and_unsupported_descriptors() {
    let mut short_hash = boot_hash("boot", 0);
    w32be(&mut short_hash, 16 + 44, u32::MAX);
    let mut short_key = chain("child", KEY, 0);
    w32be(&mut short_key, 16 + 8, u32::MAX);
    let mut misaligned = pack(99, vec![]);
    w64be(&mut misaligned, 8, 1);
    misaligned.push(0);
    for descriptor in [
        short_hash,
        short_key,
        misaligned,
        hash("boot", "sha256", b"", "deadbeef", BOOT.len(), 0),
    ] {
        let root = vbmeta(&[], &[boot_hash("boot", 0), descriptor].concat());
        assert!(matches!(
            verify_vbmeta_hashes(
                "root",
                &[("root", &root), ("boot", &BOOT)],
                AvbSlot::Unslotted
            ),
            Err(FsError::Corrupt { .. })
        ));
    }
    for descriptor in [
        hash("boot", "sha256", b"", "", BOOT.len(), 0),
        hash("boot", "md5", b"", "ff", BOOT.len(), 0),
        boot_hash("boot", 2),
        chain("child", KEY, 2),
    ] {
        let root = vbmeta(&[], &descriptor);
        assert!(matches!(
            verify_vbmeta_hashes(
                "root",
                &[("root", &root), ("boot", &BOOT)],
                AvbSlot::Unslotted
            ),
            Err(FsError::Unsupported { .. })
        ));
    }
}

#[test]
fn hash_descriptor_verify_does_not_claim_success_when_no_supported_hashes_were_compared() {
    let root = vbmeta(&[], &pack(42, vec![]));
    let report = verify_vbmeta_hashes("root", &[("root", &root)], AvbSlot::Unslotted).unwrap();
    assert!(report.hashes.is_empty());
    assert_eq!(report.unknown_descriptors, 1);
    assert!(!report.all_hashes_match());
    let root = vbmeta(&[], &[]);
    let report = verify_vbmeta_hashes("root", &[("root", &root)], AvbSlot::Unslotted).unwrap();
    assert!(!report.all_hashes_match());
}

#[test]
fn hash_descriptor_verify_rejects_duplicate_resolved_targets() {
    let root = vbmeta(
        &[],
        &[boot_hash("boot", 0), boot_hash("boot_a", 1)].concat(),
    );
    let err = verify_vbmeta_hashes("root", &[("root", &root), ("boot_a", &BOOT)], AvbSlot::A)
        .unwrap_err();
    assert!(err.to_string().contains("duplicate"));
}

#[test]
fn vbmeta_chain_limits_wide_graphs_before_reading_the_65th_node() {
    let names: Vec<_> = (0..64).map(|n| format!("child{n}")).collect();
    let child = vbmeta(KEY, &[]);
    let unreachable = GuardedImage {
        reads: Mutex::default(),
        fault: true,
    };
    for count in [63, 64] {
        let mut descs = Vec::new();
        let mut sources: Vec<(&str, &dyn ByteSource)> = Vec::new();
        for (i, name) in names[..count].iter().enumerate() {
            descs.extend(chain(name, KEY, 0));
            sources.push((name, if i == 63 { &unreachable } else { &child }));
        }
        let root = vbmeta(&[], &descs);
        sources.push(("root", &root));
        let result = verify_vbmeta_hashes("root", &sources, AvbSlot::Unslotted);
        if count == 63 {
            assert_eq!(result.unwrap().nodes.len(), 64);
        } else {
            assert!(result.unwrap_err().to_string().contains("64 nodes"));
        }
    }
    assert!(unreachable.reads.into_inner().unwrap().is_empty());
}

struct PaddedVbmeta {
    prefix: Vec<u8>,
    len: u64,
    reads: Mutex<Vec<(u64, usize)>>,
}

impl PaddedVbmeta {
    fn new(key: &[u8], desc: &[u8]) -> Self {
        let len = 16 << 20;
        let mut prefix = vbmeta(key, desc);
        w64be(&mut prefix, 20, len - 256);
        Self {
            prefix,
            len,
            reads: Mutex::default(),
        }
    }
}

impl ByteSource for PaddedVbmeta {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.reads.lock().unwrap().push((off, buf.len()));
        assert!(buf.len() <= 4096, "metadata padding should not be read");
        assert!(off + buf.len() as u64 <= self.len);
        buf.fill(0);
        if let Some(bytes) = self.prefix.get(off as usize..) {
            let n = bytes.len().min(buf.len());
            buf[..n].copy_from_slice(&bytes[..n]);
        }
        Ok(buf.len())
    }
}

#[test]
fn vbmeta_chain_bounds_total_declared_metadata_before_reading_child_payload() {
    let root = PaddedVbmeta::new(&[], &chain("child", KEY, 0));
    let child = PaddedVbmeta::new(KEY, &[]);
    let err = verify_vbmeta_hashes(
        "root",
        &[("root", &root), ("child", &child)],
        AvbSlot::Unslotted,
    )
    .unwrap_err();
    assert!(err.to_string().contains("metadata budget"));
    assert_eq!(
        child.reads.into_inner().unwrap(),
        [(child.len - 4096, 4096), (0, 256)]
    );
}

#[test]
fn hash_descriptor_verify_checks_supported_vbmeta_format_versions() {
    let mut root = vbmeta(&[], &boot_hash("boot", 0));
    for (major, minor, supported) in [
        (1, 0, true),
        (1, 1, true),
        (1, 2, true),
        (1, 3, true),
        (1, 4, false),
        (2, 0, false),
    ] {
        w32be(&mut root, 4, major);
        w32be(&mut root, 8, minor);
        let result = verify_vbmeta_hashes(
            "root",
            &[("root", &root), ("boot", &BOOT)],
            AvbSlot::Unslotted,
        );
        if supported {
            assert!(result.unwrap().all_hashes_match());
        } else {
            assert!(
                matches!(result, Err(FsError::Unsupported { .. })),
                "version {major}.{minor}: {result:?}"
            );
        }
        assert_eq!(
            sutram_part::parse_vbmeta(&root).unwrap().libavb_version,
            (major, minor)
        );
    }
}

#[test]
fn hash_descriptor_verify_checks_vbmeta_auth_and_key_metadata_ranges_without_authenticating() {
    let desc = boot_hash("boot", 0);
    let mut root = vbmeta(KEY, &desc);
    root.splice(256..256, [0; 320]);
    w64be(&mut root, 12, 320); // Auth block.
    w32be(&mut root, 28, 1); // SHA256_RSA2048; auth bytes are dummy values.
    w64be(&mut root, 40, 32); // Embedded hash.
    w64be(&mut root, 48, 32); // Signature follows hash.
    w64be(&mut root, 56, 256);
    w64be(&mut root, 80, (desc.len() + KEY.len()) as u64); // Key metadata follows key.
    w64be(&mut root, 88, 8);
    let run = |img: &Vec<u8>| {
        verify_vbmeta_hashes(
            "root",
            &[("root", img), ("boot", &BOOT)],
            AvbSlot::Unslotted,
        )
    };
    assert!(run(&root).unwrap().all_hashes_match());
    for (field, value) in [
        (32, 300),
        (48, 128),
        (48, 16),
        (80, 250),
        (80, 0),
        (80, desc.len() as u64),
        (88, u64::MAX),
    ] {
        let mut invalid = root.clone();
        w64be(&mut invalid, field, value);
        let finding = run(&invalid);
        assert!(
            matches!(finding, Err(FsError::Corrupt { .. })),
            "header field {field}={value}: {finding:?}"
        );
        let inspected = sutram_part::parse_vbmeta(&invalid).unwrap();
        assert!(matches!(
            inspected.descriptors.as_slice(),
            [sutram_part::VbmetaDescriptor::Hash { .. }]
        ));
    }
}

#[test]
fn hash_descriptor_verify_checks_property_and_command_line_framing() {
    let mut property = vec![0; 16];
    w64be(&mut property, 0, 3);
    w64be(&mut property, 8, 3);
    property.extend_from_slice(b"key\0v\0z\0"); // Binary value with an embedded NUL is valid.
    let cmdline = common::kernel_cmdline_desc("rootwait quiet");
    let run = |descs: &[u8]| {
        let root = vbmeta(&[], &[descs, &boot_hash("boot", 0)].concat());
        verify_vbmeta_hashes(
            "root",
            &[("root", &root), ("boot", &BOOT)],
            AvbSlot::Unslotted,
        )
    };
    assert!(run(&[pack(0, property.clone()), cmdline.clone()].concat())
        .unwrap()
        .all_hashes_match());

    for at in [19, 23] {
        // Property separator and final terminator.
        let mut invalid = property.clone();
        invalid[at] = b'X';
        let finding = run(&pack(0, invalid));
        assert!(
            matches!(finding, Err(FsError::Corrupt { .. })),
            "{finding:?}"
        );
    }
    let mut short_property = property;
    w64be(&mut short_property, 8, 20);
    let mut short_cmdline = cmdline.clone();
    w32be(&mut short_cmdline, 20, 30);
    let mut noncanonical_cmdline = cmdline;
    w32be(&mut noncanonical_cmdline, 20, 1); // Declared bytes cannot account for record size.
    for invalid in [pack(0, short_property), short_cmdline, noncanonical_cmdline] {
        let finding = run(&invalid);
        assert!(
            matches!(finding, Err(FsError::Corrupt { .. })),
            "{finding:?}"
        );
        let root = vbmeta(&[], &invalid);
        let inspected = sutram_part::parse_vbmeta(&root).unwrap();
        assert!(matches!(
            inspected.descriptors.as_slice(),
            [sutram_part::VbmetaDescriptor::Property { .. }
                | sutram_part::VbmetaDescriptor::KernelCmdline { .. }]
        ));
    }
}

#[test]
fn hash_descriptor_verify_rejects_descriptor_table_truncation_and_overrun() {
    let mut extra = boot_hash("boot", 0);
    extra.extend_from_slice(&[0; 8]);
    let trailing_bytes = vbmeta(&[], &extra);
    let mut descriptor_limit = boot_hash("boot", 0);
    for _ in 0..512 {
        descriptor_limit.extend(pack(42, Vec::new()));
    }
    let too_many = vbmeta(&[], &descriptor_limit);
    let mut out_of_aux = vbmeta(&[], &boot_hash("boot", 0));
    w64be(&mut out_of_aux, 104, u64::MAX);
    for root in [trailing_bytes, too_many, out_of_aux] {
        let err = verify_vbmeta_hashes(
            "root",
            &[("root", &root), ("boot", &BOOT)],
            AvbSlot::Unslotted,
        )
        .unwrap_err();
        assert!(matches!(err, FsError::Corrupt { .. }), "{err:?}");
    }
}
