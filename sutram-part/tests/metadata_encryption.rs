//! Synthetic evidence tests without depending on filesystem implementations.

mod common;

use std::{
    io::{self, Read},
    sync::Arc,
};
use sutram_fs::{
    DetectConfidence, EntryKind, FileSystem, FsEntry, FsEntryStatus, FsError, FsInfo, FsParser,
    MountOptions, RecoveryState,
};
use sutram_io::ByteSource;
use sutram_part::metadata_encryption::{
    classify_userdata, discover_metadata_keys, MetadataKeys, UnknownReason, UserdataState,
};

use common::{gpt_img, test_guid, GptPart};
use sutram_part::analyze;

const KEY_DIRS: [&str; 3] = [
    "/vold",
    "/vold/metadata_encryption",
    "/vold/metadata_encryption/key",
];
const KEY_PATHS: [&str; 2] = [
    "/vold/metadata_encryption/key/encrypted_key",
    "/vold/metadata_encryption/key/keymaster_key_blob",
];

struct TestFs(Vec<sutram_fs::Result<FsEntry>>);

impl FileSystem for TestFs {
    fn info(&self) -> FsInfo {
        FsInfo::default()
    }

    fn source(&self) -> Arc<dyn ByteSource> {
        panic!("discovery must only use filesystem entries")
    }

    fn walk(&self) -> Box<dyn Iterator<Item = sutram_fs::Result<FsEntry>> + Send + '_> {
        Box::new(self.0.iter().map(|entry| match entry {
            Ok(entry) => Ok(entry.clone()),
            Err(_) => Err(FsError::corrupt(0, "unreadable directory")),
        }))
    }

    fn read_file(&self, _: &FsEntry) -> sutram_fs::Result<Box<dyn Read + Send>> {
        panic!("discovery must never open key files")
    }
}

fn entry(path: &str, kind: EntryKind) -> FsEntry {
    FsEntry {
        path: path.into(),
        name: path.rsplit('/').next().unwrap().into(),
        entry_id: 0,
        kind,
        size: 32,
        disk_offset: 0,
        allocated_ranges: Vec::new(),
        timestamps: Default::default(),
        status: FsEntryStatus::Live,
        meta: Default::default(),
        magic: None,
    }
}

fn key_dirs() -> Vec<sutram_fs::Result<FsEntry>> {
    KEY_DIRS
        .map(|path| Ok(entry(path, EntryKind::Directory)))
        .into()
}

fn populated_userdata() -> Vec<u8> {
    (0..16 * 1024).map(|i| (i * 73) as u8).collect()
}

#[test]
fn metadata_encryption_detect_live_pair_without_reading_key_files() {
    let mut entries = key_dirs();
    entries.extend(KEY_PATHS.map(|path| Ok(entry(path, EntryKind::File))));
    let keys = discover_metadata_keys(&TestFs(entries));
    assert_eq!(keys, MetadataKeys::Found);
    assert_eq!(keys.paths(), KEY_PATHS);
    assert_eq!(
        classify_userdata(&populated_userdata(), &[], keys),
        UserdataState::MetadataEncrypted
    );
}

fn assert_live_entry_with_inode_warning_does_not_corroborate(marker: &str, value: &str) {
    for i in 0..1 + KEY_DIRS.len() + KEY_PATHS.len() {
        let mut entries = vec![Ok(entry("/", EntryKind::Directory))];
        entries.extend(key_dirs());
        entries.extend(KEY_PATHS.map(|path| Ok(entry(path, EntryKind::File))));
        let suspect = entries[i].as_mut().unwrap();
        suspect.meta.insert(marker.into(), value.into());
        let path = suspect.path.clone();

        let keys = discover_metadata_keys(&TestFs(entries));
        assert_eq!(
            keys,
            MetadataKeys::InsufficientArtifacts,
            "{path}: {marker}"
        );
        assert!(keys.paths().is_empty());
        assert_eq!(
            classify_userdata(&populated_userdata(), &[], keys),
            UserdataState::Unknown(UnknownReason::NoCorroboratingKeys)
        );
    }
}

#[test]
fn metadata_encryption_detect_live_entries_with_unallocated_inodes_stay_unknown() {
    assert_live_entry_with_inode_warning_does_not_corroborate("inode_unallocated", "true");
}

#[test]
fn metadata_encryption_detect_live_entries_with_bad_inode_checksums_stay_unknown() {
    assert_live_entry_with_inode_warning_does_not_corroborate("inode_csum", "bad");
}

#[test]
fn metadata_encryption_detect_weak_deleted_and_unrelated_entries() {
    let mut entries = key_dirs();
    let mut deleted = entry(KEY_PATHS[0], EntryKind::File);
    deleted.status = FsEntryStatus::Deleted {
        recovery: RecoveryState::Intact,
    };
    let mut empty = entry(KEY_PATHS[1], EntryKind::File);
    empty.size = 0;
    entries.extend([
        Ok(deleted),
        Ok(empty),
        Ok(entry(KEY_PATHS[0], EntryKind::Symlink)),
        Ok(entry(KEY_PATHS[1], EntryKind::Directory)),
        Ok(entry(
            "/vold/metadata_encryption/key_backup/encrypted_key",
            EntryKind::File,
        )),
        Ok(entry(
            "/misc/metadata_encryption/key/keymaster_key_blob",
            EntryKind::File,
        )),
    ]);
    assert_eq!(
        discover_metadata_keys(&TestFs(entries)),
        MetadataKeys::InsufficientArtifacts
    );

    let files = KEY_PATHS.map(|path| Ok(entry(path, EntryKind::File)));
    assert_eq!(
        discover_metadata_keys(&TestFs(files.into())),
        MetadataKeys::InsufficientArtifacts
    );

    let mut entries = key_dirs();
    entries.push(Ok(entry(KEY_PATHS[0], EntryKind::File)));
    assert_eq!(
        discover_metadata_keys(&TestFs(entries)),
        MetadataKeys::InsufficientArtifacts
    );
}

#[test]
fn metadata_encryption_detect_unreadable_or_bounded_walk() {
    let mut unreadable = key_dirs();
    unreadable.push(Err(FsError::corrupt(0, "unreadable directory")));
    assert_eq!(
        discover_metadata_keys(&TestFs(unreadable)),
        MetadataKeys::Unreadable
    );

    let mut oversized = key_dirs();
    oversized.extend((0..4096).map(|_| Ok(entry("/other", EntryKind::File))));
    oversized.extend(KEY_PATHS.map(|path| Ok(entry(path, EntryKind::File))));
    assert_eq!(
        discover_metadata_keys(&TestFs(oversized)),
        MetadataKeys::ScanLimitReached
    );
}

#[test]
fn metadata_encryption_detect_corrupt_signature_prevents_encrypted_label() {
    for (offset, magic) in [
        (0x438, &[0x53, 0xef][..]),
        (0x400, &[0x10, 0x20, 0xf5, 0xf2][..]),
        (0x1400, &[0x10, 0x20, 0xf5, 0xf2][..]),
    ] {
        let mut userdata = populated_userdata();
        userdata[offset..offset + magic.len()].copy_from_slice(magic);
        for size in [userdata.len(), offset + magic.len()] {
            assert_eq!(
                classify_userdata(&&userdata[..size], &[], MetadataKeys::Found),
                UserdataState::Unknown(UnknownReason::UnvalidatedSuperblock)
            );
        }
    }
}

#[test]
fn metadata_encryption_detect_blank_and_short_userdata_stay_unknown() {
    for fill in [0, 0xff, 0x5a] {
        let userdata = vec![fill; 16 * 1024];
        assert_eq!(
            classify_userdata(&userdata, &[], MetadataKeys::Found),
            UserdataState::Unknown(UnknownReason::BlankUserdata)
        );
    }
    for userdata in [&[][..], &populated_userdata()[..512]] {
        assert_eq!(
            classify_userdata(&userdata, &[], MetadataKeys::Found),
            UserdataState::Unknown(UnknownReason::IncompleteUserdataProbe)
        );
    }
}

#[test]
fn metadata_encryption_detect_layout_distinguishes_missing_from_name_only_and_keeps_legacy() {
    use common::with_crypt_footer;
    use sutram_part::CryptoKind;

    for (metadata, expected) in [
        (false, MetadataKeys::MissingPartition),
        (true, MetadataKeys::Unreadable),
    ] {
        let mut userdata = populated_userdata();
        userdata.resize(32 * 1024, 0);
        with_crypt_footer(&mut userdata, 1, "aes-256-xts");
        let mut parts = vec![GptPart {
            name: "userdata",
            type_guid: test_guid(1),
            data: userdata,
        }];
        if metadata {
            parts.push(GptPart {
                name: "metadata",
                type_guid: test_guid(2),
                data: vec![0; 64 * 1024],
            });
        }
        let layout = analyze(Arc::new(gpt_img(&parts))).unwrap();
        let report = layout.assess_metadata_encryption(&[]);
        assert_eq!(report.keys, expected);
        assert_eq!(report.userdata.len(), 1);
        assert_eq!(report.userdata[0].partition, "userdata");
        assert_eq!(
            report.userdata[0].state,
            UserdataState::Unknown(UnknownReason::NoCorroboratingKeys)
        );
        assert!(layout
            .crypto
            .iter()
            .any(|finding| finding.kind == CryptoKind::CryptFooter));
        if metadata {
            let finding = layout
                .crypto
                .iter()
                .find(|finding| finding.kind == CryptoKind::MetadataPartition)
                .unwrap();
            assert!(finding.note.contains("presence alone"));
        }
    }
}

struct TestExtParser;

impl FsParser for TestExtParser {
    fn name(&self) -> &'static str {
        "ext4"
    }

    fn detect(&self, source: &dyn ByteSource) -> DetectConfidence {
        if source.read_slice(0x438, 2).unwrap() == [0x53, 0xef] {
            DetectConfidence::Certain
        } else {
            DetectConfidence::None
        }
    }

    fn mount_with(
        &self,
        _: Arc<dyn ByteSource>,
        opts: &MountOptions,
    ) -> sutram_fs::Result<Box<dyn FileSystem>> {
        assert!(opts.strict);
        assert!(!opts.check_magic);
        assert!(!opts.include_orphans);
        let mut entries = key_dirs();
        entries.extend(KEY_PATHS.map(|path| Ok(entry(path, EntryKind::File))));
        Ok(Box::new(TestFs(entries)))
    }
}

#[test]
fn metadata_encryption_detect_layout_associates_only_unambiguous_metadata() {
    fn part(name: &'static str, data: Vec<u8>) -> GptPart {
        GptPart {
            name,
            type_guid: test_guid(1),
            data,
        }
    }
    let mut ext = vec![0; 16 * 1024];
    ext[0x438..0x43a].copy_from_slice(&[0x53, 0xef]);
    let mut layout = analyze(Arc::new(gpt_img(&[
        part("UserData_a", populated_userdata()),
        part("USERDATA_B", populated_userdata()),
        part("userdata", populated_userdata()),
        part("MetaData_A", ext.clone()),
        part("metadata_b", ext.clone()),
        part("userdata_A", populated_userdata()),
    ])))
    .unwrap();
    for partition in &mut layout.partitions {
        if matches!(partition.name.as_str(), "metadata_b" | "userdata_A") {
            partition.attrs.0 |= sutram_part::Attrs::DISABLED;
        }
    }
    let report = layout.assess_metadata_encryption(&[&TestExtParser]);
    assert_eq!(report.keys, MetadataKeys::Found);
    assert_eq!(report.metadata_partition.as_deref(), Some("MetaData_A"));
    assert_eq!(report.userdata.len(), 3);
    assert_eq!(report.userdata[0].state, UserdataState::MetadataEncrypted);
    for finding in &report.userdata[1..] {
        assert_eq!(
            finding.state,
            UserdataState::Unknown(UnknownReason::MetadataSlotMismatch)
        );
    }

    let layout = analyze(Arc::new(gpt_img(&[
        part("userdata", populated_userdata()),
        part("metadata_a", ext.clone()),
        part("metadata_b", ext.clone()),
    ])))
    .unwrap();
    let report = layout.assess_metadata_encryption(&[&TestExtParser]);
    assert_eq!(report.keys, MetadataKeys::AmbiguousPartition);
    assert_eq!(
        report.userdata[0].state,
        UserdataState::Unknown(UnknownReason::NoCorroboratingKeys)
    );

    assert_eq!(
        classify_userdata(&ext, &[&TestExtParser], MetadataKeys::Found),
        UserdataState::Plaintext("ext4")
    );
}

#[test]
fn metadata_encryption_detect_skips_oversize_or_unpaired_metadata_before_reading() {
    struct NoProbe(u64);
    impl ByteSource for NoProbe {
        fn len(&self) -> u64 {
            self.0
        }
        fn read_at(&self, _: u64, _: &mut [u8]) -> io::Result<usize> {
            panic!("metadata must not be probed")
        }
    }
    for (metadata_name, size, expected_keys, expected_reason) in [
        (
            "metadata",
            128 * 1024 * 1024 + 1,
            MetadataKeys::PartitionTooLarge,
            UnknownReason::NoCorroboratingKeys,
        ),
        (
            "Metadata_B",
            16 * 1024,
            MetadataKeys::NotExamined,
            UnknownReason::MetadataSlotMismatch,
        ),
    ] {
        let mut layout = analyze(Arc::new(gpt_img(&[
            GptPart {
                name: "userdata_a",
                type_guid: test_guid(1),
                data: populated_userdata(),
            },
            GptPart {
                name: metadata_name,
                type_guid: test_guid(2),
                data: vec![0; 512],
            },
        ])))
        .unwrap();
        layout.partitions[1].source = Arc::new(NoProbe(size));
        let report = layout.assess_metadata_encryption(&[&TestExtParser]);
        assert_eq!(report.keys, expected_keys);
        assert_eq!(
            report.userdata[0].state,
            UserdataState::Unknown(expected_reason)
        );
    }
}

#[test]
fn metadata_encryption_detect_only_deleted_keys_and_unreadable_userdata_stay_unknown() {
    let mut entries = key_dirs();
    entries.extend(KEY_PATHS.map(|path| {
        let mut file = entry(path, EntryKind::File);
        file.status = FsEntryStatus::Deleted {
            recovery: RecoveryState::Intact,
        };
        Ok(file)
    }));
    let keys = discover_metadata_keys(&TestFs(entries));
    assert_eq!(keys, MetadataKeys::InsufficientArtifacts);
    assert!(keys.paths().is_empty());
    assert_eq!(
        classify_userdata(&populated_userdata(), &[], keys),
        UserdataState::Unknown(UnknownReason::NoCorroboratingKeys)
    );

    struct UnreadableAt {
        fail_at: u64,
        data: Vec<u8>,
    }
    impl ByteSource for UnreadableAt {
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            if offset == self.fail_at {
                return Err(io::Error::other("unreadable"));
            }
            self.data.read_at(offset, buf)
        }
    }
    let data = populated_userdata();
    for fail_at in [0, data.len() as u64 - 1] {
        let userdata = UnreadableAt {
            fail_at,
            data: data.clone(),
        };
        assert_eq!(
            classify_userdata(&userdata, &[], MetadataKeys::Found),
            UserdataState::Unknown(UnknownReason::IncompleteUserdataProbe)
        );
    }
}

#[test]
fn metadata_encryption_detect_state_reports_explain_the_evidence() {
    let cases = [
        (
            UserdataState::Plaintext("ext4"),
            "Plaintext",
            "does not rule out file-based encryption",
        ),
        (
            UserdataState::MetadataEncrypted,
            "MetadataEncrypted",
            "not cryptographic proof",
        ),
        (
            UserdataState::Unknown(UnknownReason::IncompleteUserdataProbe),
            "Unknown",
            "incomplete",
        ),
        (
            UserdataState::Unknown(UnknownReason::BlankUserdata),
            "Unknown",
            "blank",
        ),
        (
            UserdataState::Unknown(UnknownReason::UnvalidatedSuperblock),
            "Unknown",
            "unvalidated",
        ),
        (
            UserdataState::Unknown(UnknownReason::NoCorroboratingKeys),
            "Unknown",
            "no corroborating metadata keys",
        ),
        (
            UserdataState::Unknown(UnknownReason::MetadataSlotMismatch),
            "Unknown",
            "does not match userdata",
        ),
    ];
    for (state, label, detail) in cases {
        assert_eq!(state.as_str(), label);
        assert!(state.to_string().contains(detail));
    }
}
