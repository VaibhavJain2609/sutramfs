use sutram_fs::fscrypt::{Context, KeyId};

#[test]
fn fscrypt_context_decodes_both_disk_versions() {
    let mut v1 = [0; 28];
    v1[..4].copy_from_slice(&[1, 1, 4, 2]);
    v1[4..12].copy_from_slice(&[0xab; 8]);
    v1[12..].copy_from_slice(&[0xcd; 16]);
    let context = Context::decode(&v1).unwrap();
    assert_eq!(
        (
            context.version(),
            context.contents_mode,
            context.filenames_mode,
            context.flags
        ),
        (1, 1, 4, 2)
    );
    assert_eq!(context.key_id, KeyId::Descriptor([0xab; 8]));
    assert_eq!(context.nonce, [0xcd; 16]);

    let mut v2 = [0; 40];
    v2[..4].copy_from_slice(&[2, 1, 4, 0x10]);
    v2[8..24].copy_from_slice(&[0xef; 16]);
    v2[24..].copy_from_slice(&[0x12; 16]);
    let context = Context::decode(&v2).unwrap();
    assert_eq!(
        (
            context.version(),
            context.contents_mode,
            context.filenames_mode,
            context.flags
        ),
        (2, 1, 4, 0x10)
    );
    assert_eq!(context.key_id, KeyId::Identifier([0xef; 16]));
    assert_eq!(context.nonce, [0x12; 16]);
}

#[test]
fn fscrypt_context_rejects_bad_version_size_modes_flags_and_reserved_bytes() {
    let mut v2 = [0; 40];
    v2[..4].copy_from_slice(&[2, 1, 4, 0]);
    assert!(Context::decode(&v2).is_ok());
    for len in 0..40 {
        assert!(
            Context::decode(&v2[..len]).is_err(),
            "accepted length {len}"
        );
    }
    assert!(Context::decode(&[v2.as_slice(), &[0]].concat()).is_err());
    for (offset, bad) in [
        (0, 0),
        (0, 3),
        (1, 4),
        (2, 2),
        (2, 6),
        (3, 0x80),
        (3, 0x18),
        (3, 4),
        (4, 8),
        (5, 1),
        (6, 1),
        (7, 1),
    ] {
        let mut malformed = v2;
        malformed[offset] = bad;
        assert!(
            Context::decode(&malformed).is_err(),
            "accepted {bad} at {offset}"
        );
    }
    let mut v1 = [0; 28];
    v1[..4].copy_from_slice(&[1, 1, 4, 8]);
    assert!(Context::decode(&v1).is_err());
}

#[test]
fn fscrypt_context_recognizes_legacy_and_newer_linux_mode_pairs() {
    for (contents, filenames, flags, v1_ok) in [
        (5, 6, 0, true),
        (9, 9, 4, true),
        (1, 10, 8, false),
        (7, 8, 0, false),
    ] {
        let mut v1 = [0; 28];
        v1[..4].copy_from_slice(&[1, contents, filenames, flags]);
        assert_eq!(Context::decode(&v1).is_ok(), v1_ok);
        let mut v2 = [0; 40];
        v2[..5].copy_from_slice(&[2, contents, filenames, flags, 9]);
        assert_eq!(Context::decode(&v2).unwrap().log2_data_unit_size, 9);
    }
}

#[test]
fn fscrypt_context_key_counts_are_deterministic_and_never_count_uncertainty() {
    use std::collections::HashMap;
    use sutram_fs::fscrypt::{ContextStatus, KeyCounts};

    let mut counts = KeyCounts::new("test", true);
    let mut v1 = [0xee; 28];
    v1[..4].copy_from_slice(&[1, 1, 4, 0]);
    let mut v2 = [0; 40];
    v2[..4].copy_from_slice(&[2, 1, 4, 0]);
    for raw in [
        Some(v2.as_slice()),
        Some(v1.as_slice()),
        Some(v1.as_slice()),
        None,
        Some(&[0]),
    ] {
        let status = ContextStatus::from_xattr(raw);
        counts.observe(status);
        let mut meta = HashMap::new();
        status.add_meta(&mut meta);
        assert_eq!(
            meta.contains_key("fscrypt_key_id"),
            matches!(status, ContextStatus::Valid(_))
        );
    }
    let mut meta = HashMap::new();
    ContextStatus::Unreadable.add_meta(&mut meta);
    assert_eq!(meta["fscrypt_context_status"], "unreadable");
    counts.add_meta(&mut meta);
    assert_eq!(
        meta["fscrypt_key_counts"],
        "eeeeeeeeeeeeeeee:2,00000000000000000000000000000000:1"
    );
    assert_eq!(meta["fscrypt_key_counts_complete"], "false");
    assert_eq!(meta["fscrypt_key_counts_scope"], "test");
}

#[test]
fn fscrypt_context_name_base64_uses_the_standard_alphabet_and_padding() {
    use std::collections::HashMap;
    use sutram_fs::fscrypt::add_encrypted_name;

    for (raw, expected) in [
        (b"".as_slice(), ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foobar", "Zm9vYmFy"),
        (&[0xfb, 0xff], "+/8="),
    ] {
        let mut meta = HashMap::new();
        add_encrypted_name(&mut meta, raw);
        assert_eq!(meta["name_raw_base64"], expected);
    }
}

#[test]
fn fscrypt_context_android_storage_requires_a_known_clear_prefix_and_policy() {
    use std::collections::HashMap;
    use sutram_fs::fscrypt::AndroidPath;

    let label = |path: AndroidPath| {
        let mut meta = HashMap::new();
        path.add_meta(&mut meta);
        meta.remove("fscrypt_android_storage")
    };
    let mut raw = [0; 40];
    raw[..4].copy_from_slice(&[2, 1, 4, 2]);
    let policy = Context::decode(&raw).unwrap();
    let child_context = Context {
        nonce: [3; 16],
        ..policy
    };
    let root = AndroidPath::ROOT;
    let data_root = root.child(b"data", true, true, None);
    for (prefix, container, expected) in [
        (root, b"user_de".as_slice(), "DE"),
        (root, b"user", "CE"),
        (data_root, b"system_ce", "CE"),
    ] {
        let parent = prefix.child(container, true, true, None);
        let user_dir = parent.child(b"10", true, true, Some(policy));
        assert_eq!(label(user_dir).as_deref(), Some(expected));
        assert_eq!(
            label(user_dir.child(b"\x01\xff", false, false, Some(child_context))).as_deref(),
            Some(expected)
        );
        for rejected in [
            parent.child(b"10", true, true, None),
            parent.child(b"10", false, true, Some(policy)),
            parent.child(b"10", true, false, Some(policy)),
            parent.child(b"+10", true, true, Some(policy)),
            parent.child(b"010", true, true, Some(policy)),
            prefix
                .child(container, false, true, None)
                .child(b"10", true, true, Some(policy)),
            root.child(b"other", true, true, None)
                .child(container, true, true, None)
                .child(b"10", true, true, Some(policy)),
            user_dir.child(b"\x01\xff", false, false, None),
            user_dir.child(b"unproven", false, true, None).child(
                b"\x01\xff",
                false,
                false,
                Some(policy),
            ),
            user_dir.child(
                b"\x01\xff",
                false,
                false,
                Some(Context { flags: 1, ..policy }),
            ),
            user_dir.child(
                b"\x01\xff",
                false,
                false,
                Some(Context {
                    key_id: KeyId::Identifier([1; 16]),
                    ..policy
                }),
            ),
            user_dir.child(
                b"\x01\xff",
                false,
                false,
                Some(Context {
                    log2_data_unit_size: 12,
                    ..policy
                }),
            ),
        ] {
            assert_eq!(label(rejected), None);
        }
    }
    for unsupported in [b"data".as_slice(), b"media"] {
        assert_eq!(
            label(
                data_root
                    .child(unsupported, true, true, Some(policy))
                    .child(b"0", true, true, Some(policy))
            ),
            None
        );
    }
}

#[test]
fn fscrypt_context_checks_explicit_data_units_against_block_size() {
    let mut v2 = [0; 40];
    v2[..5].copy_from_slice(&[2, 1, 4, 0, 12]);
    let context = Context::decode(&v2).unwrap();
    assert!(context.fits_block_size(4096));
    assert!(!context.fits_block_size(1024));
    let implicit = Context {
        log2_data_unit_size: 0,
        ..context
    };
    assert!(implicit.fits_block_size(1024));
}

#[test]
fn fscrypt_context_rejects_custom_data_units_with_iv_ino_lblk_32() {
    let mut v2 = [0; 40];
    v2[..5].copy_from_slice(&[2, 1, 4, 0x10, 9]);
    assert!(Context::decode(&v2).is_err());
}
