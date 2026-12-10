use sutram_compress::{snappy::decompress, CompError};

// These fixtures were constructed from Google's raw format description and
// independently decoded with `snap` 1.1.1 (`snap::raw::Decoder`). The reference
// crate is not a dependency. See https://github.com/google/snappy/blob/1.2.2/format_description.txt.
const HELLO: &[u8] = b"\x05\x10hello";
// Literal "abc", then COPY_1 (len 8, offset 3), COPY_2 (len 4, offset 1),
// then COPY_4 (len 4, offset 1). All three copies overlap their destination.
const OVERLAP: &[u8] = b"\x13\x08abc\x11\x03\x0e\x01\x00\x0f\x01\x00\x00\x00";

#[test]
fn raw_literal_and_empty_block() {
    assert_eq!(decompress(HELLO, 5).unwrap(), b"hello");
    assert_eq!(decompress(&[0], 0).unwrap(), b"");
}

#[test]
fn all_copy_tags_allow_overlap() {
    assert_eq!(decompress(OVERLAP, 19).unwrap(), b"abcabcabcabbbbbbbbb");
}

#[test]
fn copy_one_and_copy_two_use_high_offset_bits() {
    // Declared length 307, a 300-byte literal, then COPY_1 (offset 300,
    // length 5) and COPY_2 (offset 257, length 2), both with nonzero high bits.
    let prefix: Vec<u8> = (0..300).map(|i| (i % 251) as u8).collect();
    let mut block = vec![0xb3, 0x02, 0xf4, 0x2b, 0x01];
    block.extend_from_slice(&prefix);
    block.extend_from_slice(&[0x25, 0x2c, 0x06, 0x01, 0x01]);
    let mut expected = prefix.clone();
    expected.extend_from_slice(&prefix[..5]);
    expected.extend_from_slice(&prefix[48..50]);
    assert_eq!(decompress(&block, expected.len()).unwrap(), expected);
}

#[test]
fn copy_four_can_reference_more_than_u16_bytes_back() {
    // Declared length 65541, then a 65537-byte literal (three-byte length
    // field) and COPY_4 (offset 65537, length 4).
    let mut expected: Vec<u8> = (0..65537).map(|i| (i % 251) as u8).collect();
    let mut block = vec![0x85, 0x80, 0x04, 0xf8, 0x00, 0x00, 0x01];
    block.extend_from_slice(&expected);
    block.extend_from_slice(&[0x0f, 0x01, 0x00, 0x01, 0x00]);
    expected.extend_from_within(..4);
    assert_eq!(decompress(&block, expected.len()).unwrap(), expected);
}

#[test]
fn literal_lengths_at_inline_boundary_and_all_field_widths() {
    let literal = [b'x'; 61];
    for (len, field) in [
        (60, &[0xec][..]),
        (61, &[0xf0, 60]),
        (61, &[0xf4, 60, 0]),
        (61, &[0xf8, 60, 0, 0]),
        (61, &[0xfc, 60, 0, 0, 0]),
    ] {
        let mut block = vec![len];
        block.extend_from_slice(field);
        block.extend_from_slice(&literal[..usize::from(len)]);
        assert_eq!(decompress(&block, 61).unwrap(), literal[..usize::from(len)]);
    }
}

#[test]
fn output_limit_uses_the_declared_length_before_reading_tags() {
    assert_eq!(
        decompress(HELLO, 4),
        Err(CompError::OutputLimit { limit: 4 })
    );
    assert_eq!(
        decompress(&[5], 0),
        Err(CompError::OutputLimit { limit: 0 })
    );
    let largest = [0xff, 0xff, 0xff, 0xff, 0x0f];
    assert_eq!(
        decompress(&largest, 1024),
        Err(CompError::OutputLimit { limit: 1024 })
    );
    assert!(matches!(
        decompress(&largest, u32::MAX as usize),
        Err(CompError::Truncated { .. })
    ));
}

#[test]
fn validates_varint_width_and_value() {
    // A redundant but in-range five-byte u32 encoding is valid.
    assert_eq!(decompress(&[0x80, 0x80, 0x80, 0x80, 0], 0).unwrap(), b"");
    for block in [
        &[0xff, 0xff, 0xff, 0xff, 0x10][..], // exceeds u32
        &[0x80, 0x80, 0x80, 0x80, 0x80],     // fifth byte cannot continue
        &[0x80, 0x80, 0x80, 0x80, 0x80, 0],  // encoding wider than five bytes
    ] {
        assert!(matches!(
            decompress(block, 0),
            Err(CompError::Corrupt { .. })
        ));
    }
}

#[test]
fn rejects_invalid_copy_distances_for_all_tags() {
    for copy in [
        &[0x01, 0][..],
        &[0x01, 2],
        &[0x02, 0, 0],
        &[0x02, 2, 0],
        &[0x03, 0, 0, 0, 0],
        &[0x03, 0xff, 0xff, 0xff, 0xff],
    ] {
        let mut block = b"\x05\x00x".to_vec();
        block.extend_from_slice(copy);
        assert!(matches!(
            decompress(&block, 5),
            Err(CompError::Corrupt { .. })
        ));
    }
}

#[test]
fn rejects_elements_past_the_declared_output_length() {
    for block in [
        &b"\x01\x04ab"[..],          // inline literal length 2
        b"\x01\xfc\xff\xff\xff\xff", // literal length would be 2^32
        b"\x04\x00x\x01\x01",        // copy length 4 after a one-byte literal
    ] {
        assert!(matches!(
            decompress(block, 1024),
            Err(CompError::Corrupt { .. })
        ));
    }
}

#[test]
fn rejects_trailing_data_including_a_second_block() {
    for block in [&[0, 0][..], b"\x05\x10hello\x00", b"\x05\x10hello\x01\x00x"] {
        assert!(matches!(
            decompress(block, 16),
            Err(CompError::Corrupt { .. })
        ));
    }
}

#[test]
fn rejects_truncation_and_output_shorter_than_declared() {
    for block in [HELLO, OVERLAP, &b"\x03\xfc\x02\x00\x00\x00abc"[..]] {
        for cut in 0..block.len() {
            assert!(
                matches!(
                    decompress(&block[..cut], 1024),
                    Err(CompError::Truncated { .. })
                ),
                "cut {cut} in {block:?}"
            );
        }
    }
    for block in [&[0x80][..], &[0x80, 0x80, 0x80, 0x80], b"\x06\x10hello"] {
        assert!(matches!(
            decompress(block, 1024),
            Err(CompError::Truncated { .. })
        ));
    }
}
