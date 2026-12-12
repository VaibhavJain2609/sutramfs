# BUG-003: seven failures in `sutram-artifacts/tests/forensic.rs`

Tracker: FSS-649. Fixed in commit `71083fe5` (together with BUG-007 / FSS-653).

Paths in this record use the flat layout in effect when it was written.
`sutram-artifacts` is now at `crates/analysis/sutram-artifacts`.

Seven tests in `sutram-artifacts/tests/forensic.rs` failed. Each was triaged as
either a stale test (wrong expectation or fixture) or a product bug (parser
output that contradicts a format definition). No test was deleted or
`#[ignore]`d; all 38 tests in the file remain.

## Triage

| Test | Root cause | Resolution | Reference |
|---|---|---|---|
| `cursor_reads_and_errors` | After `u8()` consumes `01`, `u16()` reads `02 03`, not `03 04`. The test also tried to read an eight-byte value after using four bytes of that cursor. | Test fixed. Expect `0x0302` and the next byte `04`; use a fresh cursor for `be_u64()`. | Rust [`u16::from_le_bytes`](https://doc.rust-lang.org/std/primitive.u16.html#method.from_le_bytes) and [`u64::from_be_bytes`](https://doc.rust-lang.org/std/primitive.u64.html#method.from_be_bytes); no artifact-format rule applies. |
| `hive_subkey_list_variants` | L1 is reachable under P1's `lh` list and L2 under an `ri` → `li` chain. The fixture has five reachable keys, not four. | Test fixed. Expect R, P1, P2, L1 and L2. | libregf [Windows NT Registry File (REGF) format][libregf], "Sub key list" (`li`, `lf`, `lh`, `ri`), particularly "Hash leaf" and "Index root" in the [REGF format specification][regf]. |
| `hive_big_data_db` | The fixture used a short first segment (`0x3000` bytes). The reader also copied cell alignment padding as if it were payload. | Test fixed and product fixed. The builder uses a full first segment (`0x3FD8` = 16,344 bytes) and a final remainder; the reader caps each segment at 16,344 payload bytes. | libregf [REGF format][libregf], "Hive bin cell", "Data block key" and "Data block data segment > 16344 bytes"; [REGF format specification][regf], "Big data" (all but the last segment are full-size). |
| `irec_edge_cases` | A 27-byte v1 `$I` record was used to test a truncated v2 header. V1's path starts at byte 24, and the parser tolerates a partial v1 path; v2 still needs the four-byte path length at that offset. | Test fixed. Truncate a v2 fixture at 27 bytes to exercise the incomplete length field. | [Recycle Bin `$I` format notes][recycle], "Version 1" and "Version 2": v1 path at `0x18`; v2 count at `0x18` and path at `0x1C`. No normative Microsoft specification confirmed; short-v1 acceptance is parser policy, not a format rule. |
| `slice_and_string_helpers` | `guid_v1_mac_time` checked the version nibble but not the variant. `[0x11; 16]` encodes version 1 with the NCS variant, so its bytes should not be interpreted as an RFC 4122 timestamp or node address. | Product fixed. Require `b[8] & 0xC0 == 0x80`; added `guid_v1_rejects_non_rfc4122_variant`. | [RFC 4122 §4.1.1][variant] (variant `10x`), [§4.1.3][version] (version `0001`, time-based). |
| `plist_from_reader_and_more_scalars` | The root array's first reference was its own object index (0); the final scalar was never referenced. The UTF-8 fixture also encoded `é` as the invalid standalone byte `E9`. | Test fixed. Reference objects 1 through 9 and encode `é` as `C3 A9` with a two-byte string length. | Apple's [`CFBinaryPList.c`][bplist], "OBJECT FORMATS" (array object references and the `0111` UTF-8 marker, documented there as v1+); [RFC 3629 §3][utf8] (two-byte encoding of U+00E9). |
| `lnk_linkinfo_extended_header` | `utf16_str` only trimmed trailing NULs. The extended-header fixture places other fields after the Unicode base path, so decoding through the enclosing structure included data after the path's terminator. | Product fixed under BUG-007. `utf16_str` stops at the first U+0000; the original test is unchanged. | [MS-SHLLINK §2.3, LinkInfo][lnk], `LocalBasePathUnicode` and `CommonPathSuffixUnicode` are NUL-terminated; [§2.3.1, VolumeID][volume] specifies the same for the Unicode volume label. |

[libregf]: https://github.com/libyal/libregf/blob/main/documentation/Windows%20NT%20Registry%20File%20%28REGF%29%20format.asciidoc
[regf]: https://github.com/msuhanov/regf/blob/master/Windows%20registry%20file%20format%20specification.md
[recycle]: https://github.com/danielmarschall/recyclebinunit/blob/master/FORMAT.md
[variant]: https://www.rfc-editor.org/rfc/rfc4122#section-4.1.1
[version]: https://www.rfc-editor.org/rfc/rfc4122#section-4.1.3
[bplist]: https://github.com/apple-oss-distributions/CF/blob/main/CFBinaryPList.c
[utf8]: https://www.rfc-editor.org/rfc/rfc3629#section-3
[lnk]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/6813269d-0cc8-4be2-933f-e96e8e3412dc
[volume]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/b7b3eea7-dbff-4275-bd58-83ba3f12d87a

## Verification

The fix kept all 34 original tests and added four, for 38 total. In
`sutram-artifacts`, run `cargo test --test forensic` or run the standalone
GUID regression with `cargo test guid_v1_rejects_non_rfc4122_variant`.
