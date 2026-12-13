# Classic AFF disk-image compatibility (FSS-1075)

**Decision: defer a native classic-AFF reader.** Support classic AFF through
a verified conversion to raw (`affconvert -r` + `affverify`). Revisit when
there is real demand (see [Revisit triggers](#revisit-triggers)).

The evidence below is reproducible with `validation/differential/aff_check.py`. A
verified conversion is not native AFF support.

## Scope: classic AFF is not AFF4

The Sleuth Kit lists "AFF" among its image formats. That means **classic AFF**
(AFFLIB v3, formats `aff`, `afd`, `afm`), read through AFFLIB when TSK is built
with it. Classic AFF is a different format from AFF4:

| Format | What it is | SUTRAM-FS status |
|---|---|---|
| Classic AFF (`.aff`) | AFFLIB v3 single file: named segments, zlib or LZMA pages, optional AES encryption and signed segments | Not read. Rejected by `open_image` with this conversion hint (FSS-1074) |
| AFD (`*.afd/`) | Directory of `file_NNN.aff` segment files | Not read. Rejected by `open_image` (FSS-1074) |
| AFM (`.afm` + raw) | Raw image plus an AFF metadata sidecar | Not tested. A single-file raw part should open through the plain raw path; the `.afm` sidecar metadata is not read |
| AFF4 disk image streams | ZIP + RDF ImageStream/Map volumes | Not read: FSS-206, FSS-207, FSS-303 |
| AFF4-L | Logical evidence files in a ZIP | `sutram-aff4` crate, not wired into disk-image intake |

Nothing here implements AFF4. AFF4 work stays on the tickets above.

## Is native intake needed?

Nothing in the repository or Jira shows how often classic AFF appears in
casework. There is no customer request, no interview note (FSS-779) and no
competitor-matrix entry yet (FSS-772). What we do know:

- AFF is mostly found in older acquisitions and open-source toolchains
  (AFFLIB, `aimage`, TSK/Autopsy). Commercial imagers default to E01, and
  current AFF work has moved to AFF4.
- AFFLIB v3 is still maintained (3.7.22 is installed here) and is
  in Homebrew and the major Linux distributions. Examiners who hold AFF
  evidence can convert it with a tool that is maintained.
- For the tested FAT32 fixture, conversion reproduced the original image
  bytes by SHA-256, the stored hashes verified, and SUTRAM-FS produced the
  same listing as for the original raw image (results below). These results
  do not establish losslessness for every AFF image.

A native reader would mean writing a segment parser for both page codecs,
encryption and signature handling, and a bad-sector map. Conversion already
covers the main use case, so that effort doesn't pay off now.

## Verified conversion workflow

Run with `python3 -I validation/differential/aff_check.py validation/differential/images/fat32.dd
--sutramfs <built-sutramfs>` using a CLI build that includes FSS-1074:

- **Tools:** AFFLIB 3.7.22 (`affconvert`, `affcat`, `affinfo`, `affverify`,
  `affsegment`) and The Sleuth Kit 4.15.0 with AFF support, both from Homebrew
  on macOS (arm64).
- **Fixture:** `fat32.dd`, the differential FAT32 image (40 MiB). SHA-256:
  `4897ee5289a736f1999f391cfa1c9e7cc81154712713e1c82abb507883060ecc`.
  The script generates the AFF variants from it, so no AFF files need to be
  published.

| Variant | `affconvert -r` SHA-256 = source | `affcat` SHA-256 = source | Stored MD5 and SHA-1 both `VERIFIES` (`affverify`) | TSK `fls` on AFF = on raw | SUTRAM-FS listing of converted raw = source | SUTRAM-FS on the AFF itself |
|---|---|---|---|---|---|---|
| AFF, zlib | yes | yes | yes | yes | yes (23 entries) | rejected: "classic AFF … not supported yet" |
| AFF, LZMA (`-L`) | yes | yes | yes | yes | yes (23 entries) | rejected |
| AFD directory | yes | yes | yes | yes | yes (23 entries) | rejected: "AFD directory …" |

### Finding: `affcat` shifts offsets when a page is missing

The script also deletes one data-bearing 64 KiB page (page 5, bytes
327,680–393,215) from a copy of the AFF with `affsegment`, confirms with
`affinfo -a` that the `page5` segment is gone, then converts it again:

| Converter | Output size | Effect |
|---|---|---|
| `affcat` | 41,877,504 bytes (64 KiB short) | Drops the missing page, so every byte after it moves 64 KiB earlier. Partitions, filesystems and recovered files after that point would be read at the wrong offsets. Exits 0 and prints no warning (checked manually: stderr is empty with and without `-q`) |
| `affconvert -r` | 41,943,040 bytes (correct) | Zero-fills the missing page in place (the script checks every byte of the page is zero and no sector outside it differs). 1 sector of that page held data in the source |
| `affverify` | — | Reports both the calculated MD5 and SHA-1 as `INVALID`, so the damage is visible. It still exits 0 |

The [procedure](#procedure) therefore uses `affconvert -r`, never `affcat`, and
requires a hash check. FSS-1074's rejection message says the same.

## Metadata to keep separately

Raw output contains image data, not the AFF metadata below. The fixture
results do not guarantee preservation of image data for damaged or untested
inputs. Before converting, keep the following as case records:

- **Stored hashes** (`md5`, `sha1`, `sha256` segments). These are the
  acquisition tool's claims; `affverify` checks them against the data.
- **Acquisition metadata**: `acquisition_date`, `acquisition_commandline`,
  `creator`, `afflib_version`, `image_gid`, device fields (`device_sn`,
  `device_model`, …) and case/examiner fields when present. `affinfo -a`
  prints all of them.
- **Bad-sector information**: the `badsectors` count and the `badflag`
  pattern. Sectors the imager could not read are stored as the badflag
  pattern. AFFLIB documents that `affcat` writes them as zeros by default
  (`-b` writes the badflag instead); not tested here. Also not tested: what
  `affconvert -r` writes for bad sectors, and how to get a per-sector map. Check both on a real image with bad sectors
  before relying on the converted image near those sectors.
- **Encryption and signatures**: encrypted AFF needs the passphrase
  (`AFFLIB_PASSPHRASE`), and signed segments carry their own verification
  chain. Neither was tested here. Verify signatures on the AFF before
  converting, because the raw output carries no signature.

## Procedure

```sh
affinfo -a evidence.aff > evidence.affinfo.txt      # keep: metadata + stored hashes
affverify evidence.aff > evidence.affverify.txt     # see below: needs two VERIFIES lines
affconvert -r evidence.aff                          # writes evidence.raw (input must end .aff/.raw)
shasum -a 256 evidence.raw > evidence.raw.sha256     # record the derived image's digest
md5 evidence.raw                                    # compare with the stored MD5 in affinfo output
sutramfs detect evidence.raw
```

`affverify` exits 0 even when a hash is `INVALID`, and prints no
`Calculated` lines at all when the AFF has no stored hashes. Accept the
conversion only if the output has both `Calculated SHA1: … VERIFIES` and
`Calculated MD5: … VERIFIES`. Anything else, including no hash lines, means
the image is unverified: record that in the case notes rather than treating
the raw copy as verified.

The SHA-256 command records a digest for the derived raw image; it does not by
itself verify that image against an independently known expected SHA-256. If a
trusted expected digest of the original image data is available, compare it
with the recorded raw digest and record the result. The stored MD5 comparison
above is a separate check against the AFF's stored claim.

For an AFD, run `affconvert -r` on the `.afd` directory. Record the commands,
tool versions and hashes in the case notes.

## Revisit triggers

Open a scoped implementation ticket if any of these happen:

- Customers or interviewees (FSS-779) report receiving classic AFF evidence,
  or a deal needs native AFF intake.
- The competitor matrix (FSS-772) or a public TSK-parity claim needs AFF
  listed as supported, and conversion isn't accepted as support.
- A lab requires opening the original container without creating a derived
  raw copy.

If one does, the ticket should cover: a read-only `sutram-io` source for
single-file AFF and AFD with zlib and LZMA pages; reading missing pages as
zeros at the correct offsets while listing them, as EWF `error_ranges` does;
exposing the stored hashes and acquisition metadata, as `EwfSource` does;
reporting bad sectors; and generated fixtures checked by
`validation/differential/aff_check.py`. Encrypted and signed AFF would come later.
