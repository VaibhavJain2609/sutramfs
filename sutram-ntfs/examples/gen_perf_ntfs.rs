//! Synthetic *large* NTFS image generator for performance work (no NTFS
//! formatter exists on macOS). Streams to disk, so 1M-file volumes need
//! no big in-memory image.
//!
//! usage: gen_perf_ntfs <out.img> <nfiles> <ndeleted> [seed]
//!
//! Layout: boot @0, $MFT @LCN 4 (1 KiB records), $Bitmap, then file data.
//! ~97% of files are resident (<= 600 B), ~2.5% non-resident 1-8 KiB,
//! ~0.5% non-resident 8-32 KiB (kept small: the host disk is the constraint). Directories form a tree up to depth 14.
//! `ndeleted` files get their in-use flag cleared (deleted records whose
//! clusters are free in $Bitmap). Up to 1,000,000 files are allowed (the
//! retained benchmark workload). Images over 2 GiB are rejected before writing.
#[path = "../tests/common/mod.rs"]
#[allow(dead_code)]
mod common;
use common::*;
use std::fs::File;
use std::io::{BufWriter, Seek, SeekFrom, Write};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Same as `common::file_record` but returns the 1 KiB record.
fn rec_blob(rec_no: u32, flags: u16, links: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut rec = vec![0u8; REC_SIZE];
    rec[0..4].copy_from_slice(b"FILE");
    w16(&mut rec, 4, 0x30);
    w16(&mut rec, 6, 3);
    w64(&mut rec, 8, 0x1111_2222_3333_4444);
    w16(&mut rec, 16, 1);
    w16(&mut rec, 18, links);
    w16(&mut rec, 20, 0x38);
    w16(&mut rec, 22, flags);
    w32(&mut rec, 40, 4);
    w32(&mut rec, 44, rec_no);
    let mut off = 0x38usize;
    for a in attrs {
        rec[off..off + a.len()].copy_from_slice(a);
        off += a.len();
    }
    w32(&mut rec, off, 0xFFFF_FFFF);
    off += 8;
    w32(&mut rec, 24, off as u32);
    w32(&mut rec, 28, REC_SIZE as u32);
    let usa_seq = 0x5A00u16.wrapping_add(rec_no as u16);
    let tail0 = u16::from_le_bytes([rec[510], rec[511]]);
    let tail1 = u16::from_le_bytes([rec[1022], rec[1023]]);
    w16(&mut rec, 0x30, usa_seq);
    w16(&mut rec, 0x32, tail0);
    w16(&mut rec, 0x34, tail1);
    w16(&mut rec, 510, usa_seq);
    w16(&mut rec, 1022, usa_seq);
    rec
}

fn r#ref(rec: u64) -> u64 {
    rec | (1u64 << 48)
}

struct Spec {
    dir: u32, // dir index into dirs
    size: u32,
    deleted: bool,
}

// The retained million-file workload needs ~1.23 GiB. Bound both the
// in-memory file specifications and the calculated on-disk geometry.
const MAX_FILES: usize = 1_000_000;
const MAX_IMAGE_BYTES: u64 = 2 * (1 << 30);

fn invalid(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
}

fn parameters(args: &[String]) -> std::io::Result<(&str, usize, usize, u64)> {
    let [output, files, deleted, seed @ ..] = args else {
        return Err(invalid(
            "usage: gen_perf_ntfs <out.img> <nfiles> <ndeleted> [seed]",
        ));
    };
    let files = files
        .parse::<usize>()
        .map_err(|_| invalid("invalid file count"))?;
    if files > MAX_FILES {
        return Err(invalid("file count must not exceed 1,000,000"));
    }
    let deleted = deleted
        .parse::<usize>()
        .map_err(|_| invalid("invalid deletion count"))?;
    if deleted > files {
        return Err(invalid("deletion count must not exceed file count"));
    }
    let seed = match seed {
        [] => 0x1234_5678_9ABC_DEF1,
        [seed] => seed.parse::<u64>().map_err(|_| invalid("invalid seed"))?,
        _ => return Err(invalid("expected at most one seed")),
    };
    if seed == 0 {
        return Err(invalid("seed must be nonzero"));
    }
    Ok((output, files, deleted, seed))
}

struct Geometry {
    nrec: u64,
    mft_bytes: u64,
    mft_clusters: u64,
    bitmap_lcn: u64,
    bitmap_bytes: u64,
    bitmap_clusters: u64,
    bitmap_alloc_bytes: usize,
    data_lcn0: u64,
    total_clusters: u64,
    total_sectors: u64,
    image_bytes: u64,
}

fn geometry(first_file_rec: u64, nfiles: u64, data_clusters: u64) -> std::io::Result<Geometry> {
    let overflow = || invalid("NTFS fixture geometry overflow");
    let nrec = first_file_rec.checked_add(nfiles).ok_or_else(overflow)?;
    // After this check every actual record number fits the on-disk u32 field.
    u32::try_from(nrec.saturating_sub(1)).map_err(|_| overflow())?;
    let mft_bytes = nrec.checked_mul(REC_SIZE as u64).ok_or_else(overflow)?;
    let mft_clusters = mft_bytes.div_ceil(CSZ as u64);
    let bitmap_lcn = 4 + mft_clusters;
    const BITMAP_RESERVE: u64 = 64; // Preserve the retained image's bitmap sizing.
    const TAIL_CLUSTERS: u64 = 16;
    let bitmap_bytes = bitmap_lcn
        .checked_add(data_clusters)
        .and_then(|n| n.checked_add(BITMAP_RESERVE + TAIL_CLUSTERS))
        .ok_or_else(overflow)?
        .div_ceil(8);
    let bitmap_clusters = bitmap_bytes.div_ceil(CSZ as u64);
    let data_lcn0 = bitmap_lcn
        .checked_add(bitmap_clusters)
        .ok_or_else(overflow)?;
    let total_clusters = data_lcn0
        .checked_add(data_clusters)
        .and_then(|n| n.checked_add(TAIL_CLUSTERS))
        .ok_or_else(overflow)?;
    let image_bytes = total_clusters
        .checked_mul(CSZ as u64)
        .ok_or_else(overflow)?;
    if image_bytes > MAX_IMAGE_BYTES {
        return Err(invalid("NTFS fixture image must not exceed 2 GiB"));
    }
    let bitmap_alloc_bytes = bitmap_clusters
        .checked_mul(CSZ as u64)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(overflow)?;
    let total_sectors = total_clusters
        .checked_mul(SPC as u64)
        .ok_or_else(overflow)?;
    Ok(Geometry {
        nrec,
        mft_bytes,
        mft_clusters,
        bitmap_lcn,
        bitmap_bytes,
        bitmap_clusters,
        bitmap_alloc_bytes,
        data_lcn0,
        total_clusters,
        total_sectors,
        image_bytes,
    })
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (out, nfiles, ndel, seed) = parameters(&args)?;
    let mut rng = Rng(seed);

    // ---- directory tree: dir i has parent dirs[p] (0 = root) -------------
    let ndirs = (nfiles / 50).max(10);
    let mut dparent: Vec<usize> = vec![0]; // index 0 = root (rec 5)
    let mut ddepth: Vec<u8> = vec![0];
    for _ in 0..ndirs {
        let p = if rng.below(10) < 6 {
            let lo = dparent.len().saturating_sub(200);
            lo + rng.below((dparent.len() - lo) as u64) as usize
        } else {
            rng.below(dparent.len() as u64) as usize
        };
        let p = if ddepth[p] >= 13 { 0 } else { p };
        dparent.push(p);
        ddepth.push(ddepth[p] + 1);
    }
    let dir_rec = |d: usize| -> u64 {
        if d == 0 {
            5
        } else {
            16 + (d as u64 - 1)
        }
    };
    let first_file_rec = 16 + ndirs as u64;

    // ---- file specs ------------------------------------------------------
    let mut specs: Vec<Spec> = Vec::with_capacity(nfiles);
    for _ in 0..nfiles {
        let r = rng.below(1000);
        let size = if r < 970 {
            1 + rng.below(600)
        } else if r < 995 {
            1000 + rng.below(7000)
        } else {
            8000 + rng.below(24000)
        } as u32;
        specs.push(Spec {
            dir: rng.below(ndirs as u64 + 1) as u32,
            size,
            deleted: false,
        });
    }
    let mut left = ndel;
    while left > 0 {
        let i = rng.below(nfiles as u64) as usize;
        if !specs[i].deleted {
            specs[i].deleted = true;
            left -= 1;
        }
    }

    // ---- geometry --------------------------------------------------------
    // A file contributes at most eight clusters, and there are at most MAX_FILES.
    let data_clusters = specs
        .iter()
        .filter(|spec| spec.size > 600)
        .map(|spec| u64::from(spec.size).div_ceil(CSZ as u64))
        .sum();
    let Geometry {
        nrec,
        mft_bytes,
        mft_clusters,
        bitmap_lcn,
        bitmap_bytes,
        bitmap_clusters,
        bitmap_alloc_bytes,
        data_lcn0,
        total_clusters,
        total_sectors,
        image_bytes,
    } = geometry(first_file_rec, nfiles as u64, data_clusters)?;

    let f = File::create_new(out)?;
    f.set_len(image_bytes)?;
    let mut w = BufWriter::with_capacity(1 << 20, f);

    // boot sector
    let mut boot = vec![0u8; 512];
    boot[0] = 0xEB;
    boot[1] = 0x52;
    boot[2] = 0x90;
    boot[3..11].copy_from_slice(b"NTFS    ");
    w16(&mut boot, 11, BPS as u16);
    boot[13] = SPC as u8;
    boot[21] = 0xF8;
    w64(&mut boot, 40, total_sectors);
    w64(&mut boot, 48, 4);
    w64(&mut boot, 56, 8);
    boot[64] = 0xF6;
    boot[68] = 0xF4;
    w64(&mut boot, 72, 0xA1B2_C3D4_E5F6_0718);
    boot[510] = 0x55;
    boot[511] = 0xAA;
    w.write_all(&boot)?;

    let t = ft(1_705_314_620);
    let mft_off = 4 * CSZ as u64;
    let mut attrdef: Vec<u8> = Vec::new();
    // metafile records 0..16
    let names = [
        "$MFT", "$MFTMirr", "$LogFile", "$Volume", "$AttrDef", ".", "$Bitmap", "$Boot", "$BadClus",
        "$Secure", "$UpCase", "$Extend",
    ];
    for n in 0..16u32 {
        let name = names.get(n as usize).copied();
        let rec = match n {
            0 => rec_blob(
                0,
                FLG_INUSE,
                1,
                &[
                    attr_resident(T_SI, "", &si_body(t, t, t, t, 0x06), 0),
                    attr_resident(T_FN, "", &fn_body(r#ref(5), "$MFT", 1, 0x06, 0, [t; 4]), 1),
                    attr_nonresident(
                        T_DATA,
                        "",
                        &[(mft_clusters, Some(4))],
                        0,
                        mft_clusters * CSZ as u64,
                        mft_bytes,
                        mft_bytes,
                        0,
                        0,
                        2,
                    ),
                ],
            ),
            3 => {
                let mut vinfo = vec![0u8; 12];
                vinfo[8] = 3; // major
                vinfo[9] = 1; // minor
                rec_blob(
                    3,
                    FLG_INUSE,
                    1,
                    &[
                        attr_resident(T_SI, "", &si_body(t, t, t, t, 0x06), 0),
                        attr_resident(
                            T_FN,
                            "",
                            &fn_body(r#ref(5), "$Volume", 1, 0x06, 0, [t; 4]),
                            1,
                        ),
                        attr_resident(
                            T_VNAME,
                            "",
                            &"PERF"
                                .encode_utf16()
                                .flat_map(|u| u.to_le_bytes())
                                .collect::<Vec<u8>>(),
                            2,
                        ),
                        attr_resident(T_VINFO, "", &vinfo, 3),
                    ],
                )
            }
            4 => {
                // $AttrDef: one 160-byte entry per attribute type, terminated by zeros.
                let mut ad = Vec::new();
                for (nm, ty) in [
                    ("$STANDARD_INFORMATION", 0x10u32),
                    ("$ATTRIBUTE_LIST", 0x20),
                    ("$FILE_NAME", 0x30),
                    ("$OBJECT_ID", 0x40),
                    ("$VOLUME_NAME", 0x60),
                    ("$VOLUME_INFORMATION", 0x70),
                    ("$DATA", 0x80),
                    ("$INDEX_ROOT", 0x90),
                    ("$INDEX_ALLOCATION", 0xA0),
                    ("$BITMAP", 0xB0),
                    ("$REPARSE_POINT", 0xC0),
                    ("$EA_INFORMATION", 0xD0),
                    ("$EA", 0xE0),
                ] {
                    let mut e = vec![0u8; 160];
                    for (i, u) in nm.encode_utf16().enumerate() {
                        e[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
                    }
                    w32(&mut e, 128, ty);
                    w64(&mut e, 144, 0);
                    w64(&mut e, 152, u64::MAX);
                    ad.extend_from_slice(&e);
                }
                ad.extend_from_slice(&[0u8; 160]);
                attrdef = ad.clone();
                rec_blob(
                    4,
                    FLG_INUSE,
                    1,
                    &[
                        attr_resident(T_SI, "", &si_body(t, t, t, t, 0x06), 0),
                        attr_resident(
                            T_FN,
                            "",
                            &fn_body(r#ref(5), "$AttrDef", 1, 0x06, 0, [t; 4]),
                            1,
                        ),
                        attr_nonresident(
                            T_DATA,
                            "",
                            &[(1, Some(2))],
                            0,
                            4096,
                            ad.len() as u64,
                            ad.len() as u64,
                            0,
                            0,
                            2,
                        ),
                    ],
                )
            }
            5 => rec_blob(
                5,
                FLG_INUSE | FLG_DIR,
                1,
                &[
                    attr_resident(T_SI, "", &si_body(t, t, t, t, 0x06), 0),
                    attr_resident(
                        T_FN,
                        "",
                        &fn_body(r#ref(5), ".", 1, 0x10000006, 0, [t; 4]),
                        1,
                    ),
                    attr_resident(T_IROOT, "$I30", &index_root_body(&[indx_end()], &[]), 2),
                ],
            ),
            6 => rec_blob(
                6,
                FLG_INUSE,
                1,
                &[
                    attr_resident(T_SI, "", &si_body(t, t, t, t, 0x06), 0),
                    attr_resident(
                        T_FN,
                        "",
                        &fn_body(r#ref(5), "$Bitmap", 1, 0x06, bitmap_bytes, [t; 4]),
                        1,
                    ),
                    attr_nonresident(
                        T_DATA,
                        "",
                        &[(bitmap_clusters, Some(bitmap_lcn))],
                        0,
                        bitmap_clusters * CSZ as u64,
                        bitmap_bytes,
                        bitmap_bytes,
                        0,
                        0,
                        2,
                    ),
                ],
            ),
            _ => match name {
                Some(nm) => rec_blob(
                    n,
                    FLG_INUSE,
                    1,
                    &[
                        attr_resident(T_SI, "", &si_body(t, t, t, t, 0x06), 0),
                        attr_resident(T_FN, "", &fn_body(r#ref(5), nm, 1, 0x06, 0, [t; 4]), 1),
                        attr_resident(T_DATA, "", b"", 2),
                    ],
                ),
                None => rec_blob(
                    n,
                    0,
                    0,
                    &[attr_resident(T_SI, "", &si_body(t, t, t, t, 0x06), 0)],
                ),
            },
        };
        w.seek(SeekFrom::Start(mft_off + n as u64 * REC_SIZE as u64))?;
        w.write_all(&rec)?;
    }
    // directories; dparent[0] denotes the root, already written above.
    for (d, &parent) in dparent.iter().enumerate().skip(1) {
        let rn = dir_rec(d) as u32;
        let rec = rec_blob(
            rn,
            FLG_INUSE | FLG_DIR,
            1,
            &[
                attr_resident(T_SI, "", &si_body(t, t, t, t, 0x10), 0),
                attr_resident(
                    T_FN,
                    "",
                    &fn_body(
                        r#ref(dir_rec(parent)),
                        &format!("d{:05}", d),
                        1,
                        0x10000000,
                        0,
                        [t; 4],
                    ),
                    1,
                ),
                attr_resident(T_IROOT, "$I30", &index_root_body(&[indx_end()], &[]), 2),
            ],
        );
        w.seek(SeekFrom::Start(mft_off + rn as u64 * REC_SIZE as u64))?;
        w.write_all(&rec)?;
    }

    // files
    let mut bm = vec![0u8; bitmap_alloc_bytes];
    let mark = |bm: &mut Vec<u8>, c: u64| bm[(c / 8) as usize] |= 1 << (c % 8);
    for c in 0..data_lcn0 {
        mark(&mut bm, c);
    }
    let mut next_lcn = data_lcn0;
    // content pool
    let mut pool = vec![0u8; 1 << 20];
    let mut pr = Rng(0xDEAD_BEEF_CAFE_F00D);
    for (i, b) in pool.iter_mut().enumerate() {
        *b = if i % 2 == 0 {
            b'a' + (pr.below(26) as u8)
        } else {
            pr.next() as u8
        };
    }
    w.seek(SeekFrom::Start(mft_off + first_file_rec * REC_SIZE as u64))?;
    let mut data_writes: Vec<(u64, u32, usize)> = Vec::new(); // (lcn, size, pool_off) written afterwards
    for (i, s) in specs.iter().enumerate() {
        let rn = (first_file_rec + i as u64) as u32;
        let ext = ["txt", "log", "dat", "bin", "db", "xml"][i % 6];
        let name = format!("f{:07}.{}", i, ext);
        let parent = dir_rec(s.dir as usize);
        let size = s.size as u64;
        let mut attrs = vec![
            attr_resident(T_SI, "", &si_body(t, t, t, t, 0x20), 0),
            attr_resident(
                T_FN,
                "",
                &fn_body(r#ref(parent), &name, 1, 0x20, size, [t; 4]),
                1,
            ),
        ];
        let off = (rng.below((pool.len() - 40000) as u64)) as usize;
        if s.size <= 600 {
            attrs.push(attr_resident(
                T_DATA,
                "",
                &pool[off..off + s.size as usize],
                2,
            ));
        } else {
            let cl = size.div_ceil(CSZ as u64);
            attrs.push(attr_nonresident(
                T_DATA,
                "",
                &[(cl, Some(next_lcn))],
                0,
                cl * CSZ as u64,
                size,
                size,
                0,
                0,
                2,
            ));
            if !s.deleted {
                for c in next_lcn..next_lcn + cl {
                    mark(&mut bm, c);
                }
            }
            data_writes.push((next_lcn, s.size, off));
            next_lcn += cl;
        }
        let rec = rec_blob(rn, if s.deleted { 0 } else { FLG_INUSE }, 1, &attrs);
        w.write_all(&rec)?;
    }
    for (lcn, size, off) in data_writes {
        w.seek(SeekFrom::Start(lcn * CSZ as u64))?;
        w.write_all(&pool[off..off + size as usize])?;
    }
    w.seek(SeekFrom::Start(2 * CSZ as u64))?;
    w.write_all(&attrdef)?;
    w.seek(SeekFrom::Start(bitmap_lcn * CSZ as u64))?;
    w.write_all(&bm)?;
    w.flush()?;
    eprintln!(
        "ntfs: {} records, mft {} clusters, total {} clusters ({} MiB)",
        nrec,
        mft_clusters,
        total_clusters,
        (total_clusters * CSZ as u64) >> 20
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{geometry, parameters, CSZ, MAX_FILES, MAX_IMAGE_BYTES};

    fn parse(args: &[&str]) -> std::io::Result<(usize, usize, u64)> {
        let args: Vec<_> = args.iter().map(|value| (*value).to_owned()).collect();
        parameters(&args).map(|(_, files, deleted, seed)| (files, deleted, seed))
    }

    #[test]
    fn invalid_deletion_counts_and_seeds_fail_before_generation() {
        for args in [
            ["not-written.img", "1", "2", "1"],
            ["not-written.img", "2", "1", "0"],
            ["not-written.img", "0", "1", "1"],
            ["not-written.img", "1", "0", "bad-seed"],
        ] {
            let error = parse(&args).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn file_limit_keeps_retained_recipe_and_rejects_larger_counts() {
        let (files, deleted, _) = parse(&["not-written.img", "1000000", "100000"]).unwrap();
        assert_eq!((files, deleted), (MAX_FILES, 100_000));
        for count in ["1000001", "18446744073709551615"] {
            assert_eq!(
                parse(&["not-written.img", count, "0"]).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput,
            );
        }
    }

    #[test]
    fn geometry_preserves_retained_size_and_rejects_overflow_or_oversize() {
        let files = MAX_FILES as u64;
        let first_file_rec = 16 + files / 50;
        // Cluster count from the retained recipe's documented image layout.
        let retained = geometry(first_file_rec, files, 67_196).unwrap();
        assert_eq!(retained.image_bytes, 1_319_854_080);
        assert!(retained.bitmap_bytes * 8 >= retained.total_clusters);
        assert_eq!(retained.total_clusters * CSZ as u64, retained.image_bytes);
        assert_eq!(
            geometry(first_file_rec, files, 269_247)
                .unwrap()
                .image_bytes,
            MAX_IMAGE_BYTES
        );
        for (first, count, data) in [
            (first_file_rec, files, 269_248),
            (first_file_rec, files, u64::MAX),
            (u64::MAX, 1, 0),
            (u64::from(u32::MAX) + 2, 0, 0),
        ] {
            assert!(geometry(first, count, data).is_err());
        }
    }

    #[test]
    fn accepts_default_seed_and_deletions_equal_to_file_count() {
        assert_eq!(
            parse(&["not-written.img", "2", "2"]).unwrap(),
            (2, 2, 0x1234_5678_9ABC_DEF1)
        );
        assert_eq!(
            parse(&["not-written.img", "0", "0", "1"]).unwrap(),
            (0, 0, 1)
        );
    }
}
