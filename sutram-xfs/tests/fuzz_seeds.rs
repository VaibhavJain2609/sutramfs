//! Validated synthetic starting images for the `parse_image` fuzz target.

mod common;
#[path = "../../fuzz/fs_seed_support.rs"]
mod fs_seed_support;

#[test]
fn seed_corpus() {
    let seeds = [
        ("local-dir", image("file.txt", b"hello xfs", 128)),
        (
            "long-filename",
            image("a-file-with-a-long-name.txt", b"data", 129),
        ),
        ("unicode-filename", image("記録.txt", b"unicode", 144)),
        ("full-block", image("block.dat", &[0x63; common::BS], 200)),
        ("largest-ag", image("big-ag.txt", b"last geometry", 256)),
    ];
    fs_seed_support::check(&sutram_xfs::XfsParser, &seeds);
}

fn image(name: &str, payload: &[u8], agblocks: u32) -> Vec<u8> {
    use common::{sf_dir, ExtentSpec, Img, InodeSpec, ROOTINO};

    let mut image = Img::with_ag_blocks(agblocks);
    let ino = ROOTINO + 1;
    let dir = sf_dir(ROOTINO, &[(name, ino, 1)]);
    image.write_inode(
        ROOTINO,
        &InodeSpec {
            mode: 0o040755,
            format: 1,
            size: dir.len() as u64,
            inline_data: dir,
            ..Default::default()
        },
    );
    image.write_inode(
        ino,
        &InodeSpec {
            size: payload.len() as u64,
            nblocks: 1,
            extents: vec![ExtentSpec {
                fileoff: 0,
                fsb: 24,
                len: 1,
                unwritten: false,
            }],
            ..Default::default()
        },
    );
    image.write_data(24, payload);
    image.finish()
}
