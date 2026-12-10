//! Seed the partition parser with complete, builder-derived containers.

mod common;
#[path = "../../fuzz/seed_support.rs"]
mod seed_support;

use common::{GptPart, SuperPart};
use sutram_part::ContainerKind;

#[test]
fn seed_corpus() {
    let gpt = common::gpt_img(&[GptPart {
        name: "system",
        type_guid: common::test_guid(9),
        data: b"GPT fixture data".to_vec(),
    }]);
    let sparse = common::as_sparse(&gpt, 4096);
    let super_image = common::super_img_at(
        &[SuperPart {
            name: "system_a",
            group: "default",
            attrs: 1,
            data: b"LP fixture data".to_vec(),
        }],
        None,
        544,
    );
    let vbmeta = common::vbmeta_blob(0, 9, &common::kernel_cmdline_desc("console=tty0"));
    let boot = common::boot_img_with_vbmeta(&vbmeta);
    let seeds = [
        ("gpt", gpt),
        ("sparse-gpt", sparse),
        ("lp-super", super_image),
        ("raw-vbmeta", vbmeta),
        ("boot-with-vbmeta", boot),
    ];

    let expected = [
        (ContainerKind::Gpt, Some(&b"GPT fixture data"[..]), false),
        (ContainerKind::Sparse, Some(&b"GPT fixture data"[..]), false),
        (ContainerKind::Super, Some(&b"LP fixture data"[..]), false),
        (ContainerKind::Raw, None, true),
        (ContainerKind::Raw, None, true),
    ];
    for ((name, bytes), (kind, payload, has_vbmeta)) in seeds.iter().zip(expected) {
        let layout = sutram_part::analyze(sutram_io::into_arc(bytes.clone()))
            .unwrap_or_else(|err| panic!("{name}: could not analyze fixture: {err}"));
        assert_eq!(layout.container, kind, "{name}");
        assert_eq!(layout.vbmeta.is_some(), has_vbmeta, "{name}");
        if let Some(payload) = payload {
            assert_eq!(layout.partitions.len(), 1, "{name}");
            let mut buf = vec![0; payload.len()];
            layout.partitions[0]
                .source
                .read_exact_at(0, &mut buf)
                .unwrap_or_else(|err| panic!("{name}: could not read partition: {err}"));
            assert_eq!(buf, payload, "{name}");
        }
    }
    seed_support::verify_and_write(&seeds);
}
