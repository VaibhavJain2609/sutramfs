//! Read-only check of explicitly supplied raw or Android sparse partitions.

use std::env;
use std::io;
use std::process::ExitCode;
use std::sync::Arc;

use sutram_io::{ByteSource, FileSource};
use sutram_part::{is_android_sparse, open_sparse, verify_vbmeta_hashes, AvbSlot};

const USAGE: &str = "usage: verify_vbmeta_hashes ROOT [--slot=a|--slot=b] NAME=IMAGE ...";

fn check() -> Result<bool, Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1).map(|arg| {
        arg.into_string()
            .map_err(|_| io::Error::other("partition mappings must be UTF-8"))
    });
    let root = args
        .next()
        .transpose()?
        .ok_or_else(|| io::Error::other(USAGE))?;
    let mut slot = AvbSlot::Unslotted;
    let mut inputs = Vec::new();
    for arg in args {
        let arg = arg?;
        if arg == "--slot=a" || arg == "--slot=b" {
            if slot != AvbSlot::Unslotted {
                return Err(io::Error::other("specify only one slot").into());
            }
            slot = if arg == "--slot=a" {
                AvbSlot::A
            } else {
                AvbSlot::B
            };
            continue;
        }
        let (name, path) = arg.split_once('=').ok_or_else(|| io::Error::other(USAGE))?;
        if name.is_empty() || name.starts_with('-') || path.is_empty() {
            return Err(io::Error::other(USAGE).into());
        }
        let mut source: Arc<dyn ByteSource> = Arc::new(FileSource::open(path)?);
        if is_android_sparse(source.as_ref()) {
            source = Arc::new(open_sparse(source)?);
        }
        inputs.push((name.to_owned(), source));
    }
    if inputs.is_empty() {
        return Err(io::Error::other(USAGE).into());
    }
    let partitions: Vec<_> = inputs
        .iter()
        .map(|(name, source)| (name.as_str(), source.as_ref()))
        .collect();
    let report = verify_vbmeta_hashes(&root, &partitions, slot)?;
    for node in &report.nodes {
        println!(
            "vbmeta {:?}: offset={:#x}, depth={}",
            node.partition_name, node.vbmeta_offset, node.depth
        );
    }
    for hash in &report.hashes {
        println!(
            "{:?} {:?} ({} protected bytes; descriptor in {:?})",
            hash.status, hash.partition_name, hash.image_size, hash.vbmeta_partition
        );
    }
    println!("Hashtree descriptors skipped: {}", report.skipped_hashtrees);
    if report.unknown_descriptors > 0 {
        eprintln!(
            "unrecognized descriptors not checked: {}",
            report.unknown_descriptors
        );
    }
    if report.hashes.is_empty() {
        eprintln!("no whole-image hash descriptors compared");
    }
    eprintln!("Whole-image hash consistency only; vbmeta was not authenticated.");
    Ok(report.all_hashes_match())
}

fn main() -> ExitCode {
    match check() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("cannot complete vbmeta hash comparison: {err}");
            ExitCode::from(2)
        }
    }
}
