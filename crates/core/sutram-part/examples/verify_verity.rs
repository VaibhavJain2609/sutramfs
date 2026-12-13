//! Opt-in release throughput/RSS harness; see the `sutram-part` README.

use std::env;
use std::io;
use std::time::Instant;

use sutram_io::FileSource;
use sutram_part::{parse_vbmeta, verify_verity, VbmetaDescriptor, VerityStatus};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [partition_path, vbmeta_path] = args.as_slice() else {
        return Err(io::Error::other("usage: verify_verity PARTITION_IMAGE VBMETA_IMAGE").into());
    };
    let partition = FileSource::open(partition_path)?;
    let vbmeta = parse_vbmeta(&FileSource::open(vbmeta_path)?)?;
    let mut trees = vbmeta
        .descriptors
        .iter()
        .filter(|d| matches!(d, VbmetaDescriptor::Hashtree { .. }));
    let Some(descriptor @ VbmetaDescriptor::Hashtree { image_size, .. }) = trees.next() else {
        return Err(io::Error::other("vbmeta contains no hashtree descriptor").into());
    };
    if trees.next().is_some() {
        return Err(io::Error::other("expected exactly one hashtree descriptor").into());
    }
    let start = Instant::now();
    let report = verify_verity(&partition, descriptor)?;
    let seconds = start.elapsed().as_secs_f64();
    println!("{report:?}");
    println!(
        "{image_size} protected bytes in {seconds:.3} s ({:.1} MB/s)",
        *image_size as f64 / seconds / 1_000_000.0
    );
    if report.status != VerityStatus::Match {
        return Err(io::Error::other("partition does not match the supplied descriptor").into());
    }
    Ok(())
}
