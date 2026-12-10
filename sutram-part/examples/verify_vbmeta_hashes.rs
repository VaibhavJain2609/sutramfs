//! Read-only check of explicitly supplied raw or Android sparse partitions.

use std::collections::HashSet;
use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Arc;

use sutram_io::{ByteSource, FileSource};
use sutram_part::{is_android_sparse, open_sparse, verify_vbmeta_hashes, AvbSlot};

const USAGE: &str = "usage: verify_vbmeta_hashes ROOT [--slot=a|--slot=b] NAME=IMAGE ...";

fn check(
    args: impl IntoIterator<Item = OsString>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut args = args.into_iter().map(|arg| {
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
        writeln!(
            out,
            "vbmeta {:?}: offset={:#x}, depth={}",
            node.partition_name, node.vbmeta_offset, node.depth
        )?;
    }
    for hash in &report.hashes {
        writeln!(
            out,
            "{:?} {:?} ({} protected bytes; descriptor in {:?})",
            hash.status, hash.partition_name, hash.image_size, hash.vbmeta_partition
        )?;
    }
    writeln!(
        out,
        "Hashtree descriptors skipped: {}",
        report.skipped_hashtrees
    )?;
    // Stderr diagnostics must not change the verification result.
    if report.unknown_descriptors > 0 {
        let _ = writeln!(
            err,
            "unrecognized descriptors not checked: {}",
            report.unknown_descriptors
        );
    }
    if report.hashes.is_empty() {
        let _ = writeln!(err, "no whole-image hash descriptors compared");
    }
    let _ = writeln!(
        err,
        "Whole-image hash consistency only; vbmeta was not authenticated."
    );
    let used: HashSet<_> = report
        .nodes
        .iter()
        .map(|node| node.partition_name.as_str())
        .chain(
            report
                .hashes
                .iter()
                .map(|hash| hash.partition_name.as_str()),
        )
        .collect();
    for &(name, _) in &partitions {
        if !used.contains(name) {
            // This advisory must not change the verification exit code.
            let _ = writeln!(
                err,
                "supplied image not used in vbmeta/hash comparison: {name:?}"
            );
        }
    }
    Ok(report.all_hashes_match())
}

fn run(args: impl IntoIterator<Item = OsString>, out: &mut impl Write, err: &mut impl Write) -> u8 {
    match check(args, out, err) {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(error) => {
            let _ = writeln!(err, "cannot complete vbmeta hash comparison: {error}");
            2
        }
    }
}

fn main() -> ExitCode {
    ExitCode::from(run(
        env::args_os().skip(1),
        &mut io::stdout(),
        &mut io::stderr(),
    ))
}

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const BOOT: &[u8] = b"BOOT partition\n";
    const NOTICE: &str = "Whole-image hash consistency only; vbmeta was not authenticated.\n";
    static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = env::temp_dir().join(format!(
                "vbmeta-example-{}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn image(&self, name: &str, data: &[u8]) -> String {
            let path = self.0.join(name);
            fs::write(&path, data).unwrap();
            path.to_str().unwrap().to_owned()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn pack(tag: u64, mut payload: Vec<u8>) -> Vec<u8> {
        payload.resize(payload.len().next_multiple_of(8), 0);
        [
            tag.to_be_bytes().as_slice(),
            &(payload.len() as u64).to_be_bytes(),
            &payload,
        ]
        .concat()
    }
    fn boot_hash() -> Vec<u8> {
        // Python hashlib.sha256(bytes([0x12, 0, 0x34, 0xfe]) + b"BOOT partition\n").
        let digest = "3dae4287211090c6893561b2e75ff8def90befc78a49366085fa99e882353bd8";
        let mut p = vec![0; 116];
        common::w64be(&mut p, 0, BOOT.len() as u64);
        p[8..14].copy_from_slice(b"sha256");
        common::w32be(&mut p, 40, 4);
        common::w32be(&mut p, 44, 4);
        common::w32be(&mut p, 48, 32);
        p.extend_from_slice(b"boot");
        p.extend_from_slice(&[0x12, 0, 0x34, 0xfe]);
        p.extend(
            (0..digest.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&digest[i..i + 2], 16).unwrap()),
        );
        pack(2, p)
    }
    fn hashtree() -> Vec<u8> {
        let mut p = vec![0; 164];
        common::w32be(&mut p, 0, 1);
        common::w64be(&mut p, 4, 4096);
        common::w32be(&mut p, 28, 4096);
        common::w32be(&mut p, 32, 4096);
        p[56..62].copy_from_slice(b"sha256");
        common::w32be(&mut p, 88, 6);
        common::w32be(&mut p, 96, 32);
        p.extend_from_slice(b"system");
        p.extend_from_slice(&[0x42; 32]);
        pack(1, p)
    }
    fn invoke(args: Vec<String>) -> (u8, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(args.into_iter().map(OsString::from), &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }
    fn setup(f: &Fixture, tree: bool, boot: &[u8]) -> Vec<String> {
        let descriptors = if tree {
            [boot_hash(), hashtree()].concat()
        } else {
            boot_hash()
        };
        let root = f.image("root", &common::vbmeta_blob(0, 0, &descriptors));
        let boot = f.image("boot", &common::as_sparse(boot, 4));
        vec![
            "vbmeta".into(),
            format!("vbmeta={root}"),
            format!("boot={boot}"),
        ]
    }
    #[test]
    fn sparse_boot_match_and_mismatch_keep_output_and_exit_codes() {
        let f = Fixture::new();
        let (code, out, err) = invoke(setup(&f, false, BOOT));
        assert_eq!(code, 0);
        assert_eq!(out, "vbmeta \"vbmeta\": offset=0x0, depth=0\nMatch \"boot\" (15 protected bytes; descriptor in \"vbmeta\")\nHashtree descriptors skipped: 0\n");
        assert_eq!(err, NOTICE);
        let (code, out, err) = invoke(setup(&f, false, b"BOOT partitioN\n"));
        assert_eq!(code, 1);
        assert!(out.contains("Mismatch \"boot\""), "{out}");
        assert_eq!(err, NOTICE);
    }
    #[test]
    fn skipped_hashtree_warns_for_unused_bindings_in_argument_order() {
        let f = Fixture::new();
        let mut args = setup(&f, true, BOOT);
        let system = f.image("system", b"unused system image");
        let extra = f.image("extra", b"unused extra image");
        args.push(format!("system={system}"));
        args.push(format!("other\"name={extra}"));
        let (code, out, err) = invoke(args);
        assert_eq!(code, 0);
        assert!(out.contains("Match \"boot\""), "{out}");
        assert!(out.contains("Hashtree descriptors skipped: 1"), "{out}");
        let warnings: Vec<_> = err
            .lines()
            .filter(|line| line.starts_with("supplied image not used in vbmeta/hash comparison:"))
            .collect();
        assert_eq!(
            warnings,
            [
                "supplied image not used in vbmeta/hash comparison: \"system\"",
                "supplied image not used in vbmeta/hash comparison: \"other\\\"name\""
            ]
        );
        assert!(err.contains(NOTICE));
    }
    #[test]
    fn slotted_boot_bindings_are_used_under_their_exact_names() {
        let f = Fixture::new();
        let root = f.image("root", &common::vbmeta_blob(0, 0, &boot_hash()));
        let boot = f.image("boot", BOOT);
        for slot in ['a', 'b'] {
            let (code, out, err) = invoke(vec![
                format!("vbmeta_{slot}"),
                format!("--slot={slot}"),
                format!("vbmeta_{slot}={root}"),
                format!("boot_{slot}={boot}"),
            ]);
            assert_eq!(code, 0, "{err}");
            assert!(out.contains(&format!("Match \"boot_{slot}\"")), "{out}");
            assert_eq!(err, NOTICE);
        }
    }

    #[test]
    fn inaccessible_stderr_does_not_change_match_or_error_exit_codes() {
        struct ClosedStderr;
        impl Write for ClosedStderr {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert_eq!(run([], &mut io::sink(), &mut ClosedStderr), 2);
        let f = Fixture::new();
        let args = setup(&f, false, BOOT).into_iter().map(OsString::from);
        assert_eq!(run(args, &mut io::sink(), &mut ClosedStderr), 0);
    }

    #[test]
    fn usage_and_open_errors_exit_two() {
        let (code, out, err) = invoke(vec![]);
        assert_eq!(code, 2);
        assert!(out.is_empty());
        assert!(err.contains(USAGE));
        let f = Fixture::new();
        let (code, out, err) = invoke(vec![
            "vbmeta".into(),
            format!("vbmeta={}", f.0.join("missing").display()),
        ]);
        assert_eq!(code, 2);
        assert!(out.is_empty());
        assert!(err.starts_with("cannot complete vbmeta hash comparison:"));
    }
}
