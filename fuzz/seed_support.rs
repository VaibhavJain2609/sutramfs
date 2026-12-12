//! Shared by the parser crates' `fuzz_seeds` integration tests.

use std::collections::HashSet;
use std::path::PathBuf;

const MAX_SEED_BYTES: usize = 1024 * 1024;
const MIN_SEEDS: usize = 5;

pub fn verify_and_write(seeds: &[(&str, Vec<u8>)]) {
    assert!(seeds.len() >= MIN_SEEDS, "need at least {MIN_SEEDS} seeds");
    let mut names = HashSet::new();
    let mut contents = HashSet::new();
    for (name, bytes) in seeds {
        assert!(!name.is_empty());
        assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        assert!(names.insert(name), "duplicate seed name: {name}");
        assert!(!bytes.is_empty(), "{name}: empty seed");
        assert!(bytes.len() <= MAX_SEED_BYTES, "{name}: exceeds 1 MiB");
        assert!(
            contents.insert(bytes.as_slice()),
            "{name}: duplicate seed bytes"
        );
    }

    // Normal `cargo test` only validates. The runner explicitly provides a
    // dedicated corpus directory where the same validated bytes are written.
    if let Some(path) = std::env::var_os("SUTRAM_FUZZ_SEED_DIR") {
        let path = PathBuf::from(path);
        std::fs::create_dir_all(&path).expect("create seed directory");
        for (name, bytes) in seeds {
            std::fs::write(path.join(format!("{name}.img")), bytes).expect("write parser seed");
        }
    }
}
