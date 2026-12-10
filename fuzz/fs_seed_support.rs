//! Filesystem corpora must reach past mount into walk and a real file read.

use std::io::Read;
use sutram_fs::FsParser;

#[path = "seed_support.rs"]
mod seed_support;

pub fn check(parser: &impl FsParser, seeds: &[(&str, Vec<u8>)]) {
    for (name, bytes) in seeds {
        let fs = parser
            .mount(sutram_io::into_arc(bytes.clone()))
            .unwrap_or_else(|err| panic!("{name}: could not mount fixture: {err}"));
        assert!(
            fs.walk().take(2048).filter_map(Result::ok).any(|entry| {
                let Ok(mut reader) = fs.read_file(&entry) else {
                    return false;
                };
                matches!(reader.read(&mut [0; 1]), Ok(1))
            }),
            "{name}: walked no readable nonempty files"
        );
    }
    seed_support::verify_and_write(seeds);
}
