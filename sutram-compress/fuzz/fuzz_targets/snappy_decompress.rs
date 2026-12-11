#![no_main]

use libfuzzer_sys::fuzz_target;
use sutram_compress::{snappy::decompress, CompError};

fuzz_target!(|data: &[u8]| {
    const MAX_OUT: usize = 1024 * 1024;
    if let Ok(out) = decompress(data, MAX_OUT) {
        assert!(out.len() <= MAX_OUT);

        // Check the successful output length against the preamble using
        // independent arithmetic (base-128 digits instead of bit shifts).
        let mut declared = 0u64;
        let header_ended = data.iter().take(5).enumerate().any(|(i, &byte)| {
            declared += u64::from(byte % 128) * 128u64.pow(i as u32);
            byte < 128
        });
        assert!(header_ended);
        assert_eq!(out.len() as u64, declared);
        if let Some(limit) = out.len().checked_sub(1) {
            assert_eq!(
                decompress(data, limit),
                Err(CompError::OutputLimit {
                    limit: limit as u64,
                })
            );
        }
    }
});
