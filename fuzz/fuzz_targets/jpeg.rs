//! Drives the whole-JPEG check (`ADR-0036`) over the input as it is: the
//! marker walk, the Huffman tables and the scan decoder.

#![no_main]

use libfuzzer_sys::fuzz_target;
use taphonomy::jpeg::{SliceSource, check};

fuzz_target!(|data: &[u8]| {
    if let Ok(whole) = check(&mut SliceSource::new(data)) {
        assert!(whole.len <= data.len() as u64);
    }
});
