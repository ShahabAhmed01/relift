#![no_main]

use libfuzzer_sys::fuzz_target;
use relift_core::carve::{scan_volume, CarveOptions};
use relift_core::fs::{VecSink, VolumeRef};
use relift_core::source::{BufferSource, ReadOnlySource};

// Fuzz the validating signature carver with arbitrary bytes.
// The carver must never panic on malformed input and must only emit
// structurally validated candidates. Crashes here are release-blocking bugs.
// Inputs stay in memory: no per-iteration temp file or disk I/O is involved.
fuzz_target!(|data: &[u8]| {
    // Small inputs exercise length/offset edge cases that min_size=512 would skip.
    let mut options = CarveOptions::default();
    options.min_size = 1;
    let src = BufferSource::new(data.to_vec());
    let volume = VolumeRef::new(0, src.len());
    let mut sink = VecSink::default();
    let mut progress = |_: u64, _: u64| {};
    let _ = scan_volume(&src, &volume, &options, &mut sink, &mut progress);
});
