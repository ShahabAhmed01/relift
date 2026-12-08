#![no_main]

use libfuzzer_sys::fuzz_target;
use relift_core::fs::{scan_metadata, FsScanOptions, VecSink, VolumeRef};
use relift_core::source::{BufferSource, ReadOnlySource};

// Fuzz filesystem probing and metadata recovery with arbitrary bytes.
// Probe and metadata scanning must never panic on malformed images, even for
// filesystems that are only "identified but not implemented." Inputs stay in
// memory: no per-iteration temp file or disk I/O is involved.
fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let src = BufferSource::new(data.to_vec());
    let volume = VolumeRef::new(0, src.len());
    let mut sink = VecSink::default();
    let options = FsScanOptions::default();
    let _ = scan_metadata(&src, &volume, &options, &mut sink);
});
