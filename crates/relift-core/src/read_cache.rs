//! Bounded read-through caching for validation-heavy source readers.
//!
//! Signature carving can validate thousands of nearby hits. Without a cache,
//! each two-byte marker or length field becomes a separate operating-system
//! read. This adapter keeps one bounded window and preserves the normal
//! positional-read contract, including short reads at end of source.

use std::fmt;
use std::fs::File;
use std::sync::Mutex;

use crate::error::{Error, Result};
use crate::source::{ReadOnlySource, SourceDescription, SourceIdentity};

const CACHE_WINDOW: u64 = 1024 * 1024;

#[derive(Default)]
struct CacheSlot {
    start: u64,
    bytes: Vec<u8>,
}

/// A read-only source adapter with one bounded read-through window.
///
/// Large reads bypass the cache. Small reads that cross a window boundary are
/// returned short, just like other positional readers; `read_exact_at` then
/// fills the remainder from the next window.
pub(crate) struct ReadCache<'a> {
    inner: &'a dyn ReadOnlySource,
    slot: Mutex<CacheSlot>,
}

impl<'a> ReadCache<'a> {
    pub(crate) fn new(inner: &'a dyn ReadOnlySource) -> Self {
        Self {
            inner,
            slot: Mutex::new(CacheSlot::default()),
        }
    }
}

impl fmt::Debug for ReadCache<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadCache")
            .field("source_len", &self.inner.len())
            .field("window_bytes", &CACHE_WINDOW)
            .finish_non_exhaustive()
    }
}

impl ReadOnlySource for ReadCache<'_> {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.inner.len() {
            return Ok(0);
        }
        if buf.len() as u64 > CACHE_WINDOW {
            return self.inner.read_at(offset, buf);
        }

        let window_start = (offset / CACHE_WINDOW) * CACHE_WINDOW;
        let mut slot = self.slot.lock().map_err(|_| {
            Error::Other("carve read-cache lock was poisoned by a worker panic".into())
        })?;
        if slot.start != window_start || slot.bytes.is_empty() {
            let wanted = (self.inner.len() - window_start).min(CACHE_WINDOW) as usize;
            let mut bytes = vec![0u8; wanted];
            self.inner.read_exact_at(window_start, &mut bytes)?;
            slot.start = window_start;
            slot.bytes = bytes;
        }

        let relative = (offset - window_start) as usize;
        let available = slot.bytes.len().saturating_sub(relative);
        let take = available.min(buf.len());
        if take == 0 {
            return Ok(0);
        }
        buf[..take].copy_from_slice(&slot.bytes[relative..relative + take]);
        Ok(take)
    }

    fn identity(&self) -> SourceIdentity {
        self.inner.identity()
    }

    fn is_same_file(&self, file: &File) -> Result<bool> {
        self.inner.is_same_file(file)
    }

    fn description(&self) -> SourceDescription {
        self.inner.description()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::source::BufferSource;

    struct CountingSource {
        inner: BufferSource,
        reads: AtomicUsize,
    }

    impl CountingSource {
        fn new(bytes: Vec<u8>) -> Self {
            Self {
                inner: BufferSource::new(bytes),
                reads: AtomicUsize::new(0),
            }
        }
    }

    impl ReadOnlySource for CountingSource {
        fn len(&self) -> u64 {
            self.inner.len()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.read_at(offset, buf)
        }

        fn identity(&self) -> SourceIdentity {
            self.inner.identity()
        }
    }

    #[test]
    fn nearby_small_reads_share_one_window_without_changing_bytes() {
        let data: Vec<u8> = (0..(2 * CACHE_WINDOW + 513))
            .map(|index| (index.wrapping_mul(37) >> 8) as u8)
            .collect();
        let counted = CountingSource::new(data.clone());
        let cached = ReadCache::new(&counted);

        for index in 0..512u64 {
            let offset = (index * 997) % 4096;
            assert_eq!(
                cached.read_vec(offset, 17).unwrap(),
                &data[offset as usize..offset as usize + 17]
            );
        }
        assert_eq!(counted.reads.load(Ordering::Relaxed), 1);

        let split = cached.read_vec(CACHE_WINDOW - 9, 19).unwrap();
        assert_eq!(
            split,
            &data[(CACHE_WINDOW - 9) as usize..(CACHE_WINDOW + 10) as usize]
        );
        assert_eq!(counted.reads.load(Ordering::Relaxed), 2);

        let tail = cached.read_vec(data.len() as u64 - 31, 64).unwrap_err();
        assert!(matches!(tail, Error::UnexpectedEof { .. }));
        assert_eq!(
            cached.read_vec(data.len() as u64 - 31, 31).unwrap(),
            &data[data.len() - 31..]
        );
        // Past-EOF: read_at reports 0, read_vec reports UnexpectedEof, matching
        // the underlying source contract.
        let mut one = [0u8; 1];
        assert_eq!(cached.read_at(data.len() as u64, &mut one).unwrap(), 0);
        assert!(matches!(
            cached.read_vec(data.len() as u64, 1).unwrap_err(),
            Error::UnexpectedEof { .. }
        ));
    }

    #[test]
    fn large_reads_bypass_the_window_and_empty_reads_do_no_io() {
        let counted = CountingSource::new(vec![0xA5; (2 * CACHE_WINDOW) as usize]);
        let cached = ReadCache::new(&counted);
        assert_eq!(cached.read_at(0, &mut []).unwrap(), 0);
        assert_eq!(counted.reads.load(Ordering::Relaxed), 0);

        let mut large = vec![0u8; (CACHE_WINDOW + 1) as usize];
        assert_eq!(cached.read_at(17, &mut large).unwrap(), large.len());
        assert_eq!(counted.reads.load(Ordering::Relaxed), 1);
        assert!(large.iter().all(|byte| *byte == 0xA5));
    }
}
