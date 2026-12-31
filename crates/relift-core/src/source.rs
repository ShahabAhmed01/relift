//! Read-only source abstraction.
//!
//! `ReadOnlySource` deliberately has no write method. The only way to create a
//! source is through [`FileSource::open`] (read-only `File::open`) or
//! [`RawDeviceSource::open`] (OS read-only handle). Recovery modules receive a
//! `&dyn ReadOnlySource` and therefore cannot write to the evidence.

use std::fmt;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// Result of a tolerant read: (data, unreadable_ranges).
type TolerantReadResult = (Vec<u8>, Vec<(u64, u64)>);

/// Maximum size of a single `read_vec` allocation. Parsers that need more must
/// stream; this bound prevents a corrupt length field from exhausting memory.
pub const MAX_BUFFERED_READ: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Image,
    RawDevice,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceIdentity {
    pub kind: SourceKind,
    /// Path or device path exactly as the user supplied it.
    pub path: String,
    /// Stable OS device identifier when available (physical drive number, etc.).
    pub device_id: Option<String>,
    /// Storage volume identifier captured from the opened image handle. It is
    /// used for output placement, not source matching. Older sessions may omit
    /// it; image output safety then fails closed unless the current source is
    /// reopened and supplies a fresh identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_id: Option<String>,
    /// Storage volumes of every additional backing file when the source spans
    /// several files (multi-segment EWF sets, backing chains). Destination
    /// safety rejects output on any of these volumes, not just `storage_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backing_storage_ids: Vec<String>,
    pub size: u64,
    /// SHA-256 over the size and sampled head/tail bytes. Used to refuse a
    /// resume against a different image that happens to reuse the same path.
    pub fingerprint: String,
}

/// Confirm that a newly opened source is the same source recorded by a scan.
///
/// Paths and image storage IDs are intentionally not compared: image files
/// can be moved without changing their content, and the current storage ID is
/// used for output placement. Raw devices also require their OS device
/// identity to match, even though current device fingerprints include that
/// identifier.
pub fn ensure_same_source(expected: &SourceIdentity, actual: &SourceIdentity) -> Result<()> {
    if expected.kind != actual.kind {
        return Err(Error::SourceMismatch(format!(
            "source kind changed from {:?} to {:?}",
            expected.kind, actual.kind
        )));
    }
    if expected.size != actual.size {
        return Err(Error::SourceMismatch(format!(
            "source size changed from {} to {} bytes",
            expected.size, actual.size
        )));
    }
    if expected.kind == SourceKind::RawDevice {
        match (&expected.device_id, &actual.device_id) {
            (Some(expected), Some(actual)) if expected == actual => {}
            (Some(_), Some(_)) => {
                return Err(Error::SourceMismatch(
                    "raw device identifier does not match the session".into(),
                ));
            }
            _ => {
                return Err(Error::SourceMismatch(
                    "raw device identifier is unavailable; refusing to match a device by sampled content alone".into(),
                ));
            }
        }
    }
    if expected.fingerprint != actual.fingerprint {
        return Err(Error::SourceMismatch(
            "source fingerprint does not match the session".into(),
        ));
    }
    Ok(())
}

/// Refuse to start a raw-device scan if the OS could not provide an identity
/// that later scans and recovery can compare independently of sampled bytes.
pub(crate) fn ensure_raw_device_identified(identity: &SourceIdentity) -> Result<()> {
    if identity.kind == SourceKind::RawDevice && identity.device_id.is_none() {
        return Err(Error::SourceMismatch(
            "the operating system did not provide a raw-device identifier; refusing to start a scan that could not be safely resumed or recovered".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct SourceDescription {
    pub identity: SourceIdentity,
    pub sector_size: u32,
    pub read_only: bool,
    pub warnings: Vec<String>,
}

/// A positional, read-only byte source.
pub trait ReadOnlySource: Send + Sync {
    fn len(&self) -> u64;
    fn sector_size(&self) -> u32 {
        512
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize>;
    fn identity(&self) -> SourceIdentity;

    /// Whether `file` refers to the same underlying file as this source.
    /// Implementations that can identify their open handle should override
    /// this so resume writers cannot modify a source through a hard link.
    fn is_same_file(&self, _file: &File) -> Result<bool> {
        Ok(false)
    }

    fn description(&self) -> SourceDescription {
        SourceDescription {
            identity: self.identity(),
            sector_size: self.sector_size(),
            read_only: true,
            warnings: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Read exactly `buf.len()` bytes or fail.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let at = offset
                .checked_add(done as u64)
                .ok_or_else(|| Error::Corrupt("read offset overflow".into()))?;
            match self.read_at(at, &mut buf[done..])? {
                0 => {
                    return Err(Error::UnexpectedEof {
                        offset: at,
                        wanted: buf.len() - done,
                        got: 0,
                    })
                }
                n => done += n,
            }
        }
        Ok(())
    }

    /// Read a bounded region into memory.
    fn read_vec(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        if len > MAX_BUFFERED_READ {
            return Err(Error::Corrupt(format!(
                "refusing to buffer {len} bytes (limit {MAX_BUFFERED_READ})"
            )));
        }
        let mut buf = vec![0u8; len as usize];
        self.read_exact_at(offset, &mut buf)?;
        Ok(buf)
    }

    /// Read a region, tolerating unreadable sectors.
    ///
    /// This attempts to read `buf.len()` bytes starting at `offset`. If a read
    /// fails (e.g., due to a bad sector), the error is recorded and the read
    /// continues from the next sector boundary. The buffer is zero-filled for
    /// unreadable regions.
    ///
    /// Returns the number of bytes successfully read and a list of unreadable
    /// ranges (offset, length) within the requested region.
    fn read_at_tolerant(&self, offset: u64, buf: &mut [u8]) -> Result<(usize, Vec<(u64, u64)>)> {
        let sector_size = self.sector_size() as u64;
        let mut done = 0usize;
        let mut unreadable = Vec::new();
        let mut current_unreadable_start: Option<u64> = None;

        while done < buf.len() {
            let at = offset
                .checked_add(done as u64)
                .ok_or_else(|| Error::Corrupt("read offset overflow".into()))?;
            let remaining = buf.len() - done;
            let sector_aligned = at % sector_size == 0 && remaining >= sector_size as usize;

            let read_result = if sector_aligned {
                // Read full sectors
                let sector_count = (remaining / sector_size as usize).min(64);
                let sector_len = sector_count * sector_size as usize;
                self.read_at(at, &mut buf[done..done + sector_len])
            } else {
                // Read partial sector
                self.read_at(at, &mut buf[done..])
            };

            match read_result {
                Ok(n) if n > 0 => {
                    if let Some(start) = current_unreadable_start {
                        unreadable.push((start, at - start));
                        current_unreadable_start = None;
                    }
                    done += n;
                }
                Ok(_) => {
                    // EOF
                    if let Some(start) = current_unreadable_start {
                        unreadable.push((start, offset + done as u64 - start));
                    }
                    break;
                }
                Err(_) => {
                    if current_unreadable_start.is_none() {
                        current_unreadable_start = Some(at);
                    }
                    // Zero-fill this sector and advance to the next sector
                    // boundary. Use `(at / sector_size + 1) * sector_size`
                    // rather than `div_ceil` because `div_ceil` returns the
                    // current sector when `at` is already aligned.
                    let sector_end = (at / sector_size + 1)
                        .checked_mul(sector_size)
                        .unwrap_or(at + sector_size);
                    let skip = (sector_end - at).min((buf.len() - done) as u64) as usize;
                    for b in &mut buf[done..done + skip] {
                        *b = 0;
                    }
                    done += skip;
                }
            }
        }

        if let Some(start) = current_unreadable_start {
            unreadable.push((start, offset + done as u64 - start));
        }

        Ok((done, unreadable))
    }

    /// Read a region into a new vector, tolerating unreadable sectors.
    fn read_vec_tolerant(&self, offset: u64, len: u64) -> Result<TolerantReadResult> {
        if len > MAX_BUFFERED_READ {
            return Err(Error::Corrupt(format!(
                "refusing to buffer {len} bytes (limit {MAX_BUFFERED_READ})"
            )));
        }
        let mut buf = vec![0u8; len as usize];
        let (read, unreadable) = self.read_at_tolerant(offset, &mut buf)?;
        buf.truncate(read);
        Ok((buf, unreadable))
    }
}

/// A disk image or any other regular file, opened with `File::open` (read-only).
#[derive(Debug)]
pub struct FileSource {
    file: File,
    path: PathBuf,
    len: u64,
    identity: SourceIdentity,
}

impl FileSource {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let file = File::open(path).map_err(|e| Error::Io {
            offset: 0,
            source: e,
        })?;
        let meta = file.metadata().map_err(|e| Error::Io {
            offset: 0,
            source: e,
        })?;
        if !meta.is_file() {
            return Err(Error::invalid(format!(
                "{} is not a regular file; use a raw-device path for devices",
                path.display()
            )));
        }
        let len = meta.len();
        let identity = compute_file_identity(path, len, &file)?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            len,
            identity,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl ReadOnlySource for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let remaining = (self.len - offset).min(buf.len() as u64) as usize;
        let mut read = 0usize;
        while read < remaining {
            let n = read_file_at(&self.file, offset + read as u64, &mut buf[read..remaining])
                .map_err(|e| Error::io(offset + read as u64, e))?;
            if n == 0 {
                break;
            }
            read += n;
        }
        Ok(read)
    }

    fn identity(&self) -> SourceIdentity {
        self.identity.clone()
    }

    fn is_same_file(&self, file: &File) -> Result<bool> {
        files_are_same(&self.file, file)
    }
}

/// An in-memory read-only source.
///
/// Recursive carving decodes an embedded object (a gzip stream, a ZIP member,
/// a base64 blob) into memory and scans it again without ever writing it to
/// disk. Tests use the same adapter. Like every other source it exposes no
/// write operation.
#[derive(Debug, Clone)]
pub struct BufferSource {
    data: Arc<[u8]>,
    identity: SourceIdentity,
}

impl BufferSource {
    pub fn new(data: impl Into<Vec<u8>>) -> Self {
        Self::from_vec(data.into())
    }

    pub fn from_vec(data: Vec<u8>) -> Self {
        Self::from_arc(Arc::from(data))
    }

    pub fn from_arc(data: Arc<[u8]>) -> Self {
        let size = data.len() as u64;
        let mut hasher = Sha256::new();
        hasher.update(b"relift-buffer-source-v1");
        hasher.update(&data);
        let identity = SourceIdentity {
            kind: SourceKind::Image,
            path: "<memory>".into(),
            device_id: None,
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size,
            fingerprint: hex(&hasher.finalize()),
        };
        Self { data, identity }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }
}

impl ReadOnlySource for BufferSource {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.data.len() as u64 {
            return Ok(0);
        }
        let start = offset as usize;
        let n = buf.len().min(self.data.len() - start);
        buf[..n].copy_from_slice(&self.data[start..start + n]);
        Ok(n)
    }

    fn identity(&self) -> SourceIdentity {
        self.identity.clone()
    }
}

/// Streaming, read-only view of a byte window of a source.



/// Streaming, read-only view of a byte window of a source.
///
/// Unlike [`ReadOnlySource::read_vec`], this adapter imposes no buffering limit,
/// so it can feed a whole image or a multi-gigabyte window into a streaming
/// consumer such as fuzzy hashing without allocating the window.
pub struct WindowReader<'a> {
    source: &'a dyn ReadOnlySource,
    offset: u64,
    remaining: u64,
}

impl<'a> WindowReader<'a> {
    /// Clamp `offset`/`length` to the source bounds.
    pub fn new(source: &'a dyn ReadOnlySource, offset: u64, length: u64) -> Self {
        let offset = offset.min(source.len());
        let remaining = length.min(source.len() - offset);
        Self {
            source,
            offset,
            remaining,
        }
    }

    /// Absolute offset of the next byte that will be read.
    pub fn position(&self) -> u64 {
        self.offset
    }

    /// Bytes left in the window.
    pub fn remaining(&self) -> u64 {
        self.remaining
    }
}

impl fmt::Debug for WindowReader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowReader")
            .field("offset", &self.offset)
            .field("remaining", &self.remaining)
            .finish()
    }
}

impl io::Read for WindowReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let n = self
            .source
            .read_at(self.offset, &mut buf[..want])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        self.offset += n as u64;
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Test adapter for exercising scan, recovery and imaging flows with synthetic
/// images that necessarily share the host test filesystem with their outputs.
/// The storage relationship itself is tested with real paths in `safety`.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct SyntheticVolumeSource<S> {
    inner: S,
}

#[cfg(test)]
impl<S> SyntheticVolumeSource<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self { inner }
    }
}

#[cfg(test)]
impl<S: ReadOnlySource> ReadOnlySource for SyntheticVolumeSource<S> {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn identity(&self) -> SourceIdentity {
        let mut identity = self.inner.identity();
        identity.path = format!("test-volume://{}", identity.path);
        identity
    }

    fn is_same_file(&self, file: &File) -> Result<bool> {
        self.inner.is_same_file(file)
    }
}

pub(crate) fn files_are_same(a: &File, b: &File) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let a = a
            .metadata()
            .map_err(|source| Error::Io { offset: 0, source })?;
        let b = b
            .metadata()
            .map_err(|source| Error::Io { offset: 0, source })?;
        Ok(a.dev() == b.dev() && a.ino() == b.ino())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;

        let mut a_info =
            windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION::default();
        let mut b_info =
            windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: both handles come from live `File` values, and each output
        // pointer refers to a writable structure of the API's required type.
        let a_ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandle(
                a.as_raw_handle(),
                &mut a_info,
            )
        };
        if a_ok == 0 {
            return Err(Error::Io {
                offset: 0,
                source: std::io::Error::last_os_error(),
            });
        }
        // SAFETY: both handles come from live `File` values, and each output
        // pointer refers to a writable structure of the API's required type.
        let b_ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandle(
                b.as_raw_handle(),
                &mut b_info,
            )
        };
        if b_ok == 0 {
            return Err(Error::Io {
                offset: 0,
                source: std::io::Error::last_os_error(),
            });
        }
        Ok(a_info.dwVolumeSerialNumber == b_info.dwVolumeSerialNumber
            && a_info.nFileIndexHigh == b_info.nFileIndexHigh
            && a_info.nFileIndexLow == b_info.nFileIndexLow)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (a, b);
        Err(Error::UnsafeDestination(
            "cannot verify source and partial-file identity on this platform; refusing resume"
                .into(),
        ))
    }
}

#[cfg(unix)]
fn read_file_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(windows)]
fn read_file_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

/// A raw physical disk or volume handle.
///
/// On Windows the handle is opened with `GENERIC_READ` only. `FILE_SHARE_READ |
/// FILE_SHARE_WRITE` is requested because Windows refuses to open a mounted
/// volume exclusively without dismounting it; requesting share access does not
/// grant Relift write permission. On Unix the file is opened with `File::open`.
pub struct RawDeviceSource {
    inner: raw::RawInner,
    path: String,
    len: u64,
    identity: SourceIdentity,
}

impl fmt::Debug for RawDeviceSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawDeviceSource")
            .field("path", &self.path)
            .field("len", &self.len)
            .finish()
    }
}

impl RawDeviceSource {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_identity_preflight(path, |_| Ok(()))
    }

    /// Open a raw source for domain-restricted rescue. Geometry is established
    /// first, the domain is validated against it, and identity sampling is then
    /// limited to the domain's good runs. No content sample is read outside the
    /// selected ranges.
    fn open_with_domain(path: impl AsRef<Path>, domain: &crate::mapfile::Mapfile) -> Result<Self> {
        let p = path.as_ref();
        let path_str = p.to_string_lossy().to_string();
        let (inner, len, device_id) = raw::open(p)?;
        crate::mapfile::validate_runs(&domain.runs, len).map_err(|error| {
            Error::SourceMismatch(format!(
                "domain map must describe the exact {len}-byte source: {error}"
            ))
        })?;
        if domain.good_bytes() == 0 {
            return Err(Error::invalid(
                "domain map selects no source bytes; refusing to open a domain rescue",
            ));
        }
        let ranges = domain_identity_sample_ranges(domain);
        let identity = compute_raw_identity_in_ranges(p, len, device_id.clone(), &inner, &ranges)?;
        Ok(Self {
            inner,
            path: path_str,
            len,
            identity,
        })
    }

    /// Open the handle far enough to establish its actual geometry, then run a
    /// guard before any identity-sample content is read. Map-aware recovery uses
    /// this to reject wrong-sized devices and non-rescued sample ranges without
    /// weakening fingerprint verification. The handle is closed on guard error.
    pub(crate) fn open_with_identity_preflight<F>(
        path: impl AsRef<Path>,
        preflight: F,
    ) -> Result<Self>
    where
        F: FnOnce(u64) -> Result<()>,
    {
        let p = path.as_ref();
        let path_str = p.to_string_lossy().to_string();
        let (inner, len, device_id) = raw::open(p)?;
        preflight(len)?;
        let identity = compute_raw_identity(p, len, device_id.clone(), &inner)?;
        Ok(Self {
            inner,
            path: path_str,
            len,
            identity,
        })
    }
}

impl ReadOnlySource for RawDeviceSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.inner
            .read_at(offset, buf)
            .map_err(|e| Error::io(offset, e))
    }

    fn identity(&self) -> SourceIdentity {
        self.identity.clone()
    }

    fn description(&self) -> SourceDescription {
        let mut warnings = Vec::new();
        if self.identity.kind == SourceKind::RawDevice {
            warnings.push(
                "Raw device access is read-only in Relift, but a mounted filesystem may still \
                 write in the background. Prefer imaging the device and scanning the image."
                    .to_string(),
            );
        }
        SourceDescription {
            identity: self.identity.clone(),
            sector_size: self.sector_size(),
            read_only: true,
            warnings,
        }
    }
}

/// Open either a regular image file or a raw device. Windows paths beginning
/// with `\\.\` or `\\?\` and Unix paths beginning with `/dev/` are treated as
/// devices; everything else is opened as a read-only file.
pub fn open_source(path: impl AsRef<Path>) -> Result<Box<dyn ReadOnlySource>> {
    let p = path.as_ref();
    if looks_like_device(p) {
        return Ok(Box::new(RawDeviceSource::open(p)?));
    }
    if let Some(format) = crate::virtual_disk::VirtualDiskFormat::from_path(p) {
        if format != crate::virtual_disk::VirtualDiskFormat::Raw {
            return Ok(Box::new(crate::virtual_disk::VirtualDiskSource::open(p)?));
        }
    }
    Ok(Box::new(FileSource::open(p)?))
}

/// Open a source for native domain-restricted rescue. Raw-device identity
/// samples are confined to the domain just like acquisition reads. Regular
/// image files use their normal identity algorithm because they are not
/// failing block devices; the rescue itself still reads only selected ranges.
pub fn open_source_with_domain(
    path: impl AsRef<Path>,
    domain: &crate::mapfile::Mapfile,
) -> Result<Box<dyn ReadOnlySource>> {
    let p = path.as_ref();
    if looks_like_device(p) {
        return Ok(Box::new(RawDeviceSource::open_with_domain(p, domain)?));
    }
    open_source(p)
}

pub fn looks_like_device(path: &Path) -> bool {
    let s = path.to_string_lossy();
    #[cfg(windows)]
    {
        s.starts_with(r"\\.\") || s.starts_with(r"\\?\") || s.starts_with(r"\??\")
    }
    #[cfg(not(windows))]
    {
        s.starts_with("/dev/")
    }
}

/// Block size for source identity sampling. Each sampled block is hashed
/// individually, then the block hashes are combined into a Merkle-like digest.
/// Small sources are fully covered; large sources are sampled, so changes in
/// unsampled regions are not guaranteed to change the fingerprint.
const IDENTITY_BLOCK_SIZE: u64 = 64 * 1024;
/// Maximum number of blocks to hash for identity. Beyond this, we sample
/// logarithmically spaced blocks to keep computation bounded.
const IDENTITY_MAX_BLOCKS: u64 = 4096;

fn compute_raw_identity(
    path: &Path,
    size: u64,
    device_id: Option<String>,
    inner: &raw::RawInner,
) -> Result<SourceIdentity> {
    // Sample the handle that was opened as the device. Reopening the path could
    // race with device replacement, and regular-file metadata checks exclude
    // Unix block devices altogether.
    let fingerprint = fingerprint_samples(
        size,
        device_id.as_deref(),
        b"relift-source-identity-v2",
        None,
        true,
        |offset, len| {
            let mut bytes = vec![0u8; len as usize];
            let mut done = 0usize;
            while done < bytes.len() {
                let at = offset + done as u64;
                let n = inner
                    .read_at(at, &mut bytes[done..])
                    .map_err(|error| Error::io(at, error))?;
                if n == 0 {
                    return Err(Error::UnexpectedEof {
                        offset: at,
                        wanted: bytes.len() - done,
                        got: 0,
                    });
                }
                done += n;
            }
            Ok(bytes)
        },
    )?;
    Ok(SourceIdentity {
        kind: SourceKind::RawDevice,
        path: path.to_string_lossy().to_string(),
        device_id,
        storage_id: None,
        backing_storage_ids: Vec::new(),
        size,
        fingerprint,
    })
}

fn compute_raw_identity_in_ranges(
    path: &Path,
    size: u64,
    device_id: Option<String>,
    inner: &raw::RawInner,
    ranges: &[(u64, u64)],
) -> Result<SourceIdentity> {
    // Bind this domain-scoped fingerprint to the exact selected geometry. It is
    // intentionally not interchangeable with the normal whole-source identity.
    let mut domain = b"relift-source-identity-domain-v1".to_vec();
    for (offset, length) in ranges {
        domain.extend_from_slice(&offset.to_le_bytes());
        domain.extend_from_slice(&length.to_le_bytes());
    }
    let fingerprint = fingerprint_sample_ranges(
        size,
        device_id.as_deref(),
        &domain,
        None,
        true,
        ranges,
        |offset, len| {
            let mut bytes = vec![0u8; len as usize];
            let mut done = 0usize;
            while done < bytes.len() {
                let at = offset + done as u64;
                let n = inner
                    .read_at(at, &mut bytes[done..])
                    .map_err(|error| Error::io(at, error))?;
                if n == 0 {
                    return Err(Error::UnexpectedEof {
                        offset: at,
                        wanted: bytes.len() - done,
                        got: 0,
                    });
                }
                done += n;
            }
            Ok(bytes)
        },
    )?;
    Ok(SourceIdentity {
        kind: SourceKind::RawDevice,
        path: path.to_string_lossy().to_string(),
        device_id,
        storage_id: None,
        backing_storage_ids: Vec::new(),
        size,
        fingerprint,
    })
}

fn compute_file_identity(path: &Path, size: u64, file: &File) -> Result<SourceIdentity> {
    let fingerprint = fingerprint_samples(
        size,
        None,
        b"relift-source-identity-v2",
        Some(path),
        false,
        |offset, len| read_sample(file, offset, len).map_err(|error| Error::io(offset, error)),
    )?;
    Ok(SourceIdentity {
        kind: SourceKind::Image,
        path: path.to_string_lossy().to_string(),
        device_id: None,
        storage_id: storage_id_from_file(file),
        backing_storage_ids: Vec::new(),
        size,
        fingerprint,
    })
}

/// Hash samples from the decoded media exposed by a virtual-disk reader.
///
/// Container UUIDs and geometry are not content identities: they can remain
/// unchanged when virtual sectors are modified. This fingerprint deliberately
/// uses a separate domain from the host file's fingerprint and propagates read
/// failures instead of falling back to a path-only identity.
pub(crate) fn derive_virtual_fingerprint<S: ReadOnlySource + ?Sized>(
    source: &S,
    format: &str,
) -> Result<String> {
    let domain = format!("relift-virtual-source-identity-v1:{format}");
    fingerprint_samples(
        source.len(),
        None,
        domain.as_bytes(),
        None,
        false,
        |offset, len| {
            let mut bytes = vec![0u8; len as usize];
            source.read_exact_at(offset, &mut bytes)?;
            Ok(bytes)
        },
    )
}

fn identity_block_indices(size: u64) -> Vec<u64> {
    let total_blocks = size.div_ceil(IDENTITY_BLOCK_SIZE);
    let sample_count = total_blocks.min(IDENTITY_MAX_BLOCKS);

    // For small sources, hash every block. For large sources, sample
    // logarithmically spaced blocks plus head/tail.
    if total_blocks <= IDENTITY_MAX_BLOCKS {
        (0..total_blocks).collect()
    } else {
        // Always include first and last block
        let mut indices = vec![0, total_blocks - 1];
        // Add logarithmically spaced blocks in between
        for i in 1..sample_count - 1 {
            // Use quadratic spacing to favor early and late regions
            let t = i as f64 / (sample_count - 1) as f64;
            let idx = ((total_blocks - 1) as f64 * t * t) as u64;
            if idx > 0 && idx < total_blocks - 1 {
                indices.push(idx);
            }
        }
        indices.sort_unstable();
        indices.dedup();
        indices
    }
}

/// Physical ranges read by the current raw-source identity algorithm.
///
/// Map-aware frontends use this before opening a raw device. If any range is
/// not rescued, they can refuse the open instead of discovering later that
/// identity sampling touched a known-bad or unfinished region.
pub fn identity_sample_ranges(size: u64) -> Vec<(u64, u64)> {
    identity_block_indices(size)
        .into_iter()
        .map(|block_idx| {
            let offset = block_idx * IDENTITY_BLOCK_SIZE;
            let length = (size - offset).min(IDENTITY_BLOCK_SIZE);
            (offset, length)
        })
        .collect()
}

/// Bounded head/tail samples from each selected domain run. Every returned
/// range is contained in a `+` run. The caller validates full map coverage and
/// source size before using these offsets on a raw handle.
fn domain_identity_sample_ranges(domain: &crate::mapfile::Mapfile) -> Vec<(u64, u64)> {
    let mut candidates = Vec::new();
    for run in domain
        .runs
        .iter()
        .filter(|run| run.status == crate::mapfile::MapRunStatus::Good)
    {
        let first = run.size.min(IDENTITY_BLOCK_SIZE);
        candidates.push((run.pos, first));
        let remaining = run.size - first;
        if remaining > 0 {
            let tail = remaining.min(IDENTITY_BLOCK_SIZE);
            candidates.push((run.pos + run.size - tail, tail));
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    if candidates.len() <= IDENTITY_MAX_BLOCKS as usize {
        return candidates;
    }

    // Match the whole-source sampler's bounded, deterministic quadratic spacing
    // without allocating one work item per domain chunk.
    let last = candidates.len() - 1;
    let sample_count = IDENTITY_MAX_BLOCKS as usize;
    let mut indices = vec![0usize, last];
    for i in 1..sample_count - 1 {
        let t = i as f64 / (sample_count - 1) as f64;
        let index = (last as f64 * t * t) as usize;
        if index > 0 && index < last {
            indices.push(index);
        }
    }
    indices.sort_unstable();
    indices.dedup();
    indices.into_iter().map(|index| candidates[index]).collect()
}

fn fingerprint_samples<F>(
    size: u64,
    device_id: Option<&str>,
    domain: &[u8],
    fallback_path: Option<&Path>,
    tolerate_unreadable: bool,
    read_sample: F,
) -> Result<String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>>,
{
    let ranges = identity_sample_ranges(size);
    fingerprint_sample_ranges(
        size,
        device_id,
        domain,
        fallback_path,
        tolerate_unreadable,
        &ranges,
        read_sample,
    )
}

#[allow(clippy::too_many_arguments)]
fn fingerprint_sample_ranges<F>(
    size: u64,
    device_id: Option<&str>,
    domain: &[u8],
    fallback_path: Option<&Path>,
    tolerate_unreadable: bool,
    ranges: &[(u64, u64)],
    mut read_sample: F,
) -> Result<String>
where
    F: FnMut(u64, u64) -> Result<Vec<u8>>,
{
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(size.to_le_bytes());
    if let Some(id) = device_id {
        hasher.update(id.as_bytes());
    }

    let mut hit_any = false;
    let mut degraded = false;
    for &(offset, len) in ranges {
        let block_idx = offset / IDENTITY_BLOCK_SIZE;
        match read_sample(offset, len) {
            Ok(bytes) => {
                let mut block_hasher = Sha256::new();
                block_hasher.update(b"relift-block-v1");
                block_hasher.update(block_idx.to_le_bytes());
                block_hasher.update(&bytes);
                hasher.update(block_hasher.finalize());
                hit_any = true;
            }
            Err(error) => {
                if tolerate_unreadable {
                    degraded = true;
                } else {
                    // Regular and virtual images must never acquire a normal
                    // identity from an incomplete sample set. Path fallback is
                    // reserved for the explicitly degraded raw-device policy.
                    return Err(error);
                }
            }
        }
    }

    if degraded {
        // A failing device must remain openable for imaging. Do not let a
        // sector becoming readable/unreadable later change its identity: raw
        // matching still requires the OS device ID and size. This is explicitly
        // a degraded-device identity, not a claim that sampled bytes matched.
        let mut stable = Sha256::new();
        stable.update(domain);
        stable.update(b"degraded-device-unreadable-samples");
        stable.update(size.to_le_bytes());
        if let Some(id) = device_id {
            stable.update(id.as_bytes());
        }
        return Ok(hex(&stable.finalize()));
    }
    if !hit_any {
        if let Some(path) = fallback_path {
            hasher.update(b"unreadable-sample");
            hasher.update(path.to_string_lossy().as_bytes());
        }
    }
    Ok(hex(&hasher.finalize()))
}

#[cfg(unix)]
pub(crate) fn storage_id_from_file(file: &File) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().ok()?;
    Some(format!("unix-dev:{}", meta.dev()))
}

#[cfg(windows)]
pub(crate) fn storage_id_from_file(file: &File) -> Option<String> {
    use std::os::windows::io::AsRawHandle;
    windows_volume_id(file.as_raw_handle())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn storage_id_from_file(_file: &File) -> Option<String> {
    None
}

#[cfg(unix)]
pub(crate) fn storage_id_from_path(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|meta| format!("unix-dev:{}", meta.dev()))
}

#[cfg(windows)]
pub(crate) fn storage_id_from_path(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated. Zero desired access requests metadata
    // only; backup semantics permits opening a directory handle.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let id = windows_volume_id(handle);
    // SAFETY: `handle` was successfully returned by CreateFileW above.
    unsafe {
        CloseHandle(handle);
    }
    id
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn storage_id_from_path(_path: &Path) -> Option<String> {
    None
}

#[cfg(windows)]
fn windows_volume_id(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the caller passes a valid open file or directory handle and
    // `info` is writable for the duration of the API call.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    (ok != 0).then(|| format!("windows-volume:{:08x}", info.dwVolumeSerialNumber))
}

fn read_sample(file: &File, offset: u64, len: u64) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len as usize];
    let mut done = 0usize;
    while done < buf.len() {
        let n = read_file_at(file, offset + done as u64, &mut buf[done..])?;
        if n == 0 {
            break;
        }
        done += n;
    }
    buf.truncate(done);
    Ok(buf)
}

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(windows)]
mod raw {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const ERROR_IO_PENDING: u32 = 997;
    const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
    const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;
    const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: *mut c_void,
    }

    impl Overlapped {
        fn at(offset: u64) -> Self {
            Self {
                internal: 0,
                internal_high: 0,
                offset: offset as u32,
                offset_high: (offset >> 32) as u32,
                event: std::ptr::null_mut(),
            }
        }
    }

    #[repr(C)]
    #[derive(Default)]
    struct DeviceNumber {
        device_type: u32,
        device_number: u32,
        partition_number: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct DiskGeometry {
        cylinders: i64,
        media_type: u32,
        tracks_per_cylinder: u32,
        sectors_per_track: u32,
        bytes_per_sector: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct DiskGeometryEx {
        geometry: DiskGeometry,
        disk_size: i64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: Handle,
        ) -> Handle;
        fn ReadFile(
            file: Handle,
            buffer: *mut u8,
            bytes_to_read: u32,
            bytes_read: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn GetOverlappedResult(
            file: Handle,
            overlapped: *mut Overlapped,
            bytes_transferred: *mut u32,
            wait: i32,
        ) -> i32;
        fn CloseHandle(object: Handle) -> i32;
        fn DeviceIoControl(
            device: Handle,
            control_code: u32,
            in_buffer: *mut c_void,
            in_size: u32,
            out_buffer: *mut c_void,
            out_size: u32,
            bytes_returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn GetLastError() -> u32;
    }

    pub struct RawInner {
        handle: Handle,
        sector_size: u32,
        len: u64,
    }

    // SAFETY: the handle refers to a kernel object that is safe to use from any
    // thread for positional (OVERLAPPED) reads. All mutable state is on the
    // stack per call; the handle itself is never mutated after open.
    unsafe impl Send for RawInner {}
    // SAFETY: see above. Concurrent positional reads are supported by the OS.
    unsafe impl Sync for RawInner {}

    impl Drop for RawInner {
        fn drop(&mut self) {
            if self.handle != INVALID_HANDLE_VALUE {
                // SAFETY: handle was returned by CreateFileW and is valid.
                unsafe {
                    CloseHandle(self.handle);
                }
            }
        }
    }

    fn last_error(context: &str) -> io::Error {
        let code = unsafe { GetLastError() };
        io::Error::new(
            io::Error::from_raw_os_error(code as i32).kind(),
            format!("{context}: {}", io::Error::from_raw_os_error(code as i32)),
        )
    }

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn open(path: &Path) -> crate::error::Result<(RawInner, u64, Option<String>)> {
        let w = wide(path);
        // SAFETY: `w` is NUL-terminated and valid for the duration of the call.
        let handle = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let e = last_error("open raw device read-only");
            return Err(crate::error::Error::Io {
                offset: 0,
                source: e,
            });
        }

        let mut len = 0i64;
        let mut returned = 0u32;
        // SAFETY: the output buffer is a valid i64 and the handle is open.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_DISK_GET_LENGTH_INFO,
                std::ptr::null_mut(),
                0,
                &mut len as *mut i64 as *mut c_void,
                std::mem::size_of::<i64>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        let mut sector_size = 512u32;
        let mut geom = DiskGeometryEx::default();
        // SAFETY: `geom` is a correctly sized output buffer for this IOCTL.
        let geom_ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                std::ptr::null_mut(),
                0,
                &mut geom as *mut DiskGeometryEx as *mut c_void,
                std::mem::size_of::<DiskGeometryEx>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if geom_ok != 0 {
            if geom.geometry.bytes_per_sector >= 512 {
                sector_size = geom.geometry.bytes_per_sector;
            }
            if len <= 0 || ok == 0 {
                len = geom.disk_size;
            }
        }
        // A successful geometry query is a valid fallback when GET_LENGTH_INFO
        // fails; do not require the earlier ioctl to have succeeded as well.
        if len <= 0 {
            // SAFETY: handle is valid.
            unsafe {
                CloseHandle(handle);
            }
            return Err(crate::error::Error::invalid(
                "could not determine device length; is this a valid raw device path?",
            ));
        }

        let mut dev = DeviceNumber::default();
        // SAFETY: `dev` is a valid output buffer for this IOCTL.
        let dev_ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_GET_DEVICE_NUMBER,
                std::ptr::null_mut(),
                0,
                &mut dev as *mut DeviceNumber as *mut c_void,
                std::mem::size_of::<DeviceNumber>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        let device_id = if dev_ok != 0 {
            Some(format!(
                "disk:{}:part:{}:type:{}",
                dev.device_number, dev.partition_number, dev.device_type
            ))
        } else {
            None
        };

        Ok((
            RawInner {
                handle,
                sector_size,
                len: len as u64,
            },
            len as u64,
            device_id,
        ))
    }

    impl RawInner {
        pub fn sector_size(&self) -> u32 {
            self.sector_size
        }

        /// Read sector-aligned bytes into `out`. Every `ReadFile` request must
        /// be a multiple of the device sector size; Windows volume handles are
        /// unbuffered and reject unaligned offsets/lengths with
        /// `ERROR_INVALID_PARAMETER` (os error 87).
        fn read_aligned(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
            let sector = (self.sector_size.max(1)) as usize;
            let mut total = 0usize;
            while total < out.len() {
                let at = offset + total as u64;
                let chunk = (out.len() - total).min(1 << 20);
                let chunk = (chunk / sector) * sector;
                if chunk == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "raw read window is smaller than one sector",
                    ));
                }
                let mut ov = Overlapped::at(at);
                let mut transferred = 0u32;
                // SAFETY: the handle is valid, the buffer is writable for
                // `chunk` bytes, and `ov` is a valid OVERLAPPED on the stack.
                let ok = unsafe {
                    ReadFile(
                        self.handle,
                        out[total..].as_mut_ptr(),
                        chunk as u32,
                        std::ptr::null_mut(),
                        &mut ov,
                    )
                };
                if ok == 0 {
                    let code = unsafe { GetLastError() };
                    if code != ERROR_IO_PENDING {
                        return Err(io::Error::from_raw_os_error(code as i32));
                    }
                }
                // SAFETY: `ov` belongs to the pending I/O and the handle is valid.
                let wait =
                    unsafe { GetOverlappedResult(self.handle, &mut ov, &mut transferred, 1) };
                if wait == 0 {
                    let code = unsafe { GetLastError() };
                    return Err(io::Error::from_raw_os_error(code as i32));
                }
                if transferred == 0 {
                    break;
                }
                total += transferred as usize;
            }
            Ok(total)
        }

        pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() || offset >= self.len {
                return Ok(0);
            }
            let sector = u64::from(self.sector_size.max(1));
            // Only complete sectors are addressable on an unbuffered device.
            let limit = self.len - self.len % sector;
            if offset >= limit {
                return Ok(0);
            }
            let want = (limit.min(offset + buf.len() as u64) - offset) as usize;
            let start = offset - offset % sector;
            let end = (offset + want as u64).div_ceil(sector) * sector;
            if start == offset && want as u64 % sector == 0 {
                // Fast path: the caller's range is already sector-aligned.
                return self.read_aligned(offset, &mut buf[..want]);
            }
            // Unaligned window: read the enclosing sector range into a
            // temporary buffer and copy out the requested bytes.
            let mut tmp = vec![0u8; (end - start) as usize];
            let read = self.read_aligned(start, &mut tmp)?;
            let skip = (offset - start) as usize;
            let available = read.saturating_sub(skip);
            let n = available.min(want);
            buf[..n].copy_from_slice(&tmp[skip..skip + n]);
            Ok(n)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn open_test_file(path: &Path) -> RawInner {
            let w = wide(path);
            // SAFETY: `w` is NUL-terminated and valid for the call. The test
            // handle is closed by RawInner::drop.
            let handle = unsafe {
                CreateFileW(
                    w.as_ptr(),
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null_mut(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    std::ptr::null_mut(),
                )
            };
            assert_ne!(handle, INVALID_HANDLE_VALUE);
            let len = std::fs::metadata(path).unwrap().len();
            RawInner {
                handle,
                sector_size: 512,
                len,
            }
        }

        #[test]
        fn raw_reads_align_every_underlying_request_to_the_sector_size() {
            let dir = std::env::temp_dir().join(format!("relift-raw-align-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("pattern.bin");
            let len = 2 * 1024 * 1024 + 300u64;
            let data: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(37) >> 3) as u8).collect();
            std::fs::write(&path, &data).unwrap();
            let raw = open_test_file(&path);

            assert_eq!(raw.read_at(0, &mut []).unwrap(), 0);
            // Unaligned offset and length.
            let mut buf = vec![0u8; 1000];
            assert_eq!(raw.read_at(100, &mut buf).unwrap(), 1000);
            assert_eq!(&buf[..], &data[100..1100]);
            // Two bytes spanning a sector boundary.
            let mut tiny = [0u8; 2];
            assert_eq!(raw.read_at(511, &mut tiny).unwrap(), 2);
            assert_eq!(&tiny, &data[511..513]);
            // More than one internal 1 MiB chunk.
            let mut big = vec![0u8; 1_500_001];
            assert_eq!(raw.read_at(37, &mut big).unwrap(), big.len());
            assert_eq!(&big[..], &data[37..37 + big.len()]);
            // The non-sector-multiple tail is not addressable; only complete
            // sectors are returned, and a read at the limit yields EOF.
            let sector_len = len - len % 512;
            let mut tail = vec![0u8; 4096];
            assert_eq!(raw.read_at(sector_len - 10, &mut tail).unwrap(), 10);
            assert_eq!(
                &tail[..10],
                &data[sector_len as usize - 10..sector_len as usize]
            );
            assert_eq!(raw.read_at(sector_len, &mut tail).unwrap(), 0);
            assert_eq!(raw.read_at(len + 100, &mut tail).unwrap(), 0);

            std::fs::remove_file(&path).ok();
            std::fs::remove_dir_all(&dir).ok();
        }
    }
}

#[cfg(unix)]
mod raw {
    use std::fs::{self, File};
    use std::io::{self, Seek, SeekFrom};
    use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
    #[cfg(target_os = "linux")]
    use std::os::unix::io::AsRawFd;
    use std::path::Path;
    #[cfg(target_os = "linux")]
    use std::path::PathBuf;

    #[derive(Debug)]
    pub struct RawInner {
        file: File,
        sector_size: u32,
    }

    pub fn open(path: &Path) -> crate::error::Result<(RawInner, u64, Option<String>)> {
        let file = File::open(path).map_err(|e| crate::error::Error::Io {
            offset: 0,
            source: e,
        })?;
        let mut f = file.try_clone().map_err(|e| crate::error::Error::Io {
            offset: 0,
            source: e,
        })?;
        let len = f
            .seek(SeekFrom::End(0))
            .map_err(|e| crate::error::Error::Io {
                offset: 0,
                source: e,
            })?;
        if len == 0 {
            return Err(crate::error::Error::invalid(
                "device reports zero length; pass the disk (e.g. /dev/sdb) rather than a partition \
                 if your platform needs that",
            ));
        }
        let meta = file.metadata().map_err(|e| crate::error::Error::Io {
            offset: 0,
            source: e,
        })?;
        // Query the real logical sector size instead of assuming 512, so 4 Kn
        // devices are handled correctly; fall back to 512 when the platform
        // cannot report it.
        let sector_size = logical_sector_size(&file).unwrap_or(512);
        // The device identity never uses the path: a different disk reusing
        // the same node path must be rejected by `ensure_same_source`.
        let device_id = unix_device_id(&meta);
        Ok((RawInner { file, sector_size }, len, device_id))
    }

    /// Stable OS identity for a Unix device node: rdev major:minor plus a
    /// device serial/WWN when sysfs exposes one. Regular files (used by tests
    /// and by unusual /dev entries) get a dev:ino identity so the identity
    /// still follows the file, not its name.
    pub fn unix_device_id(meta: &fs::Metadata) -> Option<String> {
        let ft = meta.file_type();
        if ft.is_block_device() || ft.is_char_device() {
            let rdev = meta.rdev() as libc::dev_t;
            let major = libc::major(rdev) as u64;
            let minor = libc::minor(rdev) as u64;
            let kind = if ft.is_block_device() { "blk" } else { "chr" };
            let mut id = format!("unix-{kind}:{major}:{minor}");
            if let Some(serial) = linux_device_serial(major, minor) {
                id.push(':');
                id.push_str(&serial);
            }
            Some(id)
        } else {
            Some(format!("unix-file:{}:{}", meta.dev(), meta.ino()))
        }
    }

    /// Logical sector size via BLKSSZGET on Linux block devices.
    #[cfg(target_os = "linux")]
    fn logical_sector_size(file: &File) -> Option<u32> {
        let mut size: libc::c_int = 0;
        // SAFETY: the fd is a valid open file and `size` points to a writable
        // c_int for the duration of the call.
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::BLKSSZGET, &mut size) } == 0 && size >= 512
        {
            Some(size as u32)
        } else {
            None
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn logical_sector_size(_file: &File) -> Option<u32> {
        None
    }

    /// Best-effort stable serial/WWN from sysfs for a `major:minor` node.
    /// For partitions the parent directory is the whole disk, so both the
    /// node and its parent are probed.
    #[cfg(target_os = "linux")]
    fn linux_device_serial(major: u64, minor: u64) -> Option<String> {
        let node = Path::new("/sys/dev/block").join(format!("{major}:{minor}"));
        let canonical = fs::canonicalize(&node).ok()?;
        let mut dirs: Vec<PathBuf> = vec![canonical.clone()];
        if let Some(parent) = canonical.parent() {
            dirs.push(parent.to_path_buf());
        }
        for dir in dirs {
            for rel in ["wwid", "device/serial", "device/unique_number"] {
                if let Ok(text) = fs::read_to_string(dir.join(rel)) {
                    let cleaned: String = text
                        .trim()
                        .chars()
                        .filter(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.' | ' ')
                        })
                        .collect();
                    if !cleaned.is_empty() {
                        return Some(format!("{}:{}", rel.replace('/', "_"), cleaned));
                    }
                }
            }
        }
        None
    }

    #[cfg(not(target_os = "linux"))]
    fn linux_device_serial(_major: u64, _minor: u64) -> Option<String> {
        None
    }

    impl RawInner {
        pub fn sector_size(&self) -> u32 {
            self.sector_size
        }

        pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.file.read_at(buf, offset)
        }
    }
}

#[cfg(not(any(windows, unix)))]
mod raw {
    use std::io;
    use std::path::Path;

    #[derive(Debug)]
    pub struct RawInner;

    pub fn open(_path: &Path) -> crate::error::Result<(RawInner, u64, Option<String>)> {
        Err(crate::error::Error::unsupported(
            "raw device access is not implemented on this platform",
        ))
    }

    impl RawInner {
        pub fn sector_size(&self) -> u32 {
            512
        }
        pub fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn source_identity_matches_moved_images_but_checks_kind_and_raw_device_id() {
        let image = SourceIdentity {
            kind: SourceKind::Image,
            path: "old/location.img".into(),
            device_id: None,
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 4096,
            fingerprint: "same-image".into(),
        };
        let moved_image = SourceIdentity {
            path: "new/location.img".into(),
            ..image.clone()
        };
        assert!(ensure_same_source(&image, &moved_image).is_ok());

        let raw = SourceIdentity {
            kind: SourceKind::RawDevice,
            path: "\\\\.\\PhysicalDrive1".into(),
            device_id: Some("disk:1:part:0:type:7".into()),
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 4096,
            fingerprint: "same-sampled-bytes".into(),
        };
        let wrong_kind = SourceIdentity {
            kind: SourceKind::Image,
            ..raw.clone()
        };
        assert!(matches!(
            ensure_same_source(&raw, &wrong_kind),
            Err(Error::SourceMismatch(_))
        ));

        let other_device = SourceIdentity {
            path: "\\\\.\\PhysicalDrive2".into(),
            device_id: Some("disk:2:part:0:type:7".into()),
            ..raw.clone()
        };
        assert!(matches!(
            ensure_same_source(&raw, &other_device),
            Err(Error::SourceMismatch(message)) if message.contains("device identifier")
        ));

        let unidentified_raw = SourceIdentity {
            device_id: None,
            ..raw.clone()
        };
        assert!(matches!(
            ensure_raw_device_identified(&unidentified_raw),
            Err(Error::SourceMismatch(message)) if message.contains("did not provide")
        ));
        assert!(matches!(
            ensure_same_source(&unidentified_raw, &raw),
            Err(Error::SourceMismatch(message)) if message.contains("unavailable")
        ));
    }

    #[test]
    fn degraded_raw_identity_is_stable_but_still_device_scoped() {
        let first = fingerprint_samples(8192, Some("disk-1"), b"test-raw", None, true, |_, _| {
            Err(Error::PlainIo(std::io::Error::other("bad sector")))
        })
        .unwrap();
        let second = fingerprint_samples(
            8192,
            Some("disk-1"),
            b"test-raw",
            None,
            true,
            |offset, len| {
                if offset == 0 {
                    Err(Error::PlainIo(std::io::Error::other("bad sector")))
                } else {
                    Ok(vec![0x5A; len as usize])
                }
            },
        )
        .unwrap();
        assert_eq!(first, second);
        let other_device =
            fingerprint_samples(8192, Some("disk-2"), b"test-raw", None, true, |_, _| {
                Err(Error::PlainIo(std::io::Error::other("bad sector")))
            })
            .unwrap();
        assert_ne!(first, other_device);
        assert!(
            fingerprint_samples(8192, None, b"test-virtual", None, false, |_, _| Err(
                Error::PlainIo(std::io::Error::other("bad sector"))
            ),)
            .is_err()
        );
    }

    #[test]
    fn regular_image_identity_propagates_partial_sample_failures() {
        let path = Path::new("evidence.img");
        let error = fingerprint_samples(
            2 * IDENTITY_BLOCK_SIZE,
            None,
            b"test-image",
            Some(path),
            false,
            |offset, len| {
                if offset == 0 {
                    Ok(vec![0xA5; len as usize])
                } else {
                    Err(Error::PlainIo(std::io::Error::other(
                        "injected read failure",
                    )))
                }
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("injected read failure"));
    }

    #[test]
    fn explicit_identity_ranges_preserve_the_legacy_whole_source_fingerprint() {
        let size = 3 * IDENTITY_BLOCK_SIZE + 17;
        let read = |offset: u64, len: u64| {
            Ok((0..len)
                .map(|index| ((offset + index) % 251) as u8)
                .collect::<Vec<u8>>())
        };
        let legacy =
            fingerprint_samples(size, Some("disk"), b"identity-test", None, false, read).unwrap();
        let ranges = identity_sample_ranges(size);
        let explicit = fingerprint_sample_ranges(
            size,
            Some("disk"),
            b"identity-test",
            None,
            false,
            &ranges,
            read,
        )
        .unwrap();
        assert_eq!(legacy, explicit);
    }

    #[test]
    fn domain_identity_samples_are_bounded_and_never_leave_good_runs() {
        let mut runs = Vec::new();
        let mut pos = 0u64;
        for index in 0..2500 {
            let good_size = if index == 0 { 200_000 } else { 1024 };
            runs.push(crate::mapfile::MapRun {
                pos,
                size: good_size,
                status: crate::mapfile::MapRunStatus::Good,
            });
            pos += good_size;
            runs.push(crate::mapfile::MapRun {
                pos,
                size: 512,
                status: crate::mapfile::MapRunStatus::Unknown,
            });
            pos += 512;
        }
        let domain = crate::mapfile::Mapfile {
            runs,
            ..Default::default()
        };
        crate::mapfile::validate_runs(&domain.runs, pos).unwrap();
        let samples = domain_identity_sample_ranges(&domain);
        assert!(samples.len() <= IDENTITY_MAX_BLOCKS as usize);
        assert!(!samples.is_empty());
        for (offset, length) in samples {
            assert!(length > 0 && length <= IDENTITY_BLOCK_SIZE);
            assert!(domain.runs.iter().any(|run| {
                run.status == crate::mapfile::MapRunStatus::Good
                    && offset >= run.pos
                    && offset + length <= run.pos + run.size
            }));
        }
    }

    #[test]
    fn file_source_is_bounded_and_read_only() {
        let dir = std::env::temp_dir().join(format!("relift-src-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample.img");
        let mut f = File::create(&path).unwrap();
        f.write_all(&[0xAA; 4096]).unwrap();
        drop(f);

        let src = FileSource::open(&path).unwrap();
        assert_eq!(src.len(), 4096);
        let mut buf = [0u8; 16];
        assert_eq!(src.read_at(4090, &mut buf).unwrap(), 6);
        assert_eq!(src.read_at(4096, &mut buf).unwrap(), 0);
        assert_eq!(src.read_at(0, &mut []).unwrap(), 0);
        assert_eq!(src.identity().kind, SourceKind::Image);
        assert_eq!(src.identity().fingerprint.len(), 64);
    }

    #[test]
    fn file_source_records_handle_volume_and_reads_legacy_identity_json() {
        let path =
            std::env::temp_dir().join(format!("relift-storage-id-{}.img", std::process::id()));
        std::fs::write(&path, b"opened image").unwrap();
        let source = FileSource::open(&path).unwrap();
        let identity = source.identity();
        #[cfg(any(unix, windows))]
        assert!(identity.storage_id.is_some());

        let mut legacy = serde_json::to_value(&identity).unwrap();
        legacy.as_object_mut().unwrap().remove("storage_id");
        let decoded: SourceIdentity = serde_json::from_value(legacy).unwrap();
        assert_eq!(decoded.storage_id, None);
        assert_eq!(decoded.fingerprint, identity.fingerprint);
        let _ = std::fs::remove_file(path);
    }

    #[cfg(unix)]
    #[test]
    fn raw_source_identity_follows_the_file_not_the_path() {
        let dir = std::env::temp_dir().join(format!(
            "relift-rawid-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("device-a");
        std::fs::write(&a, b"aaaa").unwrap();
        let hard = dir.join("device-b");
        std::fs::hard_link(&a, &hard).unwrap();
        let link = dir.join("device-link");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        let other = dir.join("device-c");
        std::fs::write(&other, b"cccc").unwrap();

        let id_a = raw::unix_device_id(&std::fs::metadata(&a).unwrap()).unwrap();
        // Hard links and symlinks to the same file produce the same identity;
        // the path itself is never part of it.
        assert!(!id_a.contains("device-a"));
        assert_eq!(
            id_a,
            raw::unix_device_id(&std::fs::metadata(&hard).unwrap()).unwrap()
        );
        assert_eq!(
            id_a,
            raw::unix_device_id(&std::fs::metadata(&link).unwrap()).unwrap()
        );
        let id_c = raw::unix_device_id(&std::fs::metadata(&other).unwrap()).unwrap();
        assert_ne!(id_a, id_c);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn raw_source_fingerprint_detects_replaced_content_at_the_same_path() {
        let dir = std::env::temp_dir().join(format!(
            "relift-rawfp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // Three 64 KiB identity blocks so every block is sampled.
        let path = dir.join("disk");
        std::fs::write(&path, vec![0u8; 3 * 64 * 1024]).unwrap();

        // A regular file stands in for the device node: the identity path is
        // the same code RawDeviceSource uses for block devices.
        let first = RawDeviceSource::open(&path).unwrap();
        assert_eq!(first.identity().kind, SourceKind::RawDevice);
        assert!(first.identity().device_id.is_some());
        assert_eq!(first.sector_size(), 512);

        // Same path, same size, completely different content in one sampled
        // block: the fingerprint must change and a stale session must be
        // refused.
        let mut bytes = vec![0u8; 3 * 64 * 1024];
        bytes[64 * 1024..64 * 1024 + 16].copy_from_slice(&[0xFF; 16]);
        std::fs::write(&path, &bytes).unwrap();
        let second = RawDeviceSource::open(&path).unwrap();

        assert_eq!(first.identity().size, second.identity().size);
        assert_eq!(first.identity().device_id, second.identity().device_id);
        assert_ne!(first.identity().fingerprint, second.identity().fingerprint);
        assert!(matches!(
            ensure_same_source(&first.identity(), &second.identity()),
            Err(Error::SourceMismatch(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncated_reads_error() {
        let dir = std::env::temp_dir().join(format!("relift-src2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample2.img");
        std::fs::write(&path, [0u8; 8]).unwrap();
        let src = FileSource::open(&path).unwrap();
        let mut buf = [0u8; 16];
        assert!(matches!(
            src.read_exact_at(0, &mut buf),
            Err(Error::UnexpectedEof { .. })
        ));
    }

    #[test]
    fn device_detection_is_explicit() {
        #[cfg(windows)]
        {
            assert!(looks_like_device(Path::new(r"\\.\PhysicalDrive0")));
            assert!(!looks_like_device(Path::new(r"C:\image.dd")));
        }
        #[cfg(not(windows))]
        {
            assert!(looks_like_device(Path::new("/dev/sda")));
            assert!(!looks_like_device(Path::new("/tmp/image.dd")));
        }
    }

    #[test]
    fn read_at_tolerant_handles_eof() {
        let dir = std::env::temp_dir().join(format!("relift-src-tol-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample_tol.img");
        std::fs::write(&path, [0xAA; 100]).unwrap();
        let src = FileSource::open(&path).unwrap();

        // Read past EOF
        let mut buf = vec![0u8; 200];
        let (read, unreadable) = src.read_at_tolerant(0, &mut buf).unwrap();
        assert_eq!(read, 100);
        assert!(unreadable.is_empty());
        assert_eq!(buf[..100], [0xAA; 100]);
        assert_eq!(buf[100..], [0u8; 100]);

        // Read starting past EOF
        let mut buf = vec![0u8; 50];
        let (read, unreadable) = src.read_at_tolerant(150, &mut buf).unwrap();
        assert_eq!(read, 0);
        assert!(unreadable.is_empty());
    }

    #[test]
    fn read_vec_tolerant_works() {
        let dir = std::env::temp_dir().join(format!("relift-src-vec-tol-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample_vec_tol.img");
        std::fs::write(&path, [0xBB; 500]).unwrap();
        let src = FileSource::open(&path).unwrap();

        let (data, unreadable) = src.read_vec_tolerant(100, 300).unwrap();
        assert_eq!(data.len(), 300);
        assert!(unreadable.is_empty());
        assert_eq!(data, vec![0xBB; 300]);

        // Read past EOF
        let (data, unreadable) = src.read_vec_tolerant(400, 200).unwrap();
        assert_eq!(data.len(), 100);
        assert!(unreadable.is_empty());
        assert_eq!(data, vec![0xBB; 100]);
    }

    #[test]
    fn virtual_fingerprint_depends_on_decoded_content_not_container_metadata() {
        let original = BufferSource::new((0..8192).map(|index| index as u8).collect::<Vec<_>>());
        let first = derive_virtual_fingerprint(&original, "test").unwrap();
        let same = derive_virtual_fingerprint(&original, "test").unwrap();
        assert_eq!(first, same);

        let mut changed_bytes = original.as_slice().to_vec();
        changed_bytes[4096] ^= 0xFF;
        let changed = BufferSource::new(changed_bytes);
        assert_ne!(first, derive_virtual_fingerprint(&changed, "test").unwrap());
        assert_ne!(
            first,
            derive_virtual_fingerprint(&original, "other-format").unwrap()
        );
    }

    #[test]
    fn read_vec_enforces_allocation_cap_and_exact_length() {
        let source = BufferSource::new(vec![0xA5; 128]);
        assert!(source.read_vec(0, MAX_BUFFERED_READ + 1).is_err());
        assert!(source.read_vec(120, 16).is_err());
        assert_eq!(source.read_vec(120, 8).unwrap(), vec![0xA5; 8]);
        assert!(source.read_vec(128, 0).unwrap().is_empty());
    }
}
