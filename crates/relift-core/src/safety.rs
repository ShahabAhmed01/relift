//! Destination safety and filename sanitization.
//!
//! Two independent rules are enforced here:
//!
//! 1. Recovery output must not be written back onto the evidence media. For a
//!    disk image this means a different storage volume. For a raw device it
//!    means a volume on a different physical disk. Both checks fail closed if
//!    the platform cannot establish the relationship.
//! 2. Names from damaged filesystems are untrusted. Every output component is
//!    sanitized, reserved device names are escaped, traversal components are
//!    removed, and the final path is confined to the destination root.

use std::ffi::OsString;
use std::fs;
use std::fs::File;
use std::path::{Component, Path, PathBuf};

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions as CapabilityOpenOptions};
#[cfg(any(target_os = "linux", test))]
use std::collections::HashSet;

use crate::error::{Error, Result};
use crate::source::{SourceIdentity, SourceKind};

/// Maximum length (in bytes) of one sanitized path component.
pub const MAX_COMPONENT_BYTES: usize = 100;
/// Maximum number of directories preserved from a recovered path.
pub const MAX_PATH_DEPTH: usize = 12;

/// Validate a destination directory and prove it is separate from the source.
///
/// The directory must already exist. It is canonicalized before checks. For
/// image files the source and destination storage volumes are compared. For
/// raw devices the platform-specific physical-disk mapping is verified. Both
/// checks fail closed when storage cannot be identified.
pub fn validate_destination(source: &SourceIdentity, dest: &Path) -> Result<PathBuf> {
    let meta = fs::metadata(dest).map_err(|e| {
        Error::UnsafeDestination(format!(
            "destination {} is not accessible: {e}",
            dest.display()
        ))
    })?;
    if !meta.is_dir() {
        return Err(Error::UnsafeDestination(format!(
            "destination {} is not a directory",
            dest.display()
        )));
    }
    let canonical = fs::canonicalize(dest).map_err(|e| {
        Error::UnsafeDestination(format!(
            "could not canonicalize destination {}: {e}",
            dest.display()
        ))
    })?;

    match source.kind {
        SourceKind::Image => {
            image_destination_is_separate(source, &canonical)?;
        }
        SourceKind::RawDevice => {
            raw_destination_is_separate(&source.path, &canonical)?;
        }
    }
    Ok(canonical)
}

fn image_destination_is_separate(source: &SourceIdentity, destination: &Path) -> Result<()> {
    // Test-only sources use this URI to model a separately mounted evidence
    // volume. It is not accepted by FileSource and does not exist in release
    // builds; safety tests use ordinary paths to exercise the real resolver.
    #[cfg(test)]
    if source.path.starts_with("test-volume://") {
        return Ok(());
    }

    // Every backing file of the source contributes its volume: multi-segment
    // images (EWF sets, backing chains) can span several volumes and output
    // must be rejected on any of them.
    let mut source_volumes: Vec<&str> = Vec::new();
    if let Some(id) = source.storage_id.as_deref() {
        source_volumes.push(id);
    }
    for id in &source.backing_storage_ids {
        if !source_volumes.contains(&id.as_str()) {
            source_volumes.push(id);
        }
    }
    if source_volumes.is_empty() {
        return Err(Error::UnsafeDestination(format!(
            "the opened image source {} has no supported storage-volume identifier; refusing to write",
            source.path
        )));
    }
    let destination_volume = crate::source::storage_id_from_path(destination).ok_or_else(|| {
        Error::UnsafeDestination(format!(
            "the storage volume for destination {} cannot be identified; refusing to write",
            destination.display()
        ))
    })?;
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (&source_volumes, &destination_volume);
        return Err(Error::UnsafeDestination(format!(
            "image source and destination volume separation is not implemented on this platform ({} -> {})",
            source.path,
            destination.display()
        )));
    }

    if source_volumes
        .iter()
        .any(|volume| *volume == destination_volume)
    {
        return Err(Error::UnsafeDestination(format!(
            "destination {} is on the same storage volume as evidence image {}; choose a destination on a different volume",
            destination.display(),
            source.path
        )));
    }
    Ok(())
}

/// Validate a destination path without creating it. If some trailing
/// directories do not exist yet, the nearest existing ancestor is checked
/// against the source and the missing suffix is returned as an absolute path.
/// This is used by dry runs, which must not create directories as a side
/// effect.
pub fn validate_destination_path(source: &SourceIdentity, dest: &Path) -> Result<PathBuf> {
    let absolute = absolute_path(dest)?;
    let mut existing = absolute.as_path();
    loop {
        match fs::metadata(existing) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(Error::UnsafeDestination(format!(
                        "destination {} is not a directory",
                        existing.display()
                    )));
                }
                let canonical = validate_destination(source, existing)?;
                let suffix = absolute.strip_prefix(existing).map_err(|_| {
                    Error::UnsafeDestination(format!(
                        "could not resolve destination path {}",
                        absolute.display()
                    ))
                })?;
                return Ok(canonical.join(suffix));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                existing = existing.parent().ok_or_else(|| {
                    Error::UnsafeDestination(format!(
                        "destination {} has no existing parent directory",
                        absolute.display()
                    ))
                })?;
            }
            Err(error) => {
                return Err(Error::UnsafeDestination(format!(
                    "could not inspect destination {}: {error}",
                    existing.display()
                )));
            }
        }
    }
}

/// Create a destination directory only after proving its existing parent is
/// separate from the evidence source. Missing path components are created
/// relative to retained directory handles without following symlinks.
pub fn ensure_destination_directory(source: &SourceIdentity, dest: &Path) -> Result<PathBuf> {
    let absolute = absolute_path(dest)?;
    match fs::metadata(&absolute) {
        Ok(meta) if meta.is_dir() => return validate_destination(source, &absolute),
        Ok(_) => {
            return Err(Error::UnsafeDestination(format!(
                "destination {} is not a directory",
                absolute.display()
            )))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(Error::UnsafeDestination(format!(
                "could not inspect destination {}: {error}",
                absolute.display()
            )))
        }
    }

    let parent = absolute.parent().ok_or_else(|| {
        Error::UnsafeDestination(format!(
            "destination {} has no parent directory",
            absolute.display()
        ))
    })?;
    let safe_parent = ensure_destination_directory(source, parent)?;
    let name = absolute.file_name().ok_or_else(|| {
        Error::UnsafeDestination(format!(
            "destination {} does not name a directory",
            absolute.display()
        ))
    })?;
    let root = DestinationDirectory::open(&safe_parent)?;
    let (created, ancestors) = root.open_or_create_parent(Path::new(name))?;
    drop(created);
    drop(ancestors);

    let created_path = safe_parent.join(name);
    validate_destination(source, &created_path)
}

/// A file opened for auxiliary (non-recovery) output — reports, HTML entropy
/// pages, timelines — after the full destination preflight. The parent
/// directory was proven separate from the evidence source, the requested path
/// was rejected if it names the source file itself (including symlink and
/// hard-link aliases), and the final entry was created without following
/// symlinks and without replacing anything that already existed.
pub struct AuxiliaryFile {
    /// Canonical path of the created file.
    pub path: PathBuf,
    /// Open, writable handle to the new (empty) file.
    pub file: File,
}

/// A validated auxiliary output directory with an anchored handle, so report
/// files created inside it cannot be redirected through a changed symlink.
pub struct AuxiliaryDirectory {
    path: PathBuf,
    inner: DestinationDirectory,
}

impl std::fmt::Debug for AuxiliaryFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuxiliaryFile")
            .field("path", &self.path)
            .finish()
    }
}

impl std::fmt::Debug for AuxiliaryDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuxiliaryDirectory")
            .field("path", &self.path)
            .finish()
    }
}

impl AuxiliaryDirectory {
    /// Canonical path of the validated output directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Create one new file below the validated directory. An existing entry is
    /// never replaced and a symlink is never followed.
    pub fn create_new_file(&self, relative: &Path) -> Result<AuxiliaryFile> {
        let mut created = self.inner.create_new_file(relative)?;
        let file = created.file.take().ok_or_else(|| {
            Error::Other("new auxiliary file did not contain an open handle".into())
        })?;
        Ok(AuxiliaryFile {
            path: created.path,
            file,
        })
    }
}

/// Create one auxiliary output file at `path` with evidence-safety checks.
///
/// Unlike recovery output this creates at most the file itself (plus missing
/// parent directories), never overwrites an existing entry, and refuses any
/// path that resolves to the evidence source file. Missing parents are created
/// only after their nearest existing ancestor was proven separate from the
/// source.
pub fn create_auxiliary_file(source: &SourceIdentity, path: &Path) -> Result<AuxiliaryFile> {
    let absolute = absolute_path(path)?;
    reject_source_alias(source, &absolute)?;
    let parent = absolute.parent().ok_or_else(|| {
        Error::UnsafeDestination(format!(
            "output {} has no parent directory",
            absolute.display()
        ))
    })?;
    let canonical_parent = ensure_destination_directory(source, parent)?;
    let name = absolute.file_name().ok_or_else(|| {
        Error::UnsafeDestination(format!(
            "output {} does not name a file",
            absolute.display()
        ))
    })?;
    let candidate = canonical_parent.join(name);
    // Re-check after parent resolution: a symlinked parent must not turn the
    // output path into an alias of the source file.
    reject_source_alias(source, &candidate)?;
    let dir = AuxiliaryDirectory {
        path: canonical_parent.clone(),
        inner: DestinationDirectory::open(&canonical_parent)?,
    };
    dir.create_new_file(Path::new(name)).map_err(|error| match error {
        Error::Io { source: io_error, .. }
            if io_error.kind() == std::io::ErrorKind::AlreadyExists =>
        {
            Error::UnsafeDestination(format!(
                "output {} already exists; refusing to overwrite it — remove it first or choose a new path",
                candidate.display()
            ))
        }
        other => other,
    })
}

/// Test-only version that bypasses destination volume separation check.
/// This function is only exported in test builds.
pub fn create_auxiliary_file_for_test(path: &Path) -> Result<AuxiliaryFile> {
    let absolute = absolute_path(path)?;
    let parent = absolute.parent().ok_or_else(|| {
        Error::UnsafeDestination(format!(
            "output {} has no parent directory",
            absolute.display()
        ))
    })?;
    let canonical_parent = fs::canonicalize(parent)?;
    std::fs::create_dir_all(&canonical_parent)?;
    let dir = DestinationDirectory::open(&canonical_parent)?;
    let file_name = absolute.file_name().ok_or_else(|| {
        Error::UnsafeDestination(format!(
            "output {} does not name a file",
            absolute.display()
        ))
    })?;
    let mut created = dir.create_new_file(Path::new(file_name))?;
    let file = created
        .file
        .take()
        .ok_or_else(|| Error::Other("new auxiliary file did not contain an open handle".into()))?;
    Ok(AuxiliaryFile {
        path: created.path,
        file,
    })
}

/// Validate an auxiliary output directory (creating missing components only
/// after proving the nearest existing ancestor separate from the source) and
/// return an anchored handle for creating report files inside it.
pub fn open_auxiliary_directory(source: &SourceIdentity, dir: &Path) -> Result<AuxiliaryDirectory> {
    let canonical = ensure_destination_directory(source, dir)?;
    Ok(AuxiliaryDirectory {
        path: canonical.clone(),
        inner: DestinationDirectory::open(&canonical)?,
    })
}

/// Refuse an output path that names the evidence source itself, directly or
/// through a symlink/hard-link alias.
fn reject_source_alias(source: &SourceIdentity, out: &Path) -> Result<()> {
    let source_path = Path::new(&source.path);
    // Canonical comparison catches symlinks when both paths exist.
    if let (Ok(out_canon), Ok(source_canon)) =
        (fs::canonicalize(out), fs::canonicalize(source_path))
    {
        if out_canon == source_canon {
            return Err(source_alias_error(source, out));
        }
    }
    // File-identity comparison catches hard links, which canonicalization
    // does not reveal.
    if same_file(out, source_path) {
        return Err(source_alias_error(source, out));
    }
    // The output may not exist yet; compare its nearest existing ancestor plus
    // the file name so a symlinked parent cannot alias the source either.
    if fs::metadata(out).is_err() {
        if let (Some(parent), Some(name)) = (out.parent(), out.file_name()) {
            if let (Ok(parent_canon), Ok(source_canon)) =
                (fs::canonicalize(parent), fs::canonicalize(source_path))
            {
                if parent_canon.join(name) == source_canon {
                    return Err(source_alias_error(source, out));
                }
            }
        }
    }
    Ok(())
}

fn source_alias_error(source: &SourceIdentity, out: &Path) -> Error {
    Error::UnsafeDestination(format!(
        "output {} is the evidence source {} itself (or a link to it); refusing to write",
        out.display(),
        source.path
    ))
}

/// True when both paths name the same file, following symlinks. Hard links
/// count as the same file on platforms that can report file identity.
#[cfg(unix)]
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

#[cfg(windows)]
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    fn file_identity(path: &Path) -> Option<(u32, u64)> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: `wide` is NUL-terminated; zero desired access requests
        // metadata only and can never write to the file.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `handle` is a valid query handle and `info` is a correctly
        // sized, aligned buffer for this call.
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        // SAFETY: `handle` was returned by CreateFileW above.
        unsafe {
            CloseHandle(handle);
        }
        (ok != 0).then(|| {
            (
                info.dwVolumeSerialNumber,
                ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
            )
        })
    }

    match (file_identity(a), file_identity(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

#[cfg(not(any(unix, windows)))]
fn same_file(_a: &Path, _b: &Path) -> bool {
    false
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| Error::Io { offset: 0, source })?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(_) => normalized.push(component.as_os_str()),
        }
    }
    if !normalized.is_absolute() {
        return Err(Error::UnsafeDestination(format!(
            "destination {} is not an absolute path",
            path.display()
        )));
    }
    Ok(normalized)
}

/// A handle to a validated output root. Child directories and files are opened
/// relative to this handle so a changed symlink cannot redirect recovery writes.
pub(crate) struct DestinationDirectory {
    pub(crate) path: PathBuf,
    handle: Dir,
    // Keeping each path component open prevents Windows from moving or
    // replacing an ancestor while path-based no-clobber finalization runs.
    _ancestors: Vec<Dir>,
}

/// A newly created file whose parent directory remains anchored by an open
/// handle for safe verification and cleanup.
pub(crate) struct DestinationFile {
    pub(crate) path: PathBuf,
    pub(crate) file: Option<File>,
    pub(crate) parent: Dir,
    _parent_ancestors: Vec<Dir>,
    pub(crate) name: OsString,
}

impl DestinationDirectory {
    /// Open the already validated, canonical destination directory.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let (handle, ancestors) = open_canonical_directory(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            handle,
            _ancestors: ancestors,
        })
    }

    /// Create a new file at a relative path without following any parent
    /// symlink or overwriting an existing final entry.
    pub(crate) fn create_new_file(&self, relative: &Path) -> Result<DestinationFile> {
        if relative.is_absolute() {
            return Err(Error::UnsafeDestination(
                "output path must be relative to the destination directory".into(),
            ));
        }
        for component in relative.components() {
            if !matches!(component, Component::Normal(_)) {
                return Err(Error::UnsafeDestination(format!(
                    "output path contains a non-normal component: {}",
                    relative.display()
                )));
            }
        }
        let name = relative
            .file_name()
            .ok_or_else(|| Error::UnsafeDestination("output path does not name a file".into()))?;
        let parent_path = relative.parent().unwrap_or_else(|| Path::new(""));
        let (parent, parent_ancestors) = self.open_or_create_parent(parent_path)?;
        let mut options = CapabilityOpenOptions::new();
        options.read(true).write(true).create_new(true);
        let file = parent
            .open_with(name, &options)
            .map_err(|source| Error::Io { offset: 0, source })?
            .into_std();
        Ok(DestinationFile {
            path: self.path.join(relative),
            file: Some(file),
            parent,
            _parent_ancestors: parent_ancestors,
            name: name.to_os_string(),
        })
    }

    /// Open an existing leaf file relative to this anchored destination
    /// directory without following a final symlink. Used only for resuming
    /// Relift-owned partial outputs and their checkpoint files.
    pub(crate) fn open_existing_file(&self, relative: &Path) -> Result<DestinationFile> {
        validate_leaf_path(relative)?;
        let name = relative
            .file_name()
            .ok_or_else(|| Error::UnsafeDestination("output path does not name a file".into()))?;
        let parent = self
            .handle
            .try_clone()
            .map_err(|source| Error::Io { offset: 0, source })?;
        let parent_ancestors = vec![parent
            .try_clone()
            .map_err(|source| Error::Io { offset: 0, source })?];
        let mut options = CapabilityOpenOptions::new();
        options.read(true).write(true).follow(FollowSymlinks::No);
        let file = parent
            .open_with(name, &options)
            .map_err(|source| Error::Io { offset: 0, source })?
            .into_std();
        if !file
            .metadata()
            .map_err(|source| Error::Io { offset: 0, source })?
            .is_file()
        {
            return Err(Error::UnsafeDestination(format!(
                "resume target {} is not a regular file",
                self.path.join(relative).display()
            )));
        }
        Ok(DestinationFile {
            path: self.path.join(relative),
            file: Some(file),
            parent,
            _parent_ancestors: parent_ancestors,
            name: name.to_os_string(),
        })
    }

    /// Check one file entry below the open destination root without following
    /// a symbolic link.
    pub(crate) fn entry_exists(&self, relative: &Path) -> Result<bool> {
        validate_leaf_path(relative)?;
        match self.handle.symlink_metadata(relative) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(Error::Io { offset: 0, source }),
        }
    }

    /// Rename one entry below the open destination root.
    pub(crate) fn rename_file(&self, from: &Path, to: &Path) -> Result<()> {
        validate_leaf_path(from)?;
        validate_leaf_path(to)?;
        rename_new_entry(&self.handle, &self.path, from, to)
    }

    fn open_or_create_parent(&self, relative: &Path) -> Result<(Dir, Vec<Dir>)> {
        let mut current = self
            .handle
            .try_clone()
            .map_err(|source| Error::Io { offset: 0, source })?;
        let mut ancestors = vec![current
            .try_clone()
            .map_err(|source| Error::Io { offset: 0, source })?];
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err(Error::UnsafeDestination(format!(
                    "output directory path contains a non-normal component: {}",
                    relative.display()
                )));
            };
            current = match current.open_dir_nofollow(name) {
                Ok(directory) => directory,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    match current.create_dir(name) {
                        Ok(()) => {}
                        Err(create_error)
                            if create_error.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(source) => return Err(Error::Io { offset: 0, source }),
                    }
                    current.open_dir_nofollow(name).map_err(|source| {
                        Error::UnsafeDestination(format!(
                            "could not open output directory {} without following symlinks: {source}",
                            name.to_string_lossy()
                        ))
                    })?
                }
                Err(source) => {
                    return Err(Error::UnsafeDestination(format!(
                        "could not open output directory {} without following symlinks: {source}",
                        name.to_string_lossy()
                    )))
                }
            };
            ancestors.push(
                current
                    .try_clone()
                    .map_err(|source| Error::Io { offset: 0, source })?,
            );
        }
        Ok((current, ancestors))
    }
}

/// Walk a canonical absolute path from its filesystem root, opening each
/// component without following symlinks/reparse points. This anchors even the
/// destination's ancestors, instead of following them in one ambient open.
pub(crate) fn open_canonical_directory(path: &Path) -> Result<(Dir, Vec<Dir>)> {
    #[cfg(unix)]
    let (mut current, components, mut ancestors) = {
        let root =
            Dir::open_ambient_dir(Path::new("/"), ambient_authority()).map_err(|source| {
                Error::UnsafeDestination(format!("could not open filesystem root: {source}"))
            })?;
        let components = path.components().skip(1).collect::<Vec<_>>();
        let ancestors = vec![root
            .try_clone()
            .map_err(|source| Error::Io { offset: 0, source })?];
        (root, components, ancestors)
    };

    #[cfg(windows)]
    let (mut current, components, mut ancestors) = {
        let mut path_components = path.components();
        let prefix = path_components.next().ok_or_else(|| {
            Error::UnsafeDestination(format!(
                "destination path {} is not absolute",
                path.display()
            ))
        })?;
        let root_dir = path_components.next().ok_or_else(|| {
            Error::UnsafeDestination(format!(
                "destination path {} is not absolute",
                path.display()
            ))
        })?;
        if !matches!(prefix, Component::Prefix(_)) || !matches!(root_dir, Component::RootDir) {
            return Err(Error::UnsafeDestination(format!(
                "destination path {} is not an absolute Windows path",
                path.display()
            )));
        }
        let mut root_name = prefix.as_os_str().to_os_string();
        root_name.push(root_dir.as_os_str());
        let root_path = PathBuf::from(root_name);
        let root = Dir::open_ambient_dir(&root_path, ambient_authority()).map_err(|source| {
            Error::UnsafeDestination(format!(
                "could not open destination volume root {}: {source}",
                root_path.display()
            ))
        })?;
        let ancestors = vec![root
            .try_clone()
            .map_err(|source| Error::Io { offset: 0, source })?];
        (root, path_components.collect::<Vec<_>>(), ancestors)
    };

    #[cfg(not(any(unix, windows)))]
    let (mut current, components, mut ancestors) = {
        let root = Dir::open_ambient_dir(path, ambient_authority()).map_err(|source| {
            Error::UnsafeDestination(format!(
                "could not open destination directory {}: {source}",
                path.display()
            ))
        })?;
        let ancestors = vec![root
            .try_clone()
            .map_err(|source| Error::Io { offset: 0, source })?];
        (root, Vec::new(), ancestors)
    };

    for component in components {
        let Component::Normal(name) = component else {
            return Err(Error::UnsafeDestination(format!(
                "canonical destination path contains a non-normal component: {}",
                path.display()
            )));
        };
        current = current.open_dir_nofollow(name).map_err(|source| {
            Error::UnsafeDestination(format!(
                "could not open destination component {} without following symlinks: {source}",
                name.to_string_lossy()
            ))
        })?;
        ancestors.push(
            current
                .try_clone()
                .map_err(|source| Error::Io { offset: 0, source })?,
        );
    }
    Ok((current, ancestors))
}

/// Atomically rename a leaf entry without replacing an entry created after a
/// preflight check. Linux and Apple provide native no-replace rename flags.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rename_new_entry(dir: &Dir, _dir_path: &Path, from: &Path, to: &Path) -> Result<()> {
    use std::os::fd::AsFd;

    rustix::fs::renameat_with(
        dir.as_fd(),
        from,
        dir.as_fd(),
        to,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(|source| Error::Io {
        offset: 0,
        source: source.into(),
    })
}

/// `MoveFileW` fails if the target already exists. The open destination handle
/// prevents Windows from renaming the destination directory while this runs.
#[cfg(windows)]
fn rename_new_entry(_dir: &Dir, dir_path: &Path, from: &Path, to: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;

    let from_path = dir_path.join(from);
    let to_path = dir_path.join(to);
    let from_wide = from_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let to_wide = to_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    // SAFETY: both strings are NUL-terminated UTF-16 buffers that remain alive
    // for the duration of the call.
    let succeeded = unsafe {
        windows_sys::Win32::Storage::FileSystem::MoveFileW(from_wide.as_ptr(), to_wide.as_ptr())
    };
    if succeeded == 0 {
        Err(Error::Io {
            offset: 0,
            source: std::io::Error::last_os_error(),
        })
    } else {
        Ok(())
    }
}

/// Other Unix targets lack a portable no-replace rename API. A hard link is an
/// atomic no-clobber publication; if the filesystem does not support hard
/// links, fail closed and keep the partial output.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn rename_new_entry(dir: &Dir, _dir_path: &Path, from: &Path, to: &Path) -> Result<()> {
    dir.hard_link(from, dir, to)
        .map_err(|source| Error::Io { offset: 0, source })?;
    dir.remove_file(from)
        .map_err(|source| Error::Io { offset: 0, source })
}

#[cfg(not(any(unix, windows)))]
fn rename_new_entry(dir: &Dir, _dir_path: &Path, from: &Path, to: &Path) -> Result<()> {
    dir.rename(from, dir, to)
        .map_err(|source| Error::Io { offset: 0, source })
}

fn validate_leaf_path(path: &Path) -> Result<()> {
    if matches!(path.components().next(), Some(Component::Normal(_)))
        && path.components().count() == 1
    {
        Ok(())
    } else {
        Err(Error::UnsafeDestination(format!(
            "expected one filename relative to the destination root: {}",
            path.display()
        )))
    }
}

impl DestinationFile {
    /// Rename a failed output relative to its anchored parent directory.
    #[cfg(windows)]
    pub(crate) fn quarantine(&self) -> Option<PathBuf> {
        // A path-based Windows move would lose the anchored parent handle. On
        // failure, the caller removes the incomplete entry relative to it.
        let _ = self;
        None
    }

    /// Rename a failed output relative to its anchored parent directory.
    #[cfg(not(windows))]
    pub(crate) fn quarantine(&self) -> Option<PathBuf> {
        for suffix in 0..1000u32 {
            let mut partial_name = self.name.clone();
            if suffix == 0 {
                partial_name.push(".partial");
            } else {
                partial_name.push(format!(".partial.{suffix}"));
            }
            match rename_new_entry(
                &self.parent,
                self.path.parent().unwrap_or_else(|| Path::new(".")),
                Path::new(&self.name),
                Path::new(&partial_name),
            ) {
                Ok(()) => return Some(self.path.with_file_name(partial_name)),
                Err(Error::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::AlreadyExists =>
                {
                    continue
                }
                Err(_) => return None,
            }
        }
        None
    }

    /// Remove a failed output relative to its anchored parent directory.
    pub(crate) fn remove(&self) -> bool {
        self.parent.remove_file_or_symlink(&self.name).is_ok()
    }
}

#[cfg(windows)]
fn raw_destination_is_separate(source_path: &str, dest: &Path) -> Result<()> {
    let source_disks = windows_disks::source_disk_numbers(source_path).map_err(|e| {
        Error::UnsafeDestination(format!(
            "could not determine which physical disk {} belongs to: {e}. Recovery from a raw \
             device requires proving the destination is on a different disk. Create an image \
             first, then scan the image.",
            source_path
        ))
    })?;
    let dest_disks = windows_disks::path_disk_numbers(dest).map_err(|e| {
        Error::UnsafeDestination(format!(
            "could not determine which physical disk the destination belongs to: {e}. Create an \
             image on a separately verified disk, then scan the image."
        ))
    })?;
    if source_disks.iter().any(|d| dest_disks.contains(d)) {
        return Err(Error::UnsafeDestination(format!(
            "destination {} is on physical disk {:?}, which also contains the evidence device {}. \
             Writing recovered files there could overwrite evidence. Use a different disk.",
            dest.display(),
            source_disks,
            source_path
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn raw_destination_is_separate(source_path: &str, dest: &Path) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let source_canonical =
        fs::canonicalize(source_path).unwrap_or_else(|_| PathBuf::from(source_path));
    let source_meta = fs::metadata(&source_canonical).map_err(|e| {
        Error::UnsafeDestination(format!(
            "could not stat evidence device {}: {e}",
            source_canonical.display()
        ))
    })?;
    if !source_meta.file_type().is_block_device() {
        return Err(Error::UnsafeDestination(format!(
            "{} is not a block device; refusing to treat it as a raw disk",
            source_canonical.display()
        )));
    }
    let info = linux_mount_for(dest).ok_or_else(|| {
        Error::UnsafeDestination(format!(
            "could not find the mount containing destination {} in /proc/self/mountinfo",
            dest.display()
        ))
    })?;
    if info.filesystem == "btrfs" {
        return Err(Error::UnsafeDestination(format!(
            "cannot prove that every Btrfs device backing destination {} is separate from the \
             evidence disk. Choose a destination on a filesystem with a directly resolvable \
             physical device, or scan an image instead.",
            dest.display()
        )));
    }
    let sysfs = Path::new("/sys");
    let mut destination_disks = HashSet::new();
    let mount_device = info.device.ok_or_else(|| {
        Error::UnsafeDestination(format!(
            "could not identify the backing device of destination {}; refusing to write to a \
             possibly-identical disk",
            dest.display()
        ))
    })?;
    destination_disks.extend(
        resolve_physical_disks(sysfs, mount_device).map_err(|error| {
            Error::UnsafeDestination(format!(
                "could not resolve the physical disk backing destination {}: {error}. Create an \
             image on a separately verified disk, then scan the image.",
                dest.display()
            ))
        })?,
    );
    if let Some(source) = &info.source {
        if let Ok(meta) = fs::metadata(source) {
            if meta.file_type().is_block_device() {
                destination_disks.extend(
                    resolve_physical_disks(sysfs, dev_t_pair(meta.rdev())).map_err(|error| {
                        Error::UnsafeDestination(format!(
                            "could not resolve mount source {} to a physical disk: {error}",
                            source.display()
                        ))
                    })?,
                );
            }
        }
        if fs::canonicalize(source).ok().as_deref() == Some(source_canonical.as_path()) {
            return Err(same_disk_error(source_path, dest));
        }
    }
    if destination_disks.is_empty() {
        return Err(Error::UnsafeDestination(format!(
            "could not identify a physical disk backing destination {}; refusing to write to a \
             possibly-identical disk",
            dest.display()
        )));
    }
    let source_disks =
        resolve_physical_disks(sysfs, dev_t_pair(source_meta.rdev())).map_err(|error| {
            Error::UnsafeDestination(format!(
                "could not resolve evidence device {} to its physical disk: {error}. Create a \
                 disk image first, then scan the image.",
                source_canonical.display()
            ))
        })?;
    if source_disks
        .iter()
        .any(|source_disk| destination_disks.contains(source_disk))
    {
        return Err(same_disk_error(source_path, dest));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn resolve_physical_disks(
    sysfs_root: &Path,
    device: (u64, u64),
) -> std::io::Result<HashSet<PathBuf>> {
    let device_path = sysfs_root
        .join("dev/block")
        .join(format!("{}:{}", device.0, device.1));
    let mut visited = HashSet::new();
    let mut physical_disks = HashSet::new();
    collect_physical_disks(sysfs_root, &device_path, &mut visited, &mut physical_disks)?;
    if physical_disks.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "device {}:{} has no identifiable physical backing disk",
                device.0, device.1
            ),
        ));
    }
    Ok(physical_disks)
}

#[cfg(any(target_os = "linux", test))]
fn collect_physical_disks(
    sysfs_root: &Path,
    device_path: &Path,
    visited: &mut HashSet<PathBuf>,
    physical_disks: &mut HashSet<PathBuf>,
) -> std::io::Result<()> {
    let device_path = fs::canonicalize(device_path)?;
    let devices_root = fs::canonicalize(sysfs_root.join("devices"))?;
    if !device_path.starts_with(&devices_root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "sysfs device path {} is outside /sys/devices",
                device_path.display()
            ),
        ));
    }
    if !visited.insert(device_path.clone()) {
        return Ok(());
    }

    let slaves_path = device_path.join("slaves");
    if slaves_path.is_dir() {
        let slaves = fs::read_dir(&slaves_path)?.collect::<std::io::Result<Vec<_>>>()?;
        if !slaves.is_empty() {
            for slave in slaves {
                collect_physical_disks(sysfs_root, &slave.path(), visited, physical_disks)?;
            }
            return Ok(());
        }
    }

    if device_path.join("partition").exists() {
        let parent = device_path.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("partition {} has no parent disk", device_path.display()),
            )
        })?;
        return collect_physical_disks(sysfs_root, parent, visited, physical_disks);
    }

    if let Some(controller) = nvme_controller_for_namespace(&device_path) {
        physical_disks.insert(controller);
        return Ok(());
    }

    let virtual_root = fs::canonicalize(sysfs_root.join("devices/virtual"))?;
    if device_path.starts_with(&virtual_root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "virtual block device {} has no resolvable physical dependencies",
                device_path.display()
            ),
        ));
    }

    physical_disks.insert(device_path);
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn nvme_controller_for_namespace(device_path: &Path) -> Option<PathBuf> {
    let namespace = device_path.file_name()?.to_str()?;
    let controller_path = device_path.parent()?;
    let controller = controller_path.file_name()?.to_str()?;
    let controller_number = controller.strip_prefix("nvme")?;
    if controller_number.is_empty() || !controller_number.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let namespace_number = namespace.strip_prefix(controller)?.strip_prefix('n')?;
    if namespace_number.is_empty() || !namespace_number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(controller_path.to_path_buf())
}

#[cfg(target_os = "linux")]
fn dev_t_pair(dev: u64) -> (u64, u64) {
    // Linux's glibc dev_t encoding.
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (major, minor)
}

#[cfg(target_os = "linux")]
struct MountInfo {
    device: Option<(u64, u64)>,
    source: Option<PathBuf>,
    filesystem: String,
}

#[cfg(target_os = "linux")]
fn linux_mount_for(dest: &Path) -> Option<MountInfo> {
    let text = fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut best: Option<(usize, MountInfo)> = None;
    for line in text.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let lf: Vec<&str> = left.split_whitespace().collect();
        let rf: Vec<&str> = right.split_whitespace().collect();
        if lf.len() < 5 || rf.len() < 2 {
            continue;
        }
        let mount_point = unescape_mount(lf[4]);
        if !dest.starts_with(&mount_point) {
            continue;
        }
        let device = lf[2]
            .split_once(':')
            .and_then(|(a, b)| Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?)));
        let source = rf[1];
        let source = if source.starts_with('/') {
            Some(unescape_mount(source))
        } else {
            None
        };
        let score = mount_point.components().count();
        let info = MountInfo {
            device,
            source,
            filesystem: rf[0].to_string(),
        };
        if best.as_ref().map(|(s, _)| score >= *s).unwrap_or(true) {
            best = Some((score, info));
        }
    }
    best.map(|(_, i)| i)
}

#[cfg(target_os = "linux")]
fn unescape_mount(s: &str) -> PathBuf {
    // mountinfo octal-escapes spaces and a few other characters as \040 etc.
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let octal = &s[i + 1..i + 4];
            if let Ok(v) = u8::from_str_radix(octal, 8) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    PathBuf::from(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn raw_destination_is_separate(source_path: &str, dest: &Path) -> Result<()> {
    Err(Error::UnsafeDestination(format!(
        "Relift cannot prove that destination {} is on a different disk than {}, because this \
         platform's raw-device to mount mapping is not implemented. Create a disk image on a \
         separate drive, then scan the image.",
        dest.display(),
        source_path
    )))
}

#[cfg(not(any(windows, unix)))]
fn raw_destination_is_separate(source_path: &str, dest: &Path) -> Result<()> {
    Err(Error::UnsafeDestination(format!(
        "raw-device destination safety is not implemented on this platform ({} -> {})",
        source_path,
        dest.display()
    )))
}

#[cfg(target_os = "linux")]
fn same_disk_error(source_path: &str, dest: &Path) -> Error {
    Error::UnsafeDestination(format!(
        "destination {} is on the same physical disk as evidence device {source_path}",
        dest.display()
    ))
}

#[cfg(windows)]
mod windows_disks {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct DiskExtent {
        disk_number: u32,
        starting_offset: i64,
        extent_length: i64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct VolumeDiskExtents {
        number_of_disk_extents: u32,
        extents: [DiskExtent; 8],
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
        fn CloseHandle(object: Handle) -> i32;
        fn GetVolumePathNameW(
            file_name: *const u16,
            volume_path_name: *mut u16,
            buffer_length: u32,
        ) -> i32;
    }

    fn wide(path: &str) -> Vec<u16> {
        std::ffi::OsStr::new(path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn open_query_handle(path: &str) -> io::Result<Handle> {
        let w = wide(path);
        // SAFETY: w is NUL-terminated and valid for this call. Desired access is
        // zero: this handle can only be used for information queries, never for
        // writing or reading data.
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(h)
    }

    fn validated_disk_numbers(
        out: &VolumeDiskExtents,
        returned_bytes: usize,
    ) -> io::Result<Vec<u32>> {
        let count = out.number_of_disk_extents as usize;
        if count > out.extents.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "volume spans {count} disk extents, exceeding the {}-extent query buffer; refusing incomplete destination-safety evidence",
                    out.extents.len()
                ),
            ));
        }
        // VOLUME_DISK_EXTENTS has a DWORD count followed by alignment padding
        // before the first DISK_EXTENT. A short successful response is also
        // incomplete evidence and must fail closed.
        let required = 8usize
            .checked_add(
                count
                    .checked_mul(std::mem::size_of::<DiskExtent>())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "disk-extent byte count overflow",
                        )
                    })?,
            )
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "disk-extent buffer size overflow",
                )
            })?;
        if returned_bytes < required {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Windows returned {returned_bytes} bytes for {count} disk extent(s); {required} are required"
                ),
            ));
        }
        Ok(out.extents[..count]
            .iter()
            .map(|extent| extent.disk_number)
            .collect())
    }

    fn disk_numbers_for_handle(h: Handle) -> io::Result<Vec<u32>> {
        let mut out = VolumeDiskExtents::default();
        let mut returned = 0u32;
        // SAFETY: the handle is a valid query handle; out points to a correctly
        // sized, aligned buffer for this IOCTL.
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                std::ptr::null_mut(),
                0,
                &mut out as *mut VolumeDiskExtents as *mut c_void,
                std::mem::size_of::<VolumeDiskExtents>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        validated_disk_numbers(&out, returned as usize)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn excessive_or_truncated_disk_extents_fail_closed() {
            let mut out = VolumeDiskExtents::default();
            out.number_of_disk_extents = 9;
            let error =
                validated_disk_numbers(&out, std::mem::size_of::<VolumeDiskExtents>()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("exceeding"));

            out.number_of_disk_extents = 1;
            out.extents[0].disk_number = 7;
            let error = validated_disk_numbers(&out, 8).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("required"));

            let valid =
                validated_disk_numbers(&out, 8 + std::mem::size_of::<DiskExtent>()).unwrap();
            assert_eq!(valid, [7]);
        }
    }

    fn volume_path_for(path: &Path) -> io::Result<String> {
        let mut display = path.to_string_lossy().to_string();
        for prefix in [r"\\?\UNC\", r"\\?\", r"\??\"] {
            if let Some(rest) = display.strip_prefix(prefix) {
                display = rest.to_string();
            }
        }
        let w = wide(&display);
        let mut buf = vec![0u16; 512];
        // SAFETY: w is NUL-terminated; buf is writable for its full length.
        let ok = unsafe { GetVolumePathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        let s = String::from_utf16_lossy(&buf[..len]);
        Ok(s)
    }

    pub fn path_disk_numbers(path: &Path) -> io::Result<Vec<u32>> {
        let volume = volume_path_for(path)?;
        if volume.starts_with(r"\\") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("volume path {volume} is a network share, not a local disk"),
            ));
        }
        let trimmed = volume.trim_end_matches('\\');
        let device = format!(r"\\.\{trimmed}");
        let h = open_query_handle(&device)?;
        let result = disk_numbers_for_handle(h);
        // SAFETY: h was returned by CreateFileW and is valid.
        unsafe {
            CloseHandle(h);
        }
        result
    }

    pub fn source_disk_numbers(source_path: &str) -> io::Result<Vec<u32>> {
        // A physical drive path identifies the disk directly.
        if let Some(num) = parse_physical_drive(source_path) {
            return Ok(vec![num]);
        }
        // A volume path: ask the volume which disk(s) back it.
        let h = open_query_handle(source_path)?;
        let result = disk_numbers_for_handle(h);
        // SAFETY: h is valid.
        unsafe {
            CloseHandle(h);
        }
        result
    }

    fn parse_physical_drive(s: &str) -> Option<u32> {
        let lower = s.to_ascii_lowercase();
        let idx = lower.find("physicaldrive")?;
        lower[idx + "physicaldrive".len()..]
            .trim_end_matches('\\')
            .parse()
            .ok()
    }
}

/// Remove traversal and dangerous characters from one filesystem path
/// component. Returns `None` for `.`/`..` and empty results.
pub fn sanitize_component(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        let bad = ch.is_control()
            || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            || ch == '\u{fffd}';
        out.push(if bad { '_' } else { ch });
    }
    // Windows strips trailing dots and spaces; make that explicit rather than
    // letting the OS silently alias two different recovered names.
    while out.ends_with('.') || out.ends_with(' ') {
        out.pop();
    }
    if out.is_empty() {
        return None;
    }
    if is_reserved_device_name(&out) {
        out.insert(0, '_');
    }
    Some(truncate_preserving_extension(&out, MAX_COMPONENT_BYTES))
}

fn is_reserved_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0')
}

fn truncate_preserving_extension(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_string();
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && e.len() <= 16 => (s, Some(e)),
        _ => (name, None),
    };
    let ext_len = ext.map(|e| e.len() + 1).unwrap_or(0);
    let budget = max_bytes.saturating_sub(ext_len).max(1);
    let mut end = budget.min(stem.len());
    while end > 0 && !stem.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = stem[..end].to_string();
    if let Some(e) = ext {
        out.push('.');
        out.push_str(e);
    }
    out
}

/// Sanitize a recovered relative path, preserving benign directory structure
/// while dropping traversal and limiting depth. Returns `None` when the path
/// contains no usable components.
pub fn sanitize_relative(raw: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    let mut depth = 0usize;
    for part in raw.split(['/', '\\']) {
        if depth >= MAX_PATH_DEPTH {
            break;
        }
        let Some(clean) = sanitize_component(part) else {
            continue;
        };
        // `sanitize_component` already rejects `.`/`..`; keep the explicit
        // Component check as defence in depth against platform path quirks.
        if matches!(
            Path::new(&clean).components().next(),
            Some(
                Component::ParentDir
                    | Component::CurDir
                    | Component::RootDir
                    | Component::Prefix(_)
            )
        ) {
            continue;
        }
        out.push(clean);
        depth += 1;
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Build a safe candidate output name from an untrusted recovered name.
pub fn sanitize_filename(name: &str, fallback: &str) -> String {
    sanitize_component(name)
        .or_else(|| sanitize_component(fallback))
        .unwrap_or_else(|| "recovered.bin".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn traversal_and_specials_are_removed() {
        assert_eq!(
            sanitize_relative("../../etc/passwd").unwrap(),
            PathBuf::from("etc/passwd")
        );
        assert_eq!(
            sanitize_relative(r"..\..\Windows\System32").unwrap(),
            PathBuf::from("Windows/System32")
        );
        assert!(sanitize_relative(".").is_none());
        assert!(sanitize_relative("..").is_none());
    }

    #[test]
    fn reserved_windows_names_are_escaped() {
        assert_eq!(sanitize_filename("CON.txt", "x").as_str(), "_CON.txt");
        assert_eq!(sanitize_filename("con", "x").as_str(), "_con");
        assert_eq!(sanitize_filename("COM1", "x").as_str(), "_COM1");
        assert_eq!(sanitize_filename("normal.txt", "x").as_str(), "normal.txt");
    }

    #[test]
    fn illegal_characters_and_trailing_dots_are_replaced() {
        let got = sanitize_filename("a:b*c?\"d<e>f|g\\h/i.", "fallback");
        assert!(!got.contains(':'));
        assert!(!got.contains('/'));
        assert!(!got.contains('\\'));
        assert!(!got.ends_with('.'));
        assert!(got.len() <= MAX_COMPONENT_BYTES);
    }

    #[test]
    fn long_names_keep_extension() {
        let name = format!("{}.jpg", "x".repeat(400));
        let got = sanitize_filename(&name, "fallback");
        assert!(got.ends_with(".jpg"));
        assert!(got.len() <= MAX_COMPONENT_BYTES);
    }

    #[test]
    fn linux_partition_mapping_groups_partitions_by_physical_disk() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "relift-sysfs-partitions-{}-{serial}",
            std::process::id()
        ));
        let sysfs = base.join("sys");
        let sda = sysfs.join("devices/pci0000/block/sda");
        let sda1 = sda.join("sda1");
        let sda2 = sda.join("sda2");
        let sdb = sysfs.join("devices/pci0000/block/sdb");
        let sdb1 = sdb.join("sdb1");
        fs::create_dir_all(&sda1).unwrap();
        fs::create_dir_all(&sda2).unwrap();
        fs::create_dir_all(&sdb1).unwrap();
        fs::create_dir_all(sysfs.join("devices/virtual/block")).unwrap();
        fs::write(sda1.join("partition"), "1").unwrap();
        fs::write(sda2.join("partition"), "2").unwrap();
        fs::write(sdb1.join("partition"), "1").unwrap();

        let mut source_seen = HashSet::new();
        let mut source_disks = HashSet::new();
        collect_physical_disks(&sysfs, &sda1, &mut source_seen, &mut source_disks).unwrap();
        let mut destination_seen = HashSet::new();
        let mut destination_disks = HashSet::new();
        collect_physical_disks(&sysfs, &sda2, &mut destination_seen, &mut destination_disks)
            .unwrap();
        let mut other_disk_seen = HashSet::new();
        let mut other_disk = HashSet::new();
        collect_physical_disks(&sysfs, &sdb1, &mut other_disk_seen, &mut other_disk).unwrap();

        assert_eq!(source_disks, destination_disks);
        assert!(source_disks.is_disjoint(&other_disk));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn linux_nvme_namespaces_map_to_the_same_controller() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("relift-sysfs-nvme-{}-{serial}", std::process::id()));
        let sysfs = base.join("sys");
        let controller = sysfs.join("devices/pci0000/nvme/nvme0");
        let namespace_one = controller.join("nvme0n1");
        let namespace_two = controller.join("nvme0n2");
        fs::create_dir_all(&namespace_one).unwrap();
        fs::create_dir_all(&namespace_two).unwrap();
        fs::create_dir_all(sysfs.join("devices/virtual")).unwrap();

        let mut first_seen = HashSet::new();
        let mut first_disks = HashSet::new();
        collect_physical_disks(&sysfs, &namespace_one, &mut first_seen, &mut first_disks).unwrap();
        let mut second_seen = HashSet::new();
        let mut second_disks = HashSet::new();
        collect_physical_disks(&sysfs, &namespace_two, &mut second_seen, &mut second_disks)
            .unwrap();

        assert_eq!(first_disks, second_disks);
        assert_eq!(
            first_disks,
            HashSet::from([controller.canonicalize().unwrap()])
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn linux_virtual_devices_without_dependencies_are_not_treated_as_physical_disks() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "relift-sysfs-virtual-{}-{serial}",
            std::process::id()
        ));
        let sysfs = base.join("sys");
        let loop_device = sysfs.join("devices/virtual/block/loop0");
        fs::create_dir_all(&loop_device).unwrap();

        let mut visited = HashSet::new();
        let mut physical_disks = HashSet::new();
        let result =
            collect_physical_disks(&sysfs, &loop_device, &mut visited, &mut physical_disks);

        assert!(result.is_err());
        assert!(physical_disks.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_device_numbers_resolve_partition_links_to_parent_disks() {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "relift-sysfs-device-links-{}-{serial}",
            std::process::id()
        ));
        let sysfs = base.join("sys");
        let dev_block = sysfs.join("dev/block");
        let sda = sysfs.join("devices/pci0000/block/sda");
        let sda1 = sda.join("sda1");
        let sda2 = sda.join("sda2");
        let sdb = sysfs.join("devices/pci0000/block/sdb");
        let sdb1 = sdb.join("sdb1");
        fs::create_dir_all(&sda1).unwrap();
        fs::create_dir_all(&sda2).unwrap();
        fs::create_dir_all(&sdb1).unwrap();
        fs::create_dir_all(&dev_block).unwrap();
        fs::create_dir_all(sysfs.join("devices/virtual")).unwrap();
        fs::write(sda1.join("partition"), "1").unwrap();
        fs::write(sda2.join("partition"), "2").unwrap();
        fs::write(sdb1.join("partition"), "1").unwrap();
        symlink(&sda1, dev_block.join("8:1")).unwrap();
        symlink(&sda2, dev_block.join("8:2")).unwrap();
        symlink(&sdb1, dev_block.join("8:17")).unwrap();

        let source_disks = resolve_physical_disks(&sysfs, (8, 1)).unwrap();
        let same_disk = resolve_physical_disks(&sysfs, (8, 2)).unwrap();
        let other_disk = resolve_physical_disks(&sysfs, (8, 17)).unwrap();

        assert_eq!(source_disks, same_disk);
        assert!(source_disks.is_disjoint(&other_disk));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn destination_writer_creates_relative_files_without_overwriting() {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "relift-output-create-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir_all(&base).unwrap();
        let root = DestinationDirectory::open(&base.canonicalize().unwrap()).unwrap();
        let mut output = root
            .create_new_file(Path::new("nested/recovered.bin"))
            .unwrap();
        output
            .file
            .as_mut()
            .unwrap()
            .write_all(b"first output")
            .unwrap();

        let duplicate = root.create_new_file(Path::new("nested/recovered.bin"));
        let traversal = root.create_new_file(Path::new("../outside.bin"));

        assert!(matches!(duplicate, Err(Error::Io { .. })));
        assert!(matches!(traversal, Err(Error::UnsafeDestination(_))));
        assert_eq!(
            fs::read(base.join("nested/recovered.bin")).unwrap(),
            b"first output"
        );
        assert!(!base.parent().unwrap().join("outside.bin").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn destination_rename_never_replaces_an_existing_entry() {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "relift-output-rename-collision-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir_all(&base).unwrap();
        let root = DestinationDirectory::open(&base.canonicalize().unwrap()).unwrap();
        let mut staged = root.create_new_file(Path::new("staged.partial")).unwrap();
        staged
            .file
            .as_mut()
            .unwrap()
            .write_all(b"new data")
            .unwrap();
        fs::write(base.join("final.bin"), b"existing data").unwrap();

        let result = root.rename_file(Path::new("staged.partial"), Path::new("final.bin"));

        assert!(matches!(result, Err(Error::Io { .. })));
        assert_eq!(fs::read(base.join("final.bin")).unwrap(), b"existing data");
        assert!(base.join("staged.partial").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn destination_writer_rejects_symlinked_parent_components() {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "relift-output-symlink-{}-{serial}",
            std::process::id()
        ));
        let destination = base.join("destination");
        let outside = base.join("outside");
        fs::create_dir_all(&destination).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, destination.join("redirect")).unwrap();
        let root = DestinationDirectory::open(&destination.canonicalize().unwrap()).unwrap();

        let result = root.create_new_file(Path::new("redirect/recovered.bin"));

        assert!(matches!(result, Err(Error::UnsafeDestination(_))));
        assert!(!outside.join("recovered.bin").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn destination_open_rejects_a_replaced_ancestor() {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "relift-output-ancestor-swap-{}-{serial}",
            std::process::id()
        ));
        let ancestor = base.join("ancestor");
        let destination = ancestor.join("destination");
        let moved = base.join("moved");
        let outside = base.join("outside");
        fs::create_dir_all(&destination).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let canonical = destination.canonicalize().unwrap();
        fs::rename(&ancestor, &moved).unwrap();
        symlink(&outside, &ancestor).unwrap();

        let result = DestinationDirectory::open(&canonical);

        assert!(matches!(result, Err(Error::UnsafeDestination(_))));
        assert!(!outside.join("destination").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn destination_handles_prevent_windows_ancestor_rename() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "relift-output-windows-ancestor-lock-{}-{serial}",
            std::process::id()
        ));
        let ancestor = base.join("ancestor");
        let destination = ancestor.join("destination");
        let moved = base.join("moved");
        fs::create_dir_all(&destination).unwrap();
        let root = DestinationDirectory::open(&destination.canonicalize().unwrap()).unwrap();

        let result = fs::rename(&ancestor, &moved);

        assert!(result.is_err(), "an open destination ancestor was renamed");
        drop(root);
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn destination_writer_stays_anchored_if_root_path_is_replaced() {
        use std::io::Write;
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "relift-output-root-swap-{}-{serial}",
            std::process::id()
        ));
        let destination = base.join("destination");
        let moved = base.join("moved");
        let outside = base.join("outside");
        fs::create_dir_all(&destination).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let root = DestinationDirectory::open(&destination.canonicalize().unwrap()).unwrap();
        fs::rename(&destination, &moved).unwrap();
        symlink(&outside, &destination).unwrap();

        let mut output = root
            .create_new_file(Path::new("nested/recovered.bin"))
            .unwrap();
        output
            .file
            .as_mut()
            .unwrap()
            .write_all(b"anchored output")
            .unwrap();

        assert_eq!(
            fs::read(moved.join("nested/recovered.bin")).unwrap(),
            b"anchored output"
        );
        assert!(!outside.join("nested/recovered.bin").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn image_destination_on_source_volume_is_refused() {
        let dir = std::env::temp_dir().join(format!("relift-safety-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let image = dir.join("source.img");
        fs::write(&image, b"x").unwrap();
        let out = dir.join("out");
        fs::create_dir_all(&out).unwrap();
        let identity = SourceIdentity {
            kind: SourceKind::Image,
            path: image.to_string_lossy().to_string(),
            device_id: None,
            storage_id: crate::source::storage_id_from_file(&File::open(&image).unwrap()),
            backing_storage_ids: Vec::new(),
            size: 1,
            fingerprint: "f".repeat(64),
        };
        assert!(matches!(
            validate_destination(&identity, &out),
            Err(Error::UnsafeDestination(_))
        ));
        assert!(matches!(
            validate_destination(&identity, &dir),
            Err(Error::UnsafeDestination(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_destination_fails_closed_without_a_source_volume_identifier() {
        let dir = std::env::temp_dir().join(format!(
            "relift-safety-missing-volume-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let image = dir.join("source.img");
        fs::write(&image, b"x").unwrap();
        let destination = dir.join("out");
        fs::create_dir_all(&destination).unwrap();
        let identity = SourceIdentity {
            kind: SourceKind::Image,
            path: image.to_string_lossy().to_string(),
            device_id: None,
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 1,
            fingerprint: "f".repeat(64),
        };

        let error = validate_destination(&identity, &destination).unwrap_err();

        assert!(matches!(error, Error::UnsafeDestination(_)));
        assert!(error
            .to_string()
            .contains("no supported storage-volume identifier"));
        let _ = fs::remove_dir_all(&dir);
    }

    fn temp_base(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("relift-aux-{tag}-{}-{serial}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        base
    }

    fn real_image_identity(path: &Path) -> SourceIdentity {
        SourceIdentity {
            kind: SourceKind::Image,
            path: path.to_string_lossy().to_string(),
            device_id: None,
            storage_id: crate::source::storage_id_from_path(path),
            backing_storage_ids: Vec::new(),
            size: fs::metadata(path).unwrap().len(),
            fingerprint: "f".repeat(64),
        }
    }

    /// Model a separately mounted evidence volume (test builds only).
    fn separate_volume_identity() -> SourceIdentity {
        SourceIdentity {
            kind: SourceKind::Image,
            path: "test-volume://aux-evidence.img".into(),
            device_id: None,
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 1,
            fingerprint: "f".repeat(64),
        }
    }

    #[test]
    fn auxiliary_output_rejects_the_source_path_itself() {
        let base = temp_base("source-path");
        let image = base.join("evidence.img");
        fs::write(&image, b"evidence bytes").unwrap();
        let identity = real_image_identity(&image);

        let error = create_auxiliary_file(&identity, &image).unwrap_err();

        assert!(matches!(error, Error::UnsafeDestination(_)));
        assert!(error.to_string().contains("evidence source"));
        assert_eq!(fs::read(&image).unwrap(), b"evidence bytes");
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn auxiliary_output_rejects_symlink_and_hardlink_aliases_of_the_source() {
        let base = temp_base("aliases");
        let image = base.join("evidence.img");
        fs::write(&image, b"evidence bytes").unwrap();
        let identity = real_image_identity(&image);
        let link = base.join("link-to-evidence.img");
        let hard = base.join("hardlink-to-evidence.img");
        std::os::unix::fs::symlink(&image, &link).unwrap();
        fs::hard_link(&image, &hard).unwrap();

        for out in [&link, &hard] {
            let error = create_auxiliary_file(&identity, out).unwrap_err();
            assert!(matches!(error, Error::UnsafeDestination(_)));
            assert!(error.to_string().contains("evidence source"));
        }
        assert_eq!(fs::read(&image).unwrap(), b"evidence bytes");
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn auxiliary_output_rejects_a_symlinked_parent_aliasing_the_source() {
        let base = temp_base("symlink-parent");
        let image = base.join("evidence.img");
        fs::write(&image, b"evidence bytes").unwrap();
        let identity = real_image_identity(&image);
        let other = base.join("elsewhere");
        fs::create_dir_all(&other).unwrap();
        let link_dir = other.join("linkdir");
        std::os::unix::fs::symlink(&base, &link_dir).unwrap();

        // The output does not exist yet, but its resolved parent plus name is
        // exactly the source file.
        let out = link_dir.join("evidence.img");
        let error = create_auxiliary_file(&identity, &out).unwrap_err();

        assert!(matches!(error, Error::UnsafeDestination(_)));
        assert!(error.to_string().contains("evidence source"));
        assert_eq!(fs::read(&image).unwrap(), b"evidence bytes");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn image_destination_rejects_any_backing_volume_of_a_multi_file_source() {
        let base = temp_base("backing-volumes");
        let seg1 = base.join("set.E01");
        let seg2 = base.join("set.E02");
        fs::write(&seg1, b"seg1").unwrap();
        fs::write(&seg2, b"seg2").unwrap();
        let seg1_volume = crate::source::storage_id_from_path(&seg1).unwrap();
        let out = base.join("out");
        fs::create_dir_all(&out).unwrap();

        // Primary volume differs from the destination, but a backing file
        // (the second segment) is on the destination volume: still rejected.
        let identity = SourceIdentity {
            kind: SourceKind::Image,
            path: seg1.to_string_lossy().to_string(),
            device_id: None,
            storage_id: Some("some-other-volume".into()),
            backing_storage_ids: vec![seg1_volume.clone()],
            size: 8,
            fingerprint: "f".repeat(64),
        };
        let error = validate_destination(&identity, &out).unwrap_err();
        assert!(matches!(error, Error::UnsafeDestination(_)));
        assert!(error.to_string().contains("same storage volume"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn auxiliary_output_rejects_the_image_source_volume() {
        let base = temp_base("same-volume");
        let image = base.join("evidence.img");
        fs::write(&image, b"evidence bytes").unwrap();
        let identity = real_image_identity(&image);
        let out = base.join("report.html");

        let error = create_auxiliary_file(&identity, &out).unwrap_err();

        assert!(matches!(error, Error::UnsafeDestination(_)));
        assert!(error.to_string().contains("same storage volume"));
        assert!(!out.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn auxiliary_output_creates_a_new_file_and_never_overwrites() {
        let base = temp_base("no-clobber");
        let identity = separate_volume_identity();
        let out = base.join("report.html");

        let mut first = create_auxiliary_file(&identity, &out).unwrap();
        first.file.write_all(b"report").unwrap();
        drop(first);
        assert_eq!(fs::read(&out).unwrap(), b"report");

        let error = create_auxiliary_file(&identity, &out).unwrap_err();
        assert!(matches!(error, Error::UnsafeDestination(_)));
        assert!(error.to_string().contains("already exists"));
        // The existing file was not truncated or replaced.
        assert_eq!(fs::read(&out).unwrap(), b"report");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn auxiliary_directory_creates_files_below_a_validated_root() {
        let base = temp_base("aux-dir");
        let identity = separate_volume_identity();
        let root = base.join("reports");

        let dir = open_auxiliary_directory(&identity, &root).unwrap();
        assert!(dir.path().ends_with("reports"));
        let mut artifacts = dir.create_new_file(Path::new("artifacts.json")).unwrap();
        artifacts.file.write_all(b"{}").unwrap();
        let mut nested = dir
            .create_new_file(&Path::new("sub").join("wordlist.txt"))
            .unwrap();
        nested.file.write_all(b"words").unwrap();

        assert!(dir.path().join("artifacts.json").exists());
        assert!(dir.path().join("sub").join("wordlist.txt").exists());
        let error = dir
            .create_new_file(Path::new("artifacts.json"))
            .unwrap_err();
        assert!(error.to_string().contains("already exists") || matches!(error, Error::Io { .. }));
        let _ = fs::remove_dir_all(&base);
    }
}
