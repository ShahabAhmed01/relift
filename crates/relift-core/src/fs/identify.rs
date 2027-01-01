//! Broad filesystem / volume-container identification.
//!
//! The parsers in this module do not recover files. They answer a narrower and
//! deliberately honest question: *what is on this volume?* A positive
//! identification is useful on its own (it tells the operator that metadata
//! recovery is unsupported and carving is the correct next step), and it
//! prevents a tool from silently reporting "no deleted files" when it simply
//! did not understand the filesystem.
//!
//! Identification is signature-based and bounded: every read is against a
//! small, fixed window and every field access is checked. A corrupt image can
//! therefore never panic this module.
//!
//! Scope note: only [`crate::fs::FsKind::metadata_supported`] kinds are walked
//! for deleted files. Everything identified here is reported, never presented
//! as recovered.

use crate::fs::{FsInfo, FsKind, VolumeRef};
use crate::source::ReadOnlySource;
use crate::util::{u16_be, u16_le, u32_be, u32_le, u64_le};

/// Read a bounded window relative to the volume start.
fn window(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    offset: u64,
    len: usize,
) -> Option<Vec<u8>> {
    let end = offset.checked_add(len as u64)?;
    if end > volume.length {
        return None;
    }
    let abs = volume.offset.checked_add(offset)?;
    let mut buf = vec![0u8; len];
    let read = src.read_at(abs, &mut buf).ok()?;
    if read < len {
        buf.truncate(read);
    }
    Some(buf)
}

fn info(kind: FsKind, detail: &str) -> FsInfo {
    let mut details = std::collections::BTreeMap::new();
    details.insert("signature".to_string(), detail.to_string());
    let warnings = if kind.metadata_supported() {
        Vec::new()
    } else {
        vec![format!(
            "{} is identified but metadata-based deleted-file recovery is not implemented for it; deep carving remains available",
            kind.as_str()
        )]
    };
    FsInfo {
        kind,
        label: None,
        cluster_size: None,
        details,
        warnings,
    }
}

fn ascii_at(buf: &[u8], off: usize, needle: &[u8]) -> bool {
    buf.get(off..off.saturating_add(needle.len())) == Some(needle)
}

/// Identify volume-level signatures that are not handled by a dedicated
/// filesystem parser. Returns `None` when no signature matches.
pub(super) fn identify(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    head: &[u8],
) -> Option<FsInfo> {
    // --- Filesystems whose superblock is inside the buffered head ------------

    // SquashFS: "hsqs" (little-endian) or "sqsh" (big-endian) at offset 0.
    if ascii_at(head, 0, b"hsqs") || ascii_at(head, 0, b"sqsh") {
        return Some(info(FsKind::SquashFs, "SquashFS superblock magic"));
    }

    // CramFS magic 0x28cd3d45 at offset 0.
    if u32_le(head, 0) == Some(0x28cd_3d45) {
        return Some(info(FsKind::CramFs, "CramFS superblock magic"));
    }

    // romfs: "-rom1fs-" at offset 0.
    if ascii_at(head, 0, b"-rom1fs-") {
        return Some(info(FsKind::RomFs, "romfs superblock magic"));
    }

    // JFFS2 is a raw node log; its first node starts with 0x1985.
    if u16_be(head, 0) == Some(0x1985) || u16_le(head, 0) == Some(0x1985) {
        // Only accept if the node header fields look plausible: the node type
        // is one of the documented JFFS2 node types.
        if let Some(kind) = u16_be(head, 2) {
            if matches!(kind, 0xe001 | 0xe002 | 0x2001 | 0x2002 | 0x2003 | 0x2004) {
                return Some(info(FsKind::Jffs2, "JFFS2 node magic"));
            }
        }
    }

    // Minix v1/v2/v3: superblock at offset 1024, magic at +16.
    // 0x137F/0x138F = v1, 0x2468/0x2478 = v2, 0x4d5a = v3.
    if head.len() >= 1024 + 18 {
        if let Some(magic) = u16_le(head, 1024 + 16) {
            if matches!(magic, 0x137F | 0x138F | 0x2468 | 0x2478 | 0x4D5A) {
                return Some(info(
                    FsKind::Minix,
                    match magic {
                        0x4D5A => "Minix v3 superblock magic",
                        0x2468 | 0x2478 => "Minix v2 superblock magic",
                        _ => "Minix v1 superblock magic",
                    },
                ));
            }
        }
    }

    // NILFS2: magic 0x3434 at superblock offset 0x406 (superblock at 1024).
    if head.len() >= 1024 + 0x408 {
        if u16_le(head, 1024 + 0x406) == Some(0x3434) {
            return Some(info(FsKind::Nilfs2, "NILFS2 superblock magic"));
        }
    }

    // F2FS: magic 0xF2F52010 at offset 1024.
    if u32_le(head, 1024) == Some(0xF2F5_2010) {
        return Some(info(FsKind::F2fs, "F2FS superblock magic"));
    }

    // EROFS: magic 0xE0F5E1E2 at offset 1024.
    if u32_le(head, 1024) == Some(0xE0F5_E1E2) {
        return Some(info(FsKind::Erofs, "EROFS superblock magic"));
    }

    // ReiserFS stores its superblock at 64 KiB (and sometimes 8 KiB).
    for off in [8 * 1024u64, 64 * 1024u64] {
        if let Some(buf) = window(src, volume, off, 128) {
            if ascii_at(&buf, 0, b"ReIsErFs")
                || ascii_at(&buf, 0, b"ReIsEr2Fs")
                || ascii_at(&buf, 0, b"ReIsEr3Fs")
            {
                let label = if ascii_at(&buf, 0, b"ReIsEr2Fs") {
                    "ReiserFS v3 (ReIsEr2Fs)"
                } else if ascii_at(&buf, 0, b"ReIsEr3Fs") {
                    "ReiserFS (ReIsEr3Fs)"
                } else {
                    "ReiserFS v1/v2"
                };
                return Some(info(FsKind::ReiserFs, label));
            }
        }
    }

    // JFS: "JFS1" at offset 0x8000.
    if let Some(buf) = window(src, volume, 0x8000, 16) {
        if ascii_at(&buf, 0, b"JFS1") {
            return Some(info(FsKind::Jfs, "JFS superblock magic"));
        }
    }

    // UFS1/UFS2: superblock at 8 KiB or 64 KiB; magic at +1372.
    // Accept both endiannesses because UFS images exist for both.
    for off in [8 * 1024u64, 64 * 1024u64] {
        if let Some(buf) = window(src, volume, off, 1400) {
            let at = 1372usize;
            if let Some(magic) = u32_le(&buf, at) {
                if magic == 0x0001_1954 || magic == 0x1954_0119 {
                    return Some(info(FsKind::Ufs, "UFS2 superblock magic"));
                }
            }
            if let Some(magic) = u32_be(&buf, at) {
                if magic == 0x0001_1954 || magic == 0x1954_0119 {
                    return Some(info(FsKind::Ufs, "UFS2 superblock magic"));
                }
            }
        }
    }

    // UDF: "BEA01" volume recognition sequence normally lives at sector 16
    // (offset 32769 for the identifier after the descriptor tag).
    if head.len() >= 32774 && ascii_at(head, 32769, b"BEA01") {
        return Some(info(FsKind::Udf, "UDF BEA01 volume recognition sequence"));
    }
    // Anchor volume descriptor at sector 256 (usually 2048-byte sectors).
    if let Some(buf) = window(src, volume, 256 * 2048, 16) {
        // Descriptor tag identifier 2 = anchor volume descriptor.
        if u16_le(&buf, 0) == Some(2) {
            return Some(info(FsKind::Udf, "UDF anchor volume descriptor"));
        }
    }

    // LVM2 physical volume: "LABELONE" at sector 1, then "LVM2 001".
    if let Some(buf) = window(src, volume, 512, 512) {
        if ascii_at(&buf, 0, b"LABELONE") || (buf.len() > 24 && ascii_at(&buf, 24, b"LVM2 001")) {
            return Some(info(
                FsKind::Lvm2PhysicalVolume,
                "LVM2 physical-volume label",
            ));
        }
    }

    // Linux md RAID superblock 1.x at offset 4096 (v1.2) or 0 (v1.1).
    for off in [0u64, 4096u64] {
        if let Some(buf) = window(src, volume, off, 16) {
            if u32_le(&buf, 0) == Some(0xA92B_4EFC) {
                return Some(info(FsKind::LinuxMdRaid, "Linux md RAID superblock"));
            }
        }
    }

    // Bcachefs: superblock magic is little-endian at offset 4096.
    if let Some(buf) = window(src, volume, 4096, 16) {
        if u64_le(&buf, 0) == Some(0xc685_73f6_4bd9_b8d0) {
            return Some(info(FsKind::Bcachefs, "bcachefs superblock magic"));
        }
    }

    // ZFS vdev labels: uberblock arrays start at label offset + 128 KiB.
    // Labels sit at 256 KiB, 512 KiB, 768 KiB and 1 MiB.
    for base in [0x40000u64, 0x80000u64, 0xC0000u64, 0x100000u64] {
        if let Some(buf) = window(src, volume, base + 0x20000, 8) {
            if u64_le(&buf, 0) == Some(0x00BA_B10C) {
                return Some(info(FsKind::Zfs, "ZFS uberblock magic"));
            }
        }
    }

    // Linux swap signature lives at the end of the first page (offset 1024 +
    // page_size - 10). Accept common page sizes.
    for page in [4096u64, 8192, 16384, 65536] {
        let off = 1024 + page.saturating_sub(10);
        if let Some(buf) = window(src, volume, off, 10) {
            if ascii_at(&buf, 0, b"SWAPSPACE2") || ascii_at(&buf, 0, b"SWAP-SPACE") {
                return Some(info(FsKind::LinuxSwap, "Linux swap signature"));
            }
        }
    }

    // OCFS2: "OCFSV2" appears in the superblock. The superblock is in the
    // second block (offset 1024 for 512-byte sectors, or 4096 for 4K).
    for off in [1024u64, 4096u64] {
        if let Some(buf) = window(src, volume, off, 4096) {
            if crate::util::find_subslice(&buf, b"OCFSV2").is_some() {
                return Some(info(FsKind::Ocfs2, "OCFS2 superblock signature"));
            }
        }
    }

    None
}

/// Identify encryption / container headers separately from filesystems.
/// These are not [`FsKind`] values because they wrap a volume rather than
/// describing an on-disk file tree.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VolumeWrapper {
    pub kind: String,
    pub detail: String,
    pub offset: u64,
    /// Human guidance, never a decryption claim.
    pub guidance: String,
}

pub(super) fn identify_wrapper(volume: &VolumeRef, head: &[u8]) -> Option<VolumeWrapper> {
    let at_volume = |detail: &str| VolumeWrapper {
        kind: String::new(),
        detail: detail.to_string(),
        offset: volume.offset,
        guidance: String::new(),
    };

    // LUKS1/LUKS2 share the same magic; the version is at offset 6.
    if ascii_at(head, 0, b"LUKS\xba\xbe") {
        let version = u16_be(head, 6).unwrap_or(0);
        let mut w = at_volume(if version == 2 {
            "LUKS2 encrypted volume"
        } else {
            "LUKS1 encrypted volume"
        });
        w.kind = "luks".into();
        w.guidance = "The volume is LUKS encrypted. Relift can unlock LUKS1/LUKS2 with a passphrase or keyfile via `relift unlock` and write a decrypted plaintext image to a separate volume; then scan that image. Relift does not crack or bypass encryption.".into();
        return Some(w);
    }

    // BitLocker: the NTFS OEM ID field contains "-FVE-FS-".
    if ascii_at(head, 3, b"-FVE-FS-") {
        let mut w = at_volume("BitLocker-encrypted volume");
        w.kind = "bitlocker".into();
        w.guidance = "BitLocker metadata is present. Use the recovery key or password with Windows tooling to unlock a copy; Relift does not bypass encryption.".into();
        return Some(w);
    }

    // APFS encrypted volumes are detected via the container superblock's
    // volume-superblock encrypted flag in [`crate::fs::apfs::detect_encrypted_volume`],
    // which reads actual APFS metadata structures rather than short markers.
    // Identification only — credential unlock remains fail-closed.

    // VeraCrypt/TrueCrypt volumes have no reliable magic. Do not guess.
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    const MIB: usize = 1024 * 1024;

    fn probe_bytes(len: usize, patch: &dyn Fn(&mut [u8])) -> Option<FsInfo> {
        let mut data = vec![0u8; len];
        patch(&mut data);
        let src = BufferSource::new(data.clone());
        let volume = VolumeRef::new(0, data.len() as u64);
        identify(&src, &volume, &data)
    }

    fn expect_kind(len: usize, patch: &dyn Fn(&mut [u8]), kind: FsKind) {
        let info = probe_bytes(len, patch).unwrap_or_else(|| panic!("{kind:?} not identified"));
        assert_eq!(info.kind, kind);
        if !kind.metadata_supported() {
            assert!(!info.warnings.is_empty(), "unsupported kinds must warn");
        }
    }

    #[test]
    fn identifies_squashfs() {
        expect_kind(MIB, &|b| b[0..4].copy_from_slice(b"hsqs"), FsKind::SquashFs);
    }

    #[test]
    fn identifies_big_endian_squashfs() {
        expect_kind(MIB, &|b| b[0..4].copy_from_slice(b"sqsh"), FsKind::SquashFs);
    }

    #[test]
    fn identifies_cramfs() {
        expect_kind(
            MIB,
            &|b| b[0..4].copy_from_slice(&0x28cd_3d45u32.to_le_bytes()),
            FsKind::CramFs,
        );
    }

    #[test]
    fn identifies_romfs() {
        expect_kind(
            MIB,
            &|b| b[0..8].copy_from_slice(b"-rom1fs-"),
            FsKind::RomFs,
        );
    }

    #[test]
    fn identifies_jffs2() {
        expect_kind(
            MIB,
            &|b| {
                b[0..2].copy_from_slice(&0x1985u16.to_be_bytes());
                b[2..4].copy_from_slice(&0xe001u16.to_be_bytes());
            },
            FsKind::Jffs2,
        );
    }

    #[test]
    fn identifies_minix_v1_and_v2() {
        for (magic, label) in [(0x137Fu16, "v1"), (0x2468u16, "v2")] {
            let info = probe_bytes(MIB, &|b| {
                b[1024 + 16..1024 + 18].copy_from_slice(&magic.to_le_bytes())
            })
            .unwrap_or_else(|| panic!("Minix {label} not identified"));
            assert_eq!(info.kind, FsKind::Minix);
        }
    }

    #[test]
    fn identifies_f2fs_and_erofs() {
        expect_kind(
            MIB,
            &|b| b[1024..1028].copy_from_slice(&0xF2F5_2010u32.to_le_bytes()),
            FsKind::F2fs,
        );
        expect_kind(
            MIB,
            &|b| b[1024..1028].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes()),
            FsKind::Erofs,
        );
    }

    #[test]
    fn identifies_nilfs2() {
        expect_kind(
            MIB,
            &|b| b[1024 + 0x406..1024 + 0x408].copy_from_slice(&0x3434u16.to_le_bytes()),
            FsKind::Nilfs2,
        );
    }

    #[test]
    fn identifies_reiserfs_at_64k() {
        expect_kind(
            MIB,
            &|b| b[64 * 1024..64 * 1024 + 9].copy_from_slice(b"ReIsEr2Fs"),
            FsKind::ReiserFs,
        );
    }

    #[test]
    fn identifies_jfs_and_ufs() {
        expect_kind(
            MIB,
            &|b| b[0x8000..0x8004].copy_from_slice(b"JFS1"),
            FsKind::Jfs,
        );
        expect_kind(
            MIB,
            &|b| b[8 * 1024 + 1372..8 * 1024 + 1376].copy_from_slice(&0x1954_0119u32.to_le_bytes()),
            FsKind::Ufs,
        );
    }

    #[test]
    fn identifies_udf_anchor_descriptor() {
        expect_kind(
            2 * MIB,
            &|b| {
                let at = 256 * 2048;
                b[at..at + 2].copy_from_slice(&2u16.to_le_bytes());
            },
            FsKind::Udf,
        );
    }

    #[test]
    fn identifies_linux_swap() {
        expect_kind(
            MIB,
            &|b| {
                let at = 1024 + 4096 - 10;
                b[at..at + 10].copy_from_slice(b"SWAPSPACE2");
            },
            FsKind::LinuxSwap,
        );
    }

    #[test]
    fn identifies_lvm2_physical_volume() {
        expect_kind(
            MIB,
            &|b| {
                b[512..520].copy_from_slice(b"LABELONE");
                b[512 + 24..512 + 32].copy_from_slice(b"LVM2 001");
            },
            FsKind::Lvm2PhysicalVolume,
        );
    }

    #[test]
    fn identifies_linux_md_and_bcachefs() {
        expect_kind(
            MIB,
            &|b| b[4096..4100].copy_from_slice(&0xA92B_4EFCu32.to_le_bytes()),
            FsKind::LinuxMdRaid,
        );
        expect_kind(
            MIB,
            &|b| b[4096..4104].copy_from_slice(&0xc685_73f6_4bd9_b8d0u64.to_le_bytes()),
            FsKind::Bcachefs,
        );
    }

    #[test]
    fn identifies_zfs_label() {
        expect_kind(
            2 * MIB,
            &|b| {
                let at = 0x40000 + 0x20000;
                b[at..at + 8].copy_from_slice(&0x00BA_B10Cu64.to_le_bytes());
            },
            FsKind::Zfs,
        );
    }

    #[test]
    fn identifies_ocfs2() {
        expect_kind(
            MIB,
            &|b| b[4096..4096 + 6].copy_from_slice(b"OCFSV2"),
            FsKind::Ocfs2,
        );
    }

    #[test]
    fn identifies_luks1_and_luks2_wrappers() {
        let mut data = vec![0u8; 4096];
        data[0..6].copy_from_slice(b"LUKS\xba\xbe");
        data[6..8].copy_from_slice(&2u16.to_be_bytes());
        let volume = VolumeRef::new(0, data.len() as u64);
        let wrapper = identify_wrapper(&volume, &data).expect("LUKS2 should be detected");
        assert_eq!(wrapper.kind, "luks");
        assert!(wrapper.detail.contains("LUKS2"));
        assert!(!wrapper.guidance.is_empty());
    }

    #[test]
    fn identifies_bitlocker_wrapper() {
        let mut data = vec![0u8; 4096];
        data[3..11].copy_from_slice(b"-FVE-FS-");
        let volume = VolumeRef::new(0, data.len() as u64);
        let wrapper = identify_wrapper(&volume, &data).expect("BitLocker should be detected");
        assert_eq!(wrapper.kind, "bitlocker");
    }

    #[test]
    fn does_not_guess_for_random_data() {
        let mut data = vec![0u8; 2 * MIB];
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = (i.wrapping_mul(2654435761) >> 13) as u8;
        }
        let src = BufferSource::new(data.clone());
        let volume = VolumeRef::new(0, data.len() as u64);
        assert!(identify(&src, &volume, &data).is_none());
        assert!(identify_wrapper(&volume, &data).is_none());
    }

    #[test]
    fn supported_kinds_do_not_warn() {
        let info = super::info(FsKind::Ntfs, "test");
        assert!(info.warnings.is_empty());
    }
}
