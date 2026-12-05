//! APFS decmpfs transparent file decompression.
//!
//! APFS supports transparent file compression via the `com.apple.decmpfs`
//! extended attribute. A compressed file has an empty data fork and stores
//! its content in the decmpfs extended attribute (for small files) or in
//! the resource fork (`com.apple.ResourceFork`) for larger files.
//!
//! Supported methods:
//!   - 3/4: zlib (deflate)
//!   - 7/8: LZVN (Apple's byte-oriented LZ77)
//!   - 9/10: stored (uncompressed)
//!   - 11/12: LZFSE (reported, not decoded)
//!   - 13/14: LZBITMAP (reported, not decoded)
//!
//! Strategy adapted from:
//!   - Kokino `crates/kokino-mac/src/decmpfs.rs` (Apache-2.0; copyright Kokino
//     project contributors; https://github.com/kokino/kokino)
//!
//! Relift is GPL-3.0-or-later. Apache-2.0 code is compatible with GPL-3.0-or-later
//! when combined under GPL terms; this file is therefore licensed under
//! GPL-3.0-or-later as part of Relift, with attribution to the Kokino project
//! for the decmpfs decompression concepts.
//!
//! Not yet implemented: LZFSE (methods 11/12), LZBITMAP (methods 13/14).

use crate::error::{Error, Result};
use std::io::Read;

// APFS decmpfs extended attribute name.
pub const XATTR: &str = "com.apple.decmpfs";
// APFS resource fork extended attribute name.
pub const RSRC: &str = "com.apple.ResourceFork";
// Largest file decompressed in one go.
const MAX_SIZE: u64 = 1 << 30;
// Chunk size for resource fork decompression.
pub const CHUNK: usize = 64 << 10;

fn le32(b: &[u8], o: usize) -> Option<u32> {
    let end = o.checked_add(4)?;
    b.get(o..end)
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}

fn le64(b: &[u8], o: usize) -> Option<u64> {
    let end = o.checked_add(8)?;
    b.get(o..end)
        .map(|x| u64::from_le_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]))
}

/// Parse the decmpfs extended attribute header: 8-byte magic "fpmc",
/// 4-byte method, 8-byte uncompressed size.
pub fn header(attr: &[u8]) -> Result<(u32, u64)> {
    if attr.len() < 16 || &attr[0..4] != b"fpmc" {
        return Err(Error::corrupt("not a decmpfs attribute"));
    }
    let method = le32(attr, 4)
        .ok_or_else(|| Error::corrupt("decmpfs attribute too short for method field"))?
        as u32;
    let size = le64(attr, 8)
        .ok_or_else(|| Error::corrupt("decmpfs attribute too short for size field"))?;
    Ok((method, size))
}

/// Decompress a decmpfs attribute. `rsrc` is the resource fork content
/// (needed for even-numbered methods that store chunks in the resource fork).
pub fn decompress(attr: &[u8], rsrc: Option<&[u8]>) -> Result<Vec<u8>> {
    let (method, size) = header(attr)?;
    if size > MAX_SIZE {
        return Err(Error::corrupt(format!(
            "compressed file of {} bytes is larger than the {} byte limit",
            size, MAX_SIZE
        )));
    }
    let size = size as usize;
    let inline = &attr[16..];
    let mut out = match method {
        3 => block(inline, size, Codec::Zlib)?,
        7 => block(inline, size, Codec::Lzvn)?,
        11 => block(inline, size, Codec::Lzfse)?,
        9 => inline.to_vec(),
        4 => {
            let r =
                rsrc.ok_or_else(|| Error::corrupt("resource fork missing for decmpfs method 4"))?;
            let base = (be32(r, 0)? + 4) as usize;
            let n = le32(r, base).ok_or_else(|| Error::corrupt("resource fork header too short"))?
                as usize;
            let mut out = Vec::with_capacity(size.min(64 << 20));
            for i in 0..n.min(size.div_ceil(CHUNK) + 1) {
                let (o, l) = (
                    le32(r, base + 4 + 8 * i)
                        .ok_or_else(|| Error::corrupt("resource fork offset out of bounds"))?
                        as usize,
                    le32(r, base + 8 + 8 * i)
                        .ok_or_else(|| Error::corrupt("resource fork length out of bounds"))?
                        as usize,
                );
                let d = r.get(o..o + l).ok_or_else(|| {
                    Error::corrupt(format!("compressed chunk {} outside the resource fork", i))
                })?;
                out.extend(block(
                    d,
                    CHUNK.min(size - out.len().min(size)),
                    Codec::Zlib,
                )?);
                if out.len() >= size {
                    break;
                }
            }
            out
        }
        8 | 10 | 12 => {
            let r =
                rsrc.ok_or_else(|| Error::corrupt("resource fork missing for decmpfs method"))?;
            let first = le32(r, 0)
                .ok_or_else(|| Error::corrupt("resource fork header too short"))?
                as usize;
            let n = (first / 4).saturating_sub(1);
            let mut out = Vec::with_capacity(size.min(64 << 20));
            for i in 0..n.min(size.div_ceil(CHUNK) + 1) {
                let (a, b) = (
                    le32(r, 4 * i)
                        .ok_or_else(|| Error::corrupt("resource fork offset out of bounds"))?
                        as usize,
                    le32(r, 4 * i + 4)
                        .ok_or_else(|| Error::corrupt("resource fork length out of bounds"))?
                        as usize,
                );
                let d = r.get(a..b).ok_or_else(|| {
                    Error::corrupt(format!("compressed chunk {} outside the resource fork", i))
                })?;
                let want = CHUNK.min(size - out.len().min(size));
                out.extend(match method {
                    8 => block(d, want, Codec::Lzvn)?,
                    12 => block(d, want, Codec::Lzfse)?,
                    _ => d.to_vec(),
                });
                if out.len() >= size {
                    break;
                }
            }
            out
        }
        m => {
            return Err(Error::corrupt(format!(
                "compression method {} ({}) is not decoded yet",
                m,
                method_name(m)
            )))
        }
    };
    out.truncate(size);
    Ok(out)
}

#[derive(Clone, Copy)]
enum Codec {
    Zlib,
    Lzvn,
    Lzfse,
}

/// One compressed block. A first byte of 0xFF (zlib) or 0x06 (LZVN) means
/// the rest is stored as is; an LZFSE block that is not a stream ("bvx")
/// is taken the same way.
fn block(d: &[u8], want: usize, c: Codec) -> Result<Vec<u8>> {
    match (c, d.first()) {
        (Codec::Zlib, Some(0xFF)) | (Codec::Lzvn, Some(0x06)) => {
            Ok(d[1..d.len().min(want + 1)].to_vec())
        }
        (Codec::Zlib, _) => {
            let mut out = Vec::with_capacity(want);
            flate2::read::ZlibDecoder::new(d)
                .take(want as u64)
                .read_to_end(&mut out)
                .map_err(|e| Error::corrupt(format!("zlib decompress failed: {e}")))?;
            Ok(out)
        }
        (Codec::Lzvn, _) => lzvn(d, want),
        (Codec::Lzfse, _) if d.starts_with(b"bvx") => {
            // LZFSE stream block - not decoded yet.
            Err(Error::corrupt("LZFSE stream block not decoded yet"))
        }
        (Codec::Lzfse, Some(0xFF | 0x06)) => Ok(d[1..d.len().min(want + 1)].to_vec()),
        (Codec::Lzfse, _) => Err(Error::corrupt("LZFSE block does not start with a stream")),
    }
}

/// LZVN, Apple's byte-oriented LZ77 variant (the format of lzvn_decode in
/// Apple's LZFSE reference code).
pub fn lzvn(src: &[u8], want: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(want.min(64 << 20));
    let mut p = 0usize;
    let mut d_prev = 0usize;
    let get = |i: usize| -> Result<usize> {
        src.get(i)
            .map(|&b| b as usize)
            .ok_or_else(|| Error::corrupt("LZVN data ends early"))
    };
    while out.len() < want {
        let op = get(p)?;
        let (l, m, d, n) = match op {
            0x06 => break, // end of stream
            0x0E | 0x16 => (0, 0, d_prev, 1),
            0x70..=0x7F | 0xD0..=0xDF => {
                return Err(Error::corrupt(format!("bad LZVN opcode 0x{:02x}", op)))
            }
            0x1E | 0x26 | 0x2E | 0x36 | 0x3E => {
                return Err(Error::corrupt(format!("bad LZVN opcode 0x{:02x}", op)))
            }
            0xA0..=0xBF => {
                let w = get(p + 1)? | (get(p + 2)? << 8);
                ((op >> 3) & 3, (((op & 7) << 2) | (w & 3)) + 3, w >> 2, 3)
            }
            0xE0 => (get(p + 1)? + 16, 0, d_prev, 2),
            0xE1..=0xEF => (op & 0xF, 0, d_prev, 1),
            0xF0 => (0, get(p + 1)? + 16, d_prev, 2),
            0xF1..=0xFF => (0, op & 0xF, d_prev, 1),
            _ => match op & 7 {
                6 => (op >> 6, ((op >> 3) & 7) + 3, d_prev, 1),
                7 => (
                    op >> 6,
                    ((op >> 3) & 7) + 3,
                    get(p + 1)? | (get(p + 2)? << 8),
                    3,
                ),
                _ => (op >> 6, ((op >> 3) & 7) + 3, (op & 7) << 8 | get(p + 1)?, 2),
            },
        };
        p += n;
        let lits = src
            .get(p..p + l)
            .ok_or_else(|| Error::corrupt("LZVN literals past the end"))?;
        out.extend_from_slice(lits);
        p += l;
        if m > 0 {
            if d == 0 || d > out.len() {
                return Err(Error::corrupt(format!(
                    "LZVN match distance {} outside the output",
                    d
                )));
            }
            let start = out.len() - d;
            for i in 0..m {
                let b = out[start + i];
                out.push(b);
            }
            d_prev = d;
        }
    }
    out.truncate(want);
    Ok(out)
}

fn be32(b: &[u8], o: usize) -> Result<u64> {
    let end = o
        .checked_add(4)
        .ok_or_else(|| Error::corrupt("offset out of bounds"))?;
    b.get(o..end)
        .map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]) as u64)
        .ok_or_else(|| Error::corrupt("resource fork too short for header"))
}

pub fn method_name(m: u32) -> &'static str {
    match m {
        3 | 4 => "zlib",
        7 | 8 => "LZVN",
        9 | 10 => "stored",
        11 | 12 => "LZFSE",
        13 | 14 => "LZBITMAP",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn decmpfs_header_parses() {
        let mut attr = [0u8; 16];
        attr[0..4].copy_from_slice(b"fpmc");
        attr[4..8].copy_from_slice(&(3u32).to_le_bytes()); // method = zlib
        attr[8..16].copy_from_slice(&(100u64).to_le_bytes()); // size = 100
        let (method, size) = header(&attr).unwrap();
        assert_eq!(method, 3);
        assert_eq!(size, 100);
    }

    #[test]
    fn decmpfs_header_rejects_non_decmpfs() {
        let attr = [0u8; 16];
        assert!(header(&attr).is_err());
    }

    #[test]
    fn decmpfs_method_name() {
        assert_eq!(method_name(3), "zlib");
        assert_eq!(method_name(7), "LZVN");
        assert_eq!(method_name(9), "stored");
        assert_eq!(method_name(11), "LZFSE");
        assert_eq!(method_name(99), "unknown");
    }

    #[test]
    fn decmpfs_zlib_decompresses() {
        // zlib-compress "hello world" repeated 10 times
        let data = b"hello world".repeat(10);
        let mut compressed = Vec::new();
        {
            let mut encoder =
                flate2::write::ZlibEncoder::new(&mut compressed, flate2::Compression::default());
            encoder.write_all(&data).unwrap();
            encoder.finish().unwrap();
        }
        // Build decmpfs attribute: "fpmc" + method(3) + size + compressed data
        let mut attr = Vec::new();
        attr.extend_from_slice(b"fpmc");
        attr.extend_from_slice(&(3u32).to_le_bytes());
        attr.extend_from_slice(&(data.len() as u64).to_le_bytes());
        attr.extend_from_slice(&compressed);

        let result = decompress(&attr, None).unwrap();
        assert_eq!(result, data);
    }

    #[test]
    fn lzvn_basics() {
        // E3 "abc" (three literals), then a 6-byte match at distance 3
        // (sml_d: 00 011 000 / 03), then end of stream.
        let src = [0xE3, b'a', b'b', b'c', 0x18, 0x03, 0x06];
        assert_eq!(lzvn(&src, 9).unwrap(), b"abcabcabc");
        assert!(lzvn(&[0x70], 4).is_err());
        assert!(lzvn(&[0x00, 0x05], 4).is_err()); // distance past the output
    }

    #[test]
    fn decmpfs_rejects_unknown_method() {
        let mut attr = [0u8; 16];
        attr[0..4].copy_from_slice(b"fpmc");
        attr[4..8].copy_from_slice(&(99u32).to_le_bytes()); // unknown method
        attr[8..16].copy_from_slice(&(100u64).to_le_bytes());
        assert!(decompress(&attr, None).is_err());
    }

    #[test]
    fn decmpfs_rejects_lzfse() {
        let mut attr = [0u8; 16];
        attr[0..4].copy_from_slice(b"fpmc");
        attr[4..8].copy_from_slice(&(11u32).to_le_bytes()); // method = LZFSE
        attr[8..16].copy_from_slice(&(100u64).to_le_bytes());
        assert!(decompress(&attr, None).is_err());
    }
}
