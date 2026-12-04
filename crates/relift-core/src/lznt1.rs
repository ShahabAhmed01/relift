//! LZNT1 decompression (the compression used by NTFS `$DATA` attributes).
//!
//! NTFS compresses a file in *compression units* of 16 clusters. Each unit is
//! stored as one or more LZNT1 chunks of at most 4096 decompressed bytes. This
//! module implements the decompressor only; Relift never compresses and never
//! writes to a source.
//!
//! The format is documented in [MS-XCA] section 2.5. Two details are easy to
//! get wrong and are handled explicitly here:
//!
//! * A chunk header with bit `0x8000` set is compressed; otherwise the chunk
//!   stores raw bytes. The low 12 bits are `size - 3`, so the total chunk size
//!   (including the 2-byte header) is `3 + (header & 0x0fff)`.
//! * A phrase token's offset field is *variable width*: it narrows as the
//!   decompressed position grows. Treating it as a fixed 4-bit field (a common
//!   shortcut) corrupts matches beyond the first 16 bytes of a chunk.
//!
//! Every read is bounds-checked and every back-reference is validated before
//! copying, so a damaged or hostile image yields an error instead of a panic.

use std::fmt;

/// Chunk size in decompressed bytes, fixed by the format.
pub const CHUNK_SIZE: usize = 4096;

/// Compression unit used by NTFS: 16 clusters.
pub const NTFS_UNIT_CLUSTERS: u64 = 16;

/// Maximum decompressed bytes accepted for one call. NTFS units are at most
/// 64 KiB with 4 KiB clusters; the cap prevents a corrupt header from making a
/// caller allocate unbounded memory.
pub const MAX_OUTPUT: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lznt1Error {
    /// Input ended in the middle of a chunk header, token, or literal.
    Truncated,
    /// A phrase referenced bytes before the start of the output.
    BadOffset,
    /// A chunk header claimed more bytes than the input contains.
    BadChunkSize,
    /// Output exceeded the caller's limit.
    OutputTooLarge,
    /// The caller supplied an unsupported output limit.
    InvalidLimit,
}

impl fmt::Display for Lznt1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Truncated => "LZNT1 stream is truncated",
            Self::BadOffset => "LZNT1 phrase references before the output start",
            Self::BadChunkSize => "LZNT1 chunk size exceeds the available input",
            Self::OutputTooLarge => "LZNT1 output exceeds the requested limit",
            Self::InvalidLimit => "LZNT1 output limit is zero or too large",
        };
        f.write_str(text)
    }
}

impl std::error::Error for Lznt1Error {}

/// Decompress an LZNT1 stream, returning at most `limit` bytes.
///
/// `limit` is normally the uncompressed size of one NTFS compression unit. A
/// stream that would expand past the limit stops cleanly at the limit (the
/// caller truncates to the recorded file size anyway).
pub fn decompress(input: &[u8], limit: usize) -> Result<Vec<u8>, Lznt1Error> {
    if limit == 0 || limit > MAX_OUTPUT {
        return Err(Lznt1Error::InvalidLimit);
    }
    let mut out: Vec<u8> = Vec::new();
    let mut at = 0usize;
    while at + 2 <= input.len() && out.len() < limit {
        let header = u16::from_le_bytes([input[at], input[at + 1]]);
        if header == 0 {
            break; // documented terminator
        }
        let chunk_len = 3 + usize::from(header & 0x0fff);
        let chunk_end = at.checked_add(chunk_len).ok_or(Lznt1Error::BadChunkSize)?;
        if chunk_end > input.len() {
            return Err(Lznt1Error::BadChunkSize);
        }
        let payload = &input[at + 2..chunk_end];
        let before = out.len();
        if header & 0x8000 != 0 {
            decompress_chunk(payload, &mut out, limit)?;
        } else {
            let take = payload.len().min(CHUNK_SIZE).min(limit - out.len());
            out.extend_from_slice(&payload[..take]);
        }
        // Each chunk represents a full 4096-byte window. When a compressed
        // chunk expands to less than that and another chunk follows, the gap is
        // logically zero-filled (this matches the reference decoder).
        let produced = out.len() - before;
        if produced < CHUNK_SIZE && at + chunk_len < input.len() && out.len() < limit {
            let pad = (CHUNK_SIZE - produced).min(limit - out.len());
            out.resize(out.len() + pad, 0);
        }
        at = chunk_end;
    }
    Ok(out)
}

fn decompress_chunk(payload: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<(), Lznt1Error> {
    // Offsets are encoded with progressively more bits as the chunk grows:
    // 4 bits for the first 16 bytes, 5 for the next 32, and so on up to 12.
    const MAX_OFFSET: [usize; 9] = [0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800, 0x1000];
    let chunk_start = out.len();
    let mut at = 0usize;
    while at < payload.len() && out.len() - chunk_start < CHUNK_SIZE && out.len() < limit {
        let flags = payload[at];
        at += 1;
        for bit in 0..8 {
            if at >= payload.len() || out.len() - chunk_start >= CHUNK_SIZE || out.len() >= limit {
                break;
            }
            let position = out.len() - chunk_start;
            let index = MAX_OFFSET
                .iter()
                .position(|max| position < *max)
                .unwrap_or(MAX_OFFSET.len() - 1);
            if flags & (1 << bit) == 0 {
                out.push(payload[at]);
                at += 1;
                continue;
            }
            if at + 2 > payload.len() {
                return Err(Lznt1Error::Truncated);
            }
            let pair = u16::from_le_bytes([payload[at], payload[at + 1]]);
            at += 2;
            let offset_bits = 12 - index as u32;
            let offset_mask = (1u16 << offset_bits) - 1;
            let offset = 1 + usize::from(pair >> offset_bits);
            let length = 3 + usize::from(pair & offset_mask);
            if offset > position {
                return Err(Lznt1Error::BadOffset);
            }
            let available = (CHUNK_SIZE - position).min(limit - out.len()).min(length);
            // Back-references may overlap the bytes they produce, so copy one
            // byte at a time from a moving source index.
            for _ in 0..available {
                let byte = out[out.len() - offset];
                out.push(byte);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chunk that stores its 4096 bytes uncompressed.
    fn raw_chunk(data: &[u8]) -> Vec<u8> {
        assert!(data.len() <= CHUNK_SIZE);
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&0x3fffu16.to_le_bytes());
        let mut body = data.to_vec();
        body.resize(CHUNK_SIZE, 0);
        chunk.extend_from_slice(&body);
        chunk
    }

    /// A compressed chunk for a repeated byte run: three literals followed by
    /// one phrase of `len` bytes at offset 1.
    fn repeated_byte_chunk(byte: u8, len: usize) -> Vec<u8> {
        assert!((3..=0x1002).contains(&len));
        let pair: u16 = ((len - 3) & 0x0fff) as u16; // offset 1 -> offset bits 0
        let payload = [
            0x08, // flag: only token 3 is a phrase
            byte,
            byte,
            byte,
            pair as u8,
            (pair >> 8) as u8,
        ];
        let total = payload.len() + 2;
        let header = 0xb000u16 | (total as u16 - 3);
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&header.to_le_bytes());
        chunk.extend_from_slice(&payload);
        chunk
    }

    #[test]
    fn decodes_uncompressed_chunk() {
        let data = b"hello uncompressed chunk";
        let out = decompress(&raw_chunk(data), CHUNK_SIZE).unwrap();
        assert_eq!(out.len(), CHUNK_SIZE);
        assert_eq!(&out[..data.len()], data);
        assert!(out[data.len()..].iter().all(|b| *b == 0));
    }

    #[test]
    fn decodes_literal_phrase_sequence() {
        // Four tokens: 'A', 'B', 'C', then a phrase copying 6 bytes from
        // offset 3, which yields "ABCABCABC".
        let pair = 0x2003u16; // offset field = 2 -> distance 3, length 6
        let payload = [0x08u8, b'A', b'B', b'C', pair as u8, (pair >> 8) as u8];
        let total = payload.len() + 2;
        let header = 0xb000u16 | (total as u16 - 3);
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&header.to_le_bytes());
        chunk.extend_from_slice(&payload);
        let out = decompress(&chunk, CHUNK_SIZE).unwrap();
        assert_eq!(&out, b"ABCABCABC");
    }

    #[test]
    fn decodes_zero_runs() {
        let mut input = repeated_byte_chunk(0, 4096);
        input.extend(repeated_byte_chunk(0, 4096));
        let out = decompress(&input, 8192).unwrap();
        assert_eq!(out.len(), 8192);
        assert!(out.iter().all(|b| *b == 0));
    }

    #[test]
    fn advances_offset_width_with_output_position() {
        // Fill 0x40 bytes with distinct literals, then emit one phrase with
        // offset 0x3f. At position 0x40 the offset field is 9 bits wide, so a
        // decoder that assumes a fixed 4-bit field computes a different
        // distance and copies the wrong bytes.
        let mut payload = Vec::new();
        payload.push(0x00); // eight literal tokens
        for b in 0u8..8 {
            payload.push(b);
        }
        payload.push(0x00); // next 8 literals
        for b in 8u8..16 {
            payload.push(b);
        }
        payload.push(0x00);
        for b in 16u8..24 {
            payload.push(b);
        }
        payload.push(0x00);
        for b in 24u8..32 {
            payload.push(b);
        }
        payload.push(0x00);
        for b in 32u8..40 {
            payload.push(b);
        }
        payload.push(0x00);
        for b in 40u8..48 {
            payload.push(b);
        }
        payload.push(0x00);
        for b in 48u8..56 {
            payload.push(b);
        }
        payload.push(0x00);
        for b in 56u8..64 {
            payload.push(b);
        }
        // One phrase token at position 0x40: offset = 0x3f, length = 4.
        // 9 offset bits (index 3 at position 64), so
        // pair = (offset - 1) << 9 | (length - 3).
        let pair: u16 = ((0x3fu16 - 1) << 9) | 1;
        payload.push(0x01);
        payload.push(pair as u8);
        payload.push((pair >> 8) as u8);

        let total = payload.len() + 2;
        let header = 0xb000u16 | (total as u16 - 3);
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&header.to_le_bytes());
        chunk.extend_from_slice(&payload);

        let out = decompress(&chunk, CHUNK_SIZE).unwrap();
        assert_eq!(out.len(), 68);
        assert_eq!(&out[64..68], &out[1..5]);
    }

    #[test]
    fn rejects_truncated_and_invalid_streams() {
        // A lone byte is not a complete chunk header; there is nothing to do.
        assert_eq!(decompress(&[0x00], CHUNK_SIZE), Ok(Vec::new()));
        // Header claims a payload that is not present.
        assert_eq!(
            decompress(&[0x08, 0xb0], CHUNK_SIZE),
            Err(Lznt1Error::BadChunkSize)
        );
        // A phrase whose offset is larger than the bytes produced so far.
        let payload = [0x01u8, 0xff, 0x0f];
        let total = payload.len() + 2;
        let header = 0xb000u16 | (total as u16 - 3);
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&header.to_le_bytes());
        chunk.extend_from_slice(&payload);
        assert_eq!(decompress(&chunk, CHUNK_SIZE), Err(Lznt1Error::BadOffset));
        // Header claims more bytes than supplied.
        assert_eq!(
            decompress(&[0xff, 0x3f, 0x00], CHUNK_SIZE),
            Err(Lznt1Error::BadChunkSize)
        );
        assert_eq!(decompress(&[], 0), Err(Lznt1Error::InvalidLimit));
    }

    #[test]
    fn stops_at_the_output_limit() {
        let input = raw_chunk(&[0xaa; CHUNK_SIZE]);
        let out = decompress(&input, 100).unwrap();
        assert_eq!(out.len(), 100);
    }
}
