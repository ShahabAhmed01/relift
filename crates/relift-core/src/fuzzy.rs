//! Fuzzy hashing for candidate clustering and fragment matching.
//!
//! Two algorithms are provided:
//!
//! * **ssdeep / CTPH** — a faithful port of the context-triggered piecewise
//!   hashing algorithm used by the `ssdeep` tool. Signatures interoperate with
//!   ssdeep 2.x/3.x output, so an investigator can compare Relift hashes with
//!   an existing ssdeep corpus (for example a known-file whitelist) without
//!   re-hashing the evidence. The port follows the reference implementation
//!   (Copyright (C) 2002 Andrew Tridgell, 2006 ManTech International, 2013
//!   Helmut Grohne, 2017-2026 Tsukasa OI; GPL-2.0-or-later) and is distributed
//!   here under GPL-3.0-or-later like the rest of Relift.
//! * **BlockHash** — an sdhash-style similarity digest: the source is divided
//!   into fixed-size blocks, each block is SHA-256 hashed, and two digests are
//!   compared by the Dice coefficient of their block-hash sets. It is cheap,
//!   deterministic, and useful for locating fragments of the same file across
//!   unallocated space when ssdeep's edit-distance score is too coarse.
//!
//! Fuzzy hashes are evidence *hints*, never proof. A high score means the two
//! byte streams share content; it does not prove common origin, and a low score
//! does not prove unrelatedness for short or heavily fragmented inputs.

use std::io::{self, Read};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const ROLLING_WINDOW: usize = 7;
const MIN_BLOCKSIZE: u32 = 3;
const HASH_INIT: u8 = 0x27;
const NUM_BLOCKHASHES: usize = 31;
const SPAMSUM_LENGTH: usize = 64;
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Maximum input the reference implementation will digest. Larger inputs are
/// refused instead of silently producing a hash of a prefix.
const TOTAL_SIZE_MAX: u64 =
    ((MIN_BLOCKSIZE as u64) << (NUM_BLOCKHASHES - 1)) * SPAMSUM_LENGTH as u64;

/// Algorithm selector used by the CLI and the MCP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FuzzyAlgorithm {
    /// Context-triggered piecewise hash, compatible with the `ssdeep` tool.
    Ssdeep,
    /// Fixed-block SHA-256 set similarity (sdhash-style).
    BlockHash,
}

impl FuzzyAlgorithm {
    pub const ALL: [FuzzyAlgorithm; 2] = [FuzzyAlgorithm::Ssdeep, FuzzyAlgorithm::BlockHash];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssdeep => "ssdeep",
            Self::BlockHash => "blockhash",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "ssdeep" | "ctph" | "spamsum" => Some(Self::Ssdeep),
            "blockhash" | "sdhash" | "block-hash" => Some(Self::BlockHash),
            _ => None,
        }
    }
}

fn block_size(index: usize) -> u32 {
    MIN_BLOCKSIZE << index
}

/// The rolling hash used by ssdeep. It is an Adler-style checksum that
/// resynchronises after insertions and deletions.
#[derive(Debug, Clone, Default)]
struct RollState {
    window: [u8; ROLLING_WINDOW],
    h1: u32,
    h2: u32,
    h3: u32,
    n: usize,
}

impl RollState {
    fn new() -> Self {
        Self::default()
    }

    fn roll(&mut self, c: u8) {
        self.h2 = self.h2.wrapping_sub(self.h1);
        self.h2 = self.h2.wrapping_add(ROLLING_WINDOW as u32 * c as u32);
        self.h1 = self.h1.wrapping_add(c as u32);
        self.h1 = self.h1.wrapping_sub(self.window[self.n] as u32);
        self.window[self.n] = c;
        self.n += 1;
        if self.n == ROLLING_WINDOW {
            self.n = 0;
        }
        self.h3 <<= 5;
        self.h3 ^= c as u32;
    }

    fn sum(&self) -> u32 {
        self.h1.wrapping_add(self.h2).wrapping_add(self.h3)
    }
}

/// Partial FNV step used by ssdeep. Both inputs are 6-bit values.
#[inline]
fn sum_hash(c: u8, h: u8) -> u8 {
    (h.wrapping_mul(0x13) & 0x3f) ^ (c & 0x3f)
}

#[derive(Debug, Clone)]
struct BlockHash {
    dindex: usize,
    digest: [u8; SPAMSUM_LENGTH],
    halfdigest: u8,
    h: u8,
    halfh: u8,
}

impl BlockHash {
    fn new(h: u8, halfh: u8) -> Self {
        Self {
            dindex: 0,
            digest: [0; SPAMSUM_LENGTH],
            halfdigest: 0,
            h,
            halfh,
        }
    }
}

/// Streaming ssdeep hasher. Feed bytes with [`SsdeepHasher::update`] and call
/// [`SsdeepHasher::finish`] for a signature.
#[derive(Debug, Clone)]
pub struct SsdeepHasher {
    total_size: u64,
    fixed_size: Option<u64>,
    reduce_border: u64,
    bhstart: usize,
    bhend: usize,
    bhendlimit: usize,
    need_lasthash: bool,
    rollmask: u32,
    bh: Vec<BlockHash>,
    roll: RollState,
    lasth: u8,
}

impl Default for SsdeepHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl SsdeepHasher {
    pub fn new() -> Self {
        let mut bh = Vec::with_capacity(NUM_BLOCKHASHES);
        bh.push(BlockHash::new(HASH_INIT, HASH_INIT));
        Self {
            total_size: 0,
            fixed_size: None,
            reduce_border: MIN_BLOCKSIZE as u64 * SPAMSUM_LENGTH as u64,
            bhstart: 0,
            bhend: 1,
            bhendlimit: NUM_BLOCKHASHES - 1,
            need_lasthash: false,
            rollmask: 0,
            bh,
            roll: RollState::new(),
            lasth: 0,
        }
    }

    /// Declare the total input length up front. This restricts the blocksize
    /// search and makes hashing faster; it also makes the digest fail if the
    /// actual input length differs.
    pub fn with_length(len: u64) -> io::Result<Self> {
        if len > TOTAL_SIZE_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("ssdeep input exceeds the {TOTAL_SIZE_MAX}-byte limit"),
            ));
        }
        let mut state = Self::new();
        state.fixed_size = Some(len);
        let mut bi = 0usize;
        while (block_size(bi) as u64) * (SPAMSUM_LENGTH as u64) < len {
            bi += 1;
            if bi == NUM_BLOCKHASHES - 2 {
                break;
            }
        }
        bi += 1;
        state.bhendlimit = bi.min(NUM_BLOCKHASHES - 1);
        Ok(state)
    }

    pub fn update(&mut self, mut bytes: &[u8]) {
        if bytes.len() as u64 > TOTAL_SIZE_MAX
            || TOTAL_SIZE_MAX.saturating_sub(bytes.len() as u64) < self.total_size
        {
            self.total_size = TOTAL_SIZE_MAX + 1;
        } else {
            self.total_size += bytes.len() as u64;
        }
        while let Some((&c, rest)) = bytes.split_first() {
            self.step(c);
            bytes = rest;
        }
    }

    fn try_fork_blockhash(&mut self) {
        let obh = &self.bh[self.bhend - 1];
        if self.bhend <= self.bhendlimit {
            let nbh = BlockHash::new(obh.h, obh.halfh);
            if self.bhend < self.bh.len() {
                self.bh[self.bhend] = nbh;
            } else {
                self.bh.push(nbh);
            }
            self.bhend += 1;
        } else if self.bhend == NUM_BLOCKHASHES && !self.need_lasthash {
            self.need_lasthash = true;
            self.lasth = obh.h;
        }
    }

    fn try_reduce_blockhash(&mut self) {
        if self.bhend - self.bhstart < 2 {
            return;
        }
        let total = self.fixed_size.unwrap_or(self.total_size);
        if self.reduce_border >= total {
            return;
        }
        if self.bh[self.bhstart + 1].dindex < SPAMSUM_LENGTH / 2 {
            return;
        }
        self.bhstart += 1;
        self.reduce_border = self.reduce_border.saturating_mul(2);
        self.rollmask = self.rollmask.wrapping_mul(2).wrapping_add(1);
    }

    fn step(&mut self, c: u8) {
        self.roll.roll(c);
        let horg = self.roll.sum().wrapping_add(1);
        let mut h = horg / MIN_BLOCKSIZE;
        for i in self.bhstart..self.bhend {
            self.bh[i].h = sum_hash(c, self.bh[i].h);
            self.bh[i].halfh = sum_hash(c, self.bh[i].halfh);
        }
        if self.need_lasthash {
            self.lasth = sum_hash(c, self.lasth);
        }
        if horg == 0 {
            return;
        }
        if h & self.rollmask != 0 {
            return;
        }
        if horg % MIN_BLOCKSIZE != 0 {
            return;
        }
        h >>= self.bhstart;
        let mut i = self.bhstart;
        loop {
            if self.bh[i].dindex == 0 {
                self.try_fork_blockhash();
            }
            let idx = self.bh[i].dindex;
            self.bh[i].digest[idx] = B64[self.bh[i].h as usize];
            self.bh[i].halfdigest = B64[self.bh[i].halfh as usize];
            if idx < SPAMSUM_LENGTH - 1 {
                self.bh[i].dindex = idx + 1;
                self.bh[i].digest[idx + 1] = 0;
                self.bh[i].h = HASH_INIT;
                if self.bh[i].dindex < SPAMSUM_LENGTH / 2 {
                    self.bh[i].halfh = HASH_INIT;
                    self.bh[i].halfdigest = 0;
                }
            } else {
                self.try_reduce_blockhash();
            }
            if h & 1 != 0 {
                break;
            }
            h >>= 1;
            i += 1;
            if i >= self.bhend {
                break;
            }
        }
    }

    /// Produce the ssdeep signature (`blocksize:hash1:hash2`).
    pub fn finish(&self) -> String {
        let mut bi = self.bhstart;
        let h = self.roll.sum();
        if self.total_size > TOTAL_SIZE_MAX {
            return String::new();
        }
        if let Some(fixed) = self.fixed_size {
            if fixed != self.total_size {
                return String::new();
            }
        }
        while (block_size(bi) as u64) * (SPAMSUM_LENGTH as u64) < self.total_size {
            bi += 1;
        }
        if bi >= self.bhend {
            bi = self.bhend - 1;
        }
        while bi > self.bhstart && self.bh[bi].dindex < SPAMSUM_LENGTH / 2 {
            bi -= 1;
        }
        let mut out = String::with_capacity(FUZZY_MAX_RESULT);
        out.push_str(&block_size(bi).to_string());
        out.push(':');
        let digest = &self.bh[bi].digest[..self.bh[bi].dindex];
        out.push_str(&String::from_utf8_lossy(digest));
        let ch = if h != 0 {
            B64[self.bh[bi].h as usize]
        } else {
            self.bh[bi].digest[self.bh[bi].dindex]
        };
        if ch != 0 {
            out.push(ch as char);
        }
        out.push(':');
        if bi < self.bhend - 1 {
            bi += 1;
            let mut sz = self.bh[bi].dindex;
            if sz > SPAMSUM_LENGTH / 2 - 1 {
                sz = SPAMSUM_LENGTH / 2 - 1;
            }
            let digest = &self.bh[bi].digest[..sz];
            out.push_str(&String::from_utf8_lossy(digest));
            let ch = if h != 0 {
                B64[self.bh[bi].halfh as usize]
            } else {
                self.bh[bi].halfdigest
            };
            if ch != 0 {
                out.push(ch as char);
            }
        } else if h != 0 {
            let b = if bi == 0 {
                B64[self.bh[bi].h as usize]
            } else {
                B64[self.lasth as usize]
            };
            out.push(b as char);
        }
        out
    }
}

/// Longest possible ssdeep signature, without a filename.
const FUZZY_MAX_RESULT: usize = 2 * SPAMSUM_LENGTH + 20;

/// Hash an in-memory buffer with ssdeep.
pub fn ssdeep(bytes: &[u8]) -> String {
    if bytes.len() as u64 > TOTAL_SIZE_MAX {
        return String::new();
    }
    let mut state =
        SsdeepHasher::with_length(bytes.len() as u64).unwrap_or_else(|_| SsdeepHasher::new());
    state.update(bytes);
    state.finish()
}

fn eliminate_sequences(src: &[u8]) -> Vec<u8> {
    if src.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(src.len());
    let mut i = 0usize;
    while i < src.len() && out.len() < 3 {
        out.push(src[i]);
        i += 1;
    }
    while i < src.len() {
        let c = src[i];
        let n = out.len();
        if n >= 3 && out[n - 1] == c && out[n - 2] == c && out[n - 3] == c {
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Modified Levenshtein distance used by ssdeep: insert = 1, remove = 1,
/// replace = 2. Inputs are at most `SPAMSUM_LENGTH` bytes.
fn edit_distn(s1: &[u8], s2: &[u8]) -> u32 {
    let mut t1 = vec![0u32; s2.len() + 1];
    let mut t2 = vec![0u32; s2.len() + 1];
    for (i, slot) in t1.iter_mut().enumerate() {
        *slot = i as u32;
    }
    for (i1, &c1) in s1.iter().enumerate() {
        t2[0] = (i1 + 1) as u32;
        for (i2, &c2) in s2.iter().enumerate() {
            let cost_a = t1[i2 + 1] + 1;
            let cost_d = t2[i2] + 1;
            let cost_r = t1[i2] + u32::from(c1 != c2) * 2;
            t2[i2 + 1] = cost_a.min(cost_d).min(cost_r);
        }
        std::mem::swap(&mut t1, &mut t2);
    }
    t1[s2.len()]
}

fn has_common_substring(s1: &[u8], s2: &[u8]) -> bool {
    if s1.len() < ROLLING_WINDOW || s2.len() < ROLLING_WINDOW {
        return false;
    }
    let mut hashes = Vec::with_capacity(s1.len() - ROLLING_WINDOW + 1);
    let mut state = RollState::new();
    for &c in &s1[..ROLLING_WINDOW - 1] {
        state.roll(c);
    }
    for (i, &c) in s1[ROLLING_WINDOW - 1..].iter().enumerate() {
        state.roll(c);
        hashes.push(state.sum());
        let _ = i;
    }
    let mut state = RollState::new();
    for &c in &s2[..ROLLING_WINDOW - 1] {
        state.roll(c);
    }
    for j in 0..s2.len() - (ROLLING_WINDOW - 1) {
        state.roll(s2[j + ROLLING_WINDOW - 1]);
        let h = state.sum();
        for (i, &h1) in hashes.iter().enumerate() {
            if h1 == h && s1[i..i + ROLLING_WINDOW] == s2[j..j + ROLLING_WINDOW] {
                return true;
            }
        }
    }
    false
}

fn score_strings(s1: &[u8], s2: &[u8], block_size: u64) -> u32 {
    if s1.len() < ROLLING_WINDOW || s2.len() < ROLLING_WINDOW {
        return 0;
    }
    if !has_common_substring(s1, s2) {
        return 0;
    }
    let distance = edit_distn(s1, s2);
    let minlen = s1.len().min(s2.len()) as u64;
    let mut score = u64::from(distance) * SPAMSUM_LENGTH as u64 / (s1.len() + s2.len()) as u64;
    score = 100 * score / SPAMSUM_LENGTH as u64;
    score = 100 - score;
    let threshold = (99 + ROLLING_WINDOW as u64) / ROLLING_WINDOW as u64 * u64::from(MIN_BLOCKSIZE);
    if block_size >= threshold {
        return score as u32;
    }
    let cap = block_size / u64::from(MIN_BLOCKSIZE) * minlen;
    if score > cap {
        score = cap;
    }
    score as u32
}

struct ParsedSignature {
    block_size: u64,
    first: Vec<u8>,
    second: Vec<u8>,
}

fn parse_signature(sig: &str) -> Option<ParsedSignature> {
    let mut parts = sig.trim().splitn(3, ':');
    let block_size: u64 = parts.next()?.trim().parse().ok()?;
    let first = parts.next()?;
    let rest = parts.next()?;
    let second = rest.split(',').next().unwrap_or("");
    Some(ParsedSignature {
        block_size,
        first: eliminate_sequences(first.as_bytes()),
        second: eliminate_sequences(second.as_bytes()),
    })
}

/// Compare two ssdeep signatures. Returns a score from 0 to 100, or -1 when a
/// signature cannot be parsed.
pub fn ssdeep_compare(a: &str, b: &str) -> i32 {
    let Some(sig1) = parse_signature(a) else {
        return -1;
    };
    let Some(sig2) = parse_signature(b) else {
        return -1;
    };
    let bs1 = sig1.block_size;
    let bs2 = sig2.block_size;
    if bs1 != bs2 {
        let double_ok = bs1.checked_mul(2).map(|v| v == bs2).unwrap_or(false);
        let half_ok = bs1 % 2 == 0 && bs1 / 2 == bs2;
        if !double_ok && !half_ok {
            return 0;
        }
    }
    if bs1 == bs2
        && sig1.first.len() == sig2.first.len()
        && sig1.second.len() == sig2.second.len()
        && sig1.first == sig2.first
        && sig1.second == sig2.second
    {
        return 100;
    }
    let score = if bs1 <= u64::MAX / 2 {
        if bs1 == bs2 {
            let score1 = score_strings(&sig1.first, &sig2.first, bs1);
            let score2 = score_strings(&sig1.second, &sig2.second, bs1 * 2);
            score1.max(score2)
        } else if bs1 * 2 == bs2 {
            score_strings(&sig2.first, &sig1.second, bs2)
        } else {
            score_strings(&sig1.first, &sig2.second, bs1)
        }
    } else if bs1 == bs2 {
        score_strings(&sig1.first, &sig2.first, bs1)
    } else if bs1 % 2 == 0 && bs1 / 2 == bs2 {
        score_strings(&sig1.first, &sig2.second, bs1)
    } else {
        0
    };
    score.min(100) as i32
}

/// Default block size for [`FuzzyAlgorithm::BlockHash`].
pub const BLOCK_HASH_SIZE: usize = 4096;

/// Build an sdhash-style digest: `blocksize:hash.hash.hash...` with sorted,
/// de-duplicated SHA-256 block hashes.
pub fn block_hash_digest(bytes: &[u8], block_size: usize) -> String {
    let block_size = block_size.max(512);
    let mut hashes: Vec<String> = Vec::new();
    if !bytes.is_empty() {
        for chunk in bytes.chunks(block_size) {
            let digest = Sha256::digest(chunk);
            hashes.push(hex_lower(&digest));
        }
    }
    hashes.sort_unstable();
    hashes.dedup();
    format!("{block_size}:{}", hashes.join("."))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn parse_block_digest(digest: &str) -> Option<(usize, Vec<&str>)> {
    let (size, rest) = digest.split_once(':')?;
    let size: usize = size.trim().parse().ok()?;
    let mut set: Vec<&str> = rest.split('.').filter(|s| !s.is_empty()).collect();
    set.sort_unstable();
    set.dedup();
    Some((size, set))
}

/// Compare two block-hash digests. Returns a Dice-coefficient score from 0 to
/// 100, or -1 when the digests cannot be parsed or use different block sizes.
pub fn block_hash_compare(a: &str, b: &str) -> i32 {
    let (Some((size_a, set_a)), Some((size_b, set_b))) =
        (parse_block_digest(a), parse_block_digest(b))
    else {
        return -1;
    };
    if size_a != size_b {
        return 0;
    }
    if set_a.is_empty() && set_b.is_empty() {
        return 0;
    }
    let mut i = 0usize;
    let mut j = 0usize;
    let mut common = 0usize;
    while i < set_a.len() && j < set_b.len() {
        match set_a[i].cmp(set_b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                common += 1;
                i += 1;
                j += 1;
            }
        }
    }
    let total = set_a.len() + set_b.len();
    if total == 0 {
        return 0;
    }
    ((200 * common) / total) as i32
}

/// Hash a buffer with the selected algorithm.
pub fn hash_bytes(algorithm: FuzzyAlgorithm, bytes: &[u8]) -> String {
    match algorithm {
        FuzzyAlgorithm::Ssdeep => ssdeep(bytes),
        FuzzyAlgorithm::BlockHash => block_hash_digest(bytes, BLOCK_HASH_SIZE),
    }
}

/// Compare two digests with the selected algorithm.
pub fn compare(algorithm: FuzzyAlgorithm, a: &str, b: &str) -> i32 {
    match algorithm {
        FuzzyAlgorithm::Ssdeep => ssdeep_compare(a, b),
        FuzzyAlgorithm::BlockHash => block_hash_compare(a, b),
    }
}

/// Stream a reader into a fuzzy digest without holding the whole input.
pub fn hash_reader(algorithm: FuzzyAlgorithm, reader: &mut dyn Read) -> io::Result<String> {
    match algorithm {
        FuzzyAlgorithm::Ssdeep => {
            let mut hasher = SsdeepHasher::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hasher.finish())
        }
        FuzzyAlgorithm::BlockHash => {
            let mut hashes: Vec<String> = Vec::new();
            let mut buf = vec![0u8; BLOCK_HASH_SIZE];
            let mut filled = 0usize;
            loop {
                let n = reader.read(&mut buf[filled..])?;
                if n == 0 {
                    break;
                }
                filled += n;
                if filled == buf.len() {
                    hashes.push(hex_lower(&Sha256::digest(&buf)));
                    filled = 0;
                }
            }
            if filled > 0 {
                hashes.push(hex_lower(&Sha256::digest(&buf[..filled])));
            }
            hashes.sort_unstable();
            hashes.dedup();
            Ok(format!("{BLOCK_HASH_SIZE}:{}", hashes.join(".")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssdeep_matches_published_reference_vectors() {
        // Vectors published by the ssdeep project and the python-ssdeep docs.
        assert_eq!(ssdeep(b""), "3::");
        assert_eq!(ssdeep(b"Hello World"), "3:ag:ag");
        let a = ssdeep(b"Also called fuzzy hashes, Ctph can match inputs that have homologies.");
        let b = ssdeep(b"Also called fuzzy hashes, CTPH can match inputs that have homologies.");
        assert_eq!(a, "3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C");
        assert_eq!(b, "3:AXGBicFlIHBGcL6wCrFQEv:AXGH6xLsr2C");
        assert_eq!(ssdeep_compare(&a, &b), 22);
    }

    #[test]
    fn ssdeep_is_deterministic_and_format_is_valid() {
        let data = b"the quick brown fox jumps over the lazy dog".repeat(500);
        let a = ssdeep(&data);
        let b = ssdeep(&data);
        assert_eq!(a, b);
        let parts: Vec<&str> = a.split(':').collect();
        assert_eq!(parts.len(), 3, "signature must have three fields: {a}");
        let block: u64 = parts[0].parse().expect("blocksize is numeric");
        assert!(block >= MIN_BLOCKSIZE as u64);
        assert!(parts[1].len() <= SPAMSUM_LENGTH);
        assert!(parts[2].len() <= SPAMSUM_LENGTH / 2 + 1);
    }

    #[test]
    fn ssdeep_identical_scores_100() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let sig = ssdeep(&data);
        assert_eq!(ssdeep_compare(&sig, &sig), 100);
    }

    fn prng_bytes(seed: u32, len: usize) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x & 0xff) as u8
            })
            .collect()
    }

    #[test]
    fn ssdeep_shared_content_scores_higher_than_unrelated() {
        let base = prng_bytes(0x1234_5678, 400_000);
        let mut modified = base.clone();
        // Change a small tail so the prefix still dominates.
        let len = modified.len();
        for b in &mut modified[len - 10_000..] {
            *b = b.wrapping_add(1);
        }
        let other = prng_bytes(0x9abc_def0, 400_000);
        let sim = ssdeep_compare(&ssdeep(&base), &ssdeep(&modified));
        let unrelated = ssdeep_compare(&ssdeep(&base), &ssdeep(&other));
        assert!(sim > 50, "modified copy should be similar, got {sim}");
        assert!(
            sim > unrelated,
            "similar {sim} should beat unrelated {unrelated}"
        );
    }

    #[test]
    fn ssdeep_truncated_fragment_matches() {
        let mut data = Vec::new();
        for i in 0..600_000u32 {
            data.push((i.wrapping_mul(131).wrapping_add(i >> 8) % 256) as u8);
        }
        let full = ssdeep(&data);
        let half = ssdeep(&data[..data.len() / 2]);
        let score = ssdeep_compare(&full, &half);
        assert!(
            score > 0,
            "a truncated fragment should still match: {score}"
        );
    }

    #[test]
    fn ssdeep_empty_and_short_inputs_do_not_panic() {
        assert!(!ssdeep(b"").is_empty());
        assert!(!ssdeep(b"a").is_empty());
        let a = ssdeep(b"a");
        let b = ssdeep(b"b");
        assert!(ssdeep_compare(&a, &b) >= 0);
        assert_eq!(ssdeep_compare("not-a-signature", &a), -1);
    }

    #[test]
    fn block_hash_similarity_tracks_shared_blocks() {
        let full: Vec<u8> = (0..200_000u32).map(|i| (i % 256) as u8).collect();
        let mut partial = full[..100_000].to_vec();
        partial.extend((0..100_000u32).map(|i| ((i * 7) % 256) as u8));
        let unrelated: Vec<u8> = (0..200_000u32)
            .map(|i| ((i.wrapping_mul(2654435761)) % 256) as u8)
            .collect();
        let a = block_hash_digest(&full, BLOCK_HASH_SIZE);
        let b = block_hash_digest(&partial, BLOCK_HASH_SIZE);
        let c = block_hash_digest(&unrelated, BLOCK_HASH_SIZE);
        let ab = block_hash_compare(&a, &b);
        let ac = block_hash_compare(&a, &c);
        assert!(ab > 25, "half-shared file should score well: {ab}");
        assert!(ab > ac, "shared blocks {ab} should beat unrelated {ac}");
        assert_eq!(block_hash_compare(&a, &a), 100);
    }

    #[test]
    fn block_hash_rejects_mismatched_block_sizes() {
        let a = block_hash_digest(b"hello", 4096);
        let b = block_hash_digest(b"hello", 8192);
        assert_eq!(block_hash_compare(&a, &b), 0);
    }

    #[test]
    fn hash_reader_matches_buffer_hash() {
        let data = b"streamed fuzzy hashing input".repeat(1000);
        let mut cursor = std::io::Cursor::new(&data);
        let streamed = hash_reader(FuzzyAlgorithm::Ssdeep, &mut cursor).unwrap();
        assert_eq!(streamed, ssdeep(&data));
        let mut cursor = std::io::Cursor::new(&data);
        let streamed = hash_reader(FuzzyAlgorithm::BlockHash, &mut cursor).unwrap();
        assert_eq!(streamed, block_hash_digest(&data, BLOCK_HASH_SIZE));
    }
}
