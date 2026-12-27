//! Synthetic Linux MD RAID array fixture generator.
//!
//! Builds member images with v1.1 superblocks, striped data, and P/Q parity
//! computed with an independent encoder. The stripe placement formulas are
//! transcribed from the Linux kernel's `drivers/md/raid5.c`
//! (`raid5_compute_sector`) and the RAID 6 P/Q conventions from H. Peter
//! Anvin, "The mathematics of RAID-6" — written independently of
//! `relift-core`'s implementation (direct carry-less multiplication instead
//! of log/exp tables, straightforward disk formulas instead of shared code)
//! so round-trip tests cross-check two transcriptions rather than one.
//!
//! Parity is computed from the bytes actually written to the member images,
//! so a placement bug in the writer shows up as a parity mismatch in the
//! reader, and vice versa.

/// One ground-truth file placed contiguously in the virtual array.
#[derive(Debug, Clone)]
pub struct RaidFixtureFile {
    pub name: String,
    pub data: Vec<u8>,
}

/// A generated RAID array: member images plus ground-truth array content.
#[derive(Debug, Clone)]
pub struct RaidFixture {
    /// Member images in array-slot order (slot i == members\[i\]).
    pub members: Vec<Vec<u8>>,
    /// Ground truth: the virtual array equals the concatenation of `files`.
    pub files: Vec<RaidFixtureFile>,
    pub level: u32,
    pub layout: u32,
    pub chunk_bytes: u64,
    pub data_offset_sectors: u64,
}

impl RaidFixture {
    /// The full expected virtual-array content.
    pub fn array_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for f in &self.files {
            out.extend_from_slice(&f.data);
        }
        out
    }

    /// Total virtual array size in bytes.
    pub fn array_len(&self) -> u64 {
        self.files.iter().map(|f| f.data.len() as u64).sum()
    }
}

/// Geometry parameters for [`raid_fixture`].
#[derive(Debug, Clone)]
pub struct RaidFixtureSpec {
    /// md level value: 0, 1, 4, 5, 6, 10, or 0xFFFFFFFF (linear).
    pub level: u32,
    /// md superblock layout field (RAID 5/6 rotation, RAID 10 near_copies).
    pub layout: u32,
    /// Number of members.
    pub disks: usize,
    /// Chunk size in bytes (power of two, >= 512).
    pub chunk_bytes: u64,
    /// Superblock data offset in sectors (default 8 == 4 KiB).
    pub data_offset_sectors: u64,
}

impl Default for RaidFixtureSpec {
    fn default() -> Self {
        Self {
            level: 5,
            layout: 2,
            disks: 4,
            chunk_bytes: 65536,
            data_offset_sectors: 8,
        }
    }
}

const MD_SB_MAGIC: u32 = 0xA92B_4EFC;
const MD_SB_BYTES: usize = 4096;

fn is_parity(level: u32) -> bool {
    matches!(level, 4..=6)
}

fn data_disks(level: u32, layout: u32, n: usize) -> usize {
    match level {
        4 | 5 => n - 1,
        6 => n - 2,
        10 => {
            let near = (layout & 0xFF).max(1) as usize;
            n / near
        }
        _ => n,
    }
}

/// RAID 5 data disk for data position `k` of `stripe` (kernel transcription,
/// independent of relift-core).
fn disk_r5(layout: u32, n: usize, stripe: u64, k: usize) -> usize {
    let s = stripe % n as u64;
    match layout {
        0 => {
            let pd = (n - 1) - s as usize;
            if k >= pd {
                k + 1
            } else {
                k
            }
        }
        1 => {
            let pd = s as usize;
            if k >= pd {
                k + 1
            } else {
                k
            }
        }
        2 => {
            let pd = (n - 1) - s as usize;
            (pd + 1 + k) % n
        }
        3 => {
            let pd = s as usize;
            (pd + 1 + k) % n
        }
        4 => k + 1,
        5 => k,
        other => panic!("unsupported RAID5 layout {other}"),
    }
}

fn parity_r5(layout: u32, n: usize, stripe: u64) -> usize {
    let s = stripe % n as u64;
    match layout {
        0 | 2 => (n - 1) - s as usize,
        1 | 3 => s as usize,
        4 => 0,
        5 => n - 1,
        other => panic!("unsupported RAID5 layout {other}"),
    }
}

/// RAID 6 (disk, P disk, Q disk) for data position `k` of `stripe`.
fn disk_r6(layout: u32, n: usize, stripe: u64, k: usize) -> (usize, usize, usize) {
    let s = stripe % n as u64;
    match layout {
        0 => {
            let pd = (n - 1) - s as usize;
            if pd == n - 1 {
                (k + 1, pd, 0)
            } else if k >= pd {
                (k + 2, pd, pd + 1)
            } else {
                (k, pd, pd + 1)
            }
        }
        1 => {
            let pd = s as usize;
            if pd == n - 1 {
                (k + 1, pd, 0)
            } else if k >= pd {
                (k + 2, pd, pd + 1)
            } else {
                (k, pd, pd + 1)
            }
        }
        2 => {
            let pd = (n - 1) - s as usize;
            let qd = (pd + 1) % n;
            ((pd + 2 + k) % n, pd, qd)
        }
        3 => {
            let pd = s as usize;
            let qd = (pd + 1) % n;
            ((pd + 2 + k) % n, pd, qd)
        }
        4 => (k + 2, 0, 1),
        5 => (k, n - 2, n - 1),
        16 => {
            let pd = (n - 2) - (stripe % (n - 1) as u64) as usize;
            (if k >= pd { k + 1 } else { k }, pd, n - 1)
        }
        17 => {
            let pd = (stripe % (n - 1) as u64) as usize;
            (if k >= pd { k + 1 } else { k }, pd, n - 1)
        }
        18 => {
            let pd = (n - 2) - (stripe % (n - 1) as u64) as usize;
            ((pd + 1 + k) % (n - 1), pd, n - 1)
        }
        19 => {
            let pd = (stripe % (n - 1) as u64) as usize;
            ((pd + 1 + k) % (n - 1), pd, n - 1)
        }
        20 => (k + 1, 0, n - 1),
        other => panic!("unsupported RAID6 layout {other}"),
    }
}

/// Where array chunk `j` lives: (slots holding it, member data offset).
fn placement(level: u32, layout: u32, n: usize, chunk: u64, j: u64) -> (Vec<usize>, u64) {
    match level {
        0xFFFFFFFF => (vec![0], j * chunk),
        0 => {
            let d = (j % n as u64) as usize;
            (vec![d], (j / n as u64) * chunk)
        }
        1 => ((0..n).collect(), j * chunk),
        4 => {
            let dd = n - 1;
            let s = j / dd as u64;
            let k = (j % dd as u64) as usize;
            (vec![k], s * chunk)
        }
        5 => {
            let dd = n - 1;
            let s = j / dd as u64;
            let k = (j % dd as u64) as usize;
            (vec![disk_r5(layout, n, s, k)], s * chunk)
        }
        6 => {
            let dd = n - 2;
            let s = j / dd as u64;
            let k = (j % dd as u64) as usize;
            let (disk, _, _) = disk_r6(layout, n, s, k);
            (vec![disk], s * chunk)
        }
        10 => {
            let near = (layout & 0xFF).max(1) as usize;
            let cp = j * near as u64;
            let s = cp / n as u64;
            let dev0 = (cp % n as u64) as usize;
            ((dev0..dev0 + near).collect(), s * chunk)
        }
        other => panic!("unsupported level {other}"),
    }
}

// --- independent GF(2^8) encoder (carry-less multiply; no log/exp tables) ---

fn xtime(b: u8) -> u8 {
    (b << 1) ^ (if b & 0x80 != 0 { 0x1d } else { 0 })
}

fn gf_mul(a: u8, b: u8) -> u8 {
    let mut result = 0u8;
    let mut add = a;
    let mut mul = b;
    while mul > 0 {
        if mul & 1 != 0 {
            result ^= add;
        }
        add = xtime(add);
        mul >>= 1;
    }
    result
}

fn gen_pow(x: u16) -> u8 {
    let mut v = 1u8;
    for _ in 0..(x % 255) {
        v = xtime(v);
    }
    v
}

/// Q = sum_i g^i * D_i, computed directly from the definition.
fn q_syndrome(blocks: &[&[u8]]) -> Vec<u8> {
    let mut q = vec![0u8; blocks[0].len()];
    for (i, b) in blocks.iter().enumerate() {
        let gi = gen_pow(i as u16);
        for (qj, bj) in q.iter_mut().zip(b.iter()) {
            *qj ^= gf_mul(gi, *bj);
        }
    }
    q
}

/// Build a RAID fixture: member images with v1.1 superblocks, striped data,
/// and parity computed from the written bytes.
pub fn raid_fixture(spec: &RaidFixtureSpec, files: &[(&str, &[u8])]) -> RaidFixture {
    let n = spec.disks;
    assert!(n >= 1, "need at least one disk");
    let c = spec.chunk_bytes;
    assert!(
        c >= 512 && c.is_power_of_two(),
        "chunk must be a power of two >= 512"
    );
    let level = spec.level;
    let layout = spec.layout;
    if is_parity(level) {
        let min = if level == 6 { 4 } else { 2 };
        assert!(n >= min, "level {level} needs at least {min} disks");
    }
    if level == 10 {
        let near = (layout & 0xFF).max(1) as usize;
        assert!(n >= 2 && n % near == 0, "RAID10 geometry invalid");
    }

    let total: u64 = files.iter().map(|(_, d)| d.len() as u64).sum();
    let total_chunks = if c == 0 { 0 } else { total.div_ceil(c) };

    // Per-member data size.
    let per_member_chunks: u64 = match level {
        0xFFFFFFFF | 1 => total_chunks,
        0 => total_chunks.div_ceil(n as u64),
        4 | 5 => {
            let dd = (n - 1) as u64;
            total_chunks.div_ceil(dd)
        }
        6 => {
            let dd = (n - 2) as u64;
            total_chunks.div_ceil(dd)
        }
        10 => {
            let near = (layout & 0xFF).max(1) as u64;
            let m = n as u64 / near;
            total_chunks.div_ceil(m)
        }
        other => panic!("unsupported level {other}"),
    };
    let per_member_data = per_member_chunks * c;
    let data_off = spec.data_offset_sectors * 512;

    let mut members: Vec<Vec<u8>> = (0..n)
        .map(|_| vec![0u8; (data_off + per_member_data) as usize])
        .collect();

    // Lay files down contiguously in the array.
    let mut pos: u64 = 0;
    for (_, data) in files {
        let mut off = 0usize;
        while off < data.len() {
            let j = pos / c;
            let intra = pos % c;
            let take = ((c - intra).min((data.len() - off) as u64)) as usize;
            let (slots, member_pos) = placement(level, layout, n, c, j);
            for slot in &slots {
                let base = (data_off + member_pos + intra) as usize;
                members[*slot][base..base + take].copy_from_slice(&data[off..off + take]);
            }
            pos += take as u64;
            off += take;
        }
    }

    // Parity from the bytes actually written.
    if is_parity(level) {
        let dd = data_disks(level, layout, n);
        let stripes = total_chunks.div_ceil(dd as u64);
        for s in 0..stripes {
            // Copy the stripe's data blocks so `members` can be written back
            // after the syndromes are computed.
            let mut blocks: Vec<Vec<u8>> = Vec::with_capacity(dd);
            for k in 0..dd {
                let (slot, member_pos) = match level {
                    4 => (k, s * c),
                    5 => (disk_r5(layout, n, s, k), s * c),
                    _ => {
                        let (disk, _, _) = disk_r6(layout, n, s, k);
                        (disk, s * c)
                    }
                };
                let base = (data_off + member_pos) as usize;
                blocks.push(members[slot][base..base + c as usize].to_vec());
            }
            let mut p = blocks[0].clone();
            for b in &blocks[1..] {
                for (pi, bi) in p.iter_mut().zip(b.iter()) {
                    *pi ^= *bi;
                }
            }
            let (pd_slot, qd_slot) = match level {
                4 => (n - 1, None),
                5 => (parity_r5(layout, n, s), None),
                _ => {
                    let (_, pd, qd) = disk_r6(layout, n, s, 0);
                    (pd, Some(qd))
                }
            };
            let pbase = (data_off + s * c) as usize;
            members[pd_slot][pbase..pbase + c as usize].copy_from_slice(&p);
            if let Some(qd) = qd_slot {
                let refs: Vec<&[u8]> = blocks.iter().map(|b| b.as_slice()).collect();
                let q = q_syndrome(&refs);
                let qbase = (data_off + s * c) as usize;
                members[qd][qbase..qbase + c as usize].copy_from_slice(&q);
            }
        }
    }

    // v1.1 superblocks (offsets per include/uapi/linux/raid/md_p.h).
    let size_sectors = per_member_data / 512;
    for (slot, member) in members.iter_mut().enumerate() {
        let mut h = vec![0u8; MD_SB_BYTES];
        h[0..4].copy_from_slice(&MD_SB_MAGIC.to_le_bytes());
        h[4..8].copy_from_slice(&1u32.to_le_bytes()); // major 1
        h[16..32].copy_from_slice(b"RELIFTTESTUUID01"); // set_uuid
        h[32..44].copy_from_slice(b"relift-test\0"); // set_name (11 chars + NUL)
        h[72..76].copy_from_slice(&level.to_le_bytes());
        h[76..80].copy_from_slice(&layout.to_le_bytes());
        h[80..88].copy_from_slice(&size_sectors.to_le_bytes());
        h[88..92].copy_from_slice(&((c / 512) as u32).to_le_bytes());
        h[92..96].copy_from_slice(&(n as u32).to_le_bytes());
        h[128..136].copy_from_slice(&spec.data_offset_sectors.to_le_bytes());
        h[136..144].copy_from_slice(&size_sectors.to_le_bytes());
        h[144..152].copy_from_slice(&0u64.to_le_bytes()); // super_offset
        h[160..164].copy_from_slice(&(slot as u32).to_le_bytes()); // dev_number
        h[200..208].copy_from_slice(&1u64.to_le_bytes()); // events
        h[220..224].copy_from_slice(&(n as u32).to_le_bytes()); // max_dev
                                                                // dev_roles[slot] = slot at byte 256 + 2*slot.
        let ro = 256 + slot * 2;
        h[ro..ro + 2].copy_from_slice(&(slot as u16).to_le_bytes());
        member[..MD_SB_BYTES].copy_from_slice(&h);
    }

    RaidFixture {
        members,
        files: files
            .iter()
            .map(|(name, data)| RaidFixtureFile {
                name: (*name).to_string(),
                data: data.to_vec(),
            })
            .collect(),
        level,
        layout,
        chunk_bytes: c,
        data_offset_sectors: spec.data_offset_sectors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_mul_matches_shift_property() {
        // a * 2 == xtime(a)
        for a in 0..=255u8 {
            assert_eq!(gf_mul(a, 2), xtime(a));
        }
        // Multiplicative identity and a known product: 3 * 5 in GF(2^8)/0x11d.
        assert_eq!(gf_mul(1, 7), 7);
        // 0x80 * 2 == 0x1d (reduction wraps)
        assert_eq!(gf_mul(0x80, 2), 0x1d);
    }

    #[test]
    fn q_syndrome_zero_for_all_zero_blocks() {
        let z = vec![0u8; 64];
        let blocks = vec![z.as_slice(); 4];
        assert!(q_syndrome(&blocks).iter().all(|b| *b == 0));
    }

    #[test]
    fn raid5_fixture_layout_is_consistent() {
        // Small deterministic fixture: two 3-chunk files on RAID5 n=4 L2.
        let f1: Vec<u8> = (0..3 * 4096).map(|i| (i % 251) as u8).collect();
        let f2: Vec<u8> = (0..2 * 4096).map(|i| (i % 199) as u8 ^ 0x80).collect();
        let spec = RaidFixtureSpec {
            level: 5,
            layout: 2,
            disks: 4,
            chunk_bytes: 4096,
            data_offset_sectors: 8,
        };
        let fx = raid_fixture(&spec, &[("one.bin", &f1), ("two.bin", &f2)]);
        assert_eq!(fx.members.len(), 4);
        // Array length == sum of files.
        assert_eq!(fx.array_len(), (f1.len() + f2.len()) as u64);
        // Every member image has the superblock magic.
        for m in &fx.members {
            assert_eq!(&m[0..4], &MD_SB_MAGIC.to_le_bytes());
        }
        // Parity sanity: stripe 0's P block must equal XOR of its data blocks.
        let dd = 3usize;
        let c = 4096usize;
        let data_off = 8 * 512usize;
        // layout 2, n=4, stripe 0: pd = (4-1) - 0 = 3; data disks:
        // k=0 -> (3+1+0)%4=0, k=1 -> (3+1+1)%4=1, k=2 -> (3+1+2)%4=2.
        let pd = parity_r5(2, 4, 0);
        assert_eq!(pd, 3);
        let mut expect_p = vec![0u8; c];
        for k in 0..dd {
            let (slot, mpos) = placement(5, 2, 4, 4096, k as u64);
            assert_eq!(slot[0], disk_r5(2, 4, 0, k));
            let base = data_off + mpos as usize;
            for (e, b) in expect_p
                .iter_mut()
                .zip(fx.members[slot[0]][base..base + c].iter())
            {
                *e ^= *b;
            }
        }
        let pbase = data_off; // stripe 0 -> member offset 0
        assert_eq!(
            fx.members[pd][pbase..pbase + c],
            expect_p[..],
            "P block must equal XOR of data blocks"
        );
    }

    #[test]
    fn raid6_fixture_q_block_matches_direct_definition() {
        let f1: Vec<u8> = (0..2 * 4096).map(|i| (i % 251) as u8 ^ 0x40).collect();
        let spec = RaidFixtureSpec {
            level: 6,
            layout: 2,
            disks: 5,
            chunk_bytes: 4096,
            data_offset_sectors: 8,
        };
        let fx = raid_fixture(&spec, &[("one.bin", &f1)]);
        let c = 4096usize;
        let data_off = 8 * 512usize;
        // Stripe 0: dd = 3; layout 2: pd = 4 - 0 = ... n=5: pd = (5-1) - 0 = 4,
        // qd = 0; data disks: k=0 -> (4+2+0)%5=1, k=1 -> 2, k=2 -> 3.
        let (d0, pd, qd) = disk_r6(2, 5, 0, 0);
        assert_eq!((d0, pd, qd), (1, 4, 0));
        let mut blocks = Vec::new();
        for k in 0..3usize {
            let (slot, mpos) = placement(6, 2, 5, 4096, k as u64);
            let base = data_off + mpos as usize;
            blocks.push(fx.members[slot[0]][base..base + c].to_vec());
        }
        let refs: Vec<&[u8]> = blocks.iter().map(|b| b.as_slice()).collect();
        let expect_q = q_syndrome(&refs);
        let qbase = data_off;
        assert_eq!(
            fx.members[qd][qbase..qbase + c],
            expect_q[..],
            "Q block must match the direct definition"
        );
        // P block check.
        let mut expect_p = blocks[0].clone();
        for b in &blocks[1..] {
            for (e, x) in expect_p.iter_mut().zip(b.iter()) {
                *e ^= *x;
            }
        }
        assert_eq!(fx.members[pd][qbase..qbase + c], expect_p[..]);
    }
}
