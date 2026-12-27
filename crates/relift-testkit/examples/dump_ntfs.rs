//! Dump the synthetic NTFS fixture image for end-to-end CLI validation.
//!
//! Usage:
//!   dump_ntfs <output.img>             plain fixture
//!   dump_ntfs <output.img> --damaged   fixture with an orphan copy of MFT
//!                                      record 18 placed in free space
//!                                      (LCN 500) plus a false-positive
//!                                      "FILE" magic at LCN 600

use std::env;

fn main() -> anyhow::Result<()> {
    let mut args = env::args().skip(1);
    let out = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: dump_ntfs <output.img> [--damaged]"))?;
    let damaged = args.next().as_deref() == Some("--damaged");

    let fixture = relift_testkit::ntfs_image();
    let mut bytes = fixture.image().to_vec();
    if damaged {
        // Copy deleted MFT record 18 ("deleted.txt") into free space outside
        // the $MFT extents (LCN 500), the way a moved or overwritten table
        // would leave an orphan record behind.
        let mft =
            relift_testkit::NTFS_MFT_LCN as usize * relift_testkit::NTFS_CLUSTER_SIZE as usize;
        let record = bytes[mft + 18 * 1024..mft + 19 * 1024].to_vec();
        let free = 500usize * relift_testkit::NTFS_CLUSTER_SIZE as usize;
        bytes[free..free + 1024].copy_from_slice(&record);
        // A false-positive magic in another free cluster must never be emitted.
        let fp = 600usize * relift_testkit::NTFS_CLUSTER_SIZE as usize;
        bytes[fp..fp + 4].copy_from_slice(b"FILE");
    }
    std::fs::write(&out, &bytes)?;
    println!(
        "wrote {} bytes to {out}{}",
        bytes.len(),
        if damaged { " (damaged)" } else { "" }
    );
    Ok(())
}
