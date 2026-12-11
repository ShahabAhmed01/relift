#!/usr/bin/env python3
"""
Windows-compatible SYNTHETIC CARVING smoke test (not filesystem validation).

Builds a synthetic disk image with known file contents at known offsets. The
image has NO real filesystem: the boot sector is a placeholder and the
"directory" is a made-up table Relift does not parse. Consequently this
harness exercises only signature carving (byte-exact content recovery), never
metadata/path recovery. Results must not be cited as filesystem-recovery
evidence; real-filesystem validation lives in realfs_bakeoff.py (Linux
loopback) and in physical-drive labs on the authorized test SSD.

Runs relift scan + recover and scores by SHA-256 of the files actually
written to the recovery destination.

Works on Windows without root/admin privileges or loop mounts.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from datetime import datetime, timezone

# Sector size for all test images
SECTOR = 512
# Image size: 16 MB (small enough to be fast, large enough to be realistic)
IMAGE_BYTES = 16 * 1024 * 1024


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_file_content(seed: int, size: int, prefix: bytes = b"") -> bytes:
    """Generate deterministic file content."""
    rng = random.Random(seed)
    data = prefix + rng.randbytes(max(0, size - len(prefix)))
    return data


def png_bytes(width: int, height: int, seed: int) -> bytes:
    """Generate a minimal valid PNG."""
    rng = random.Random(seed)
    raw = b"".join(b"\x00" + rng.randbytes(width * 3) for _ in range(height))

    def chunk(kind: bytes, payload: bytes) -> bytes:
        return (struct.pack(">I", len(payload)) + kind + payload
                + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF))

    import zlib
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw, level=0)) + chunk(b"IEND", b""))


def pdf_bytes(title: str) -> bytes:
    """Generate a minimal structurally valid PDF (>= 512 bytes so the default
    carve min_size does not filter it)."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R >>",
        f"<< /Length {len(f'BT /F1 12 Tf 20 80 Td ({title}) Tj ET'.encode())} >>\nstream\nBT /F1 12 Tf 20 80 Td ({title}) Tj ET\nendstream".encode(),
    ]
    data = bytearray(b"%PDF-1.4\n")
    # Comment padding: keeps the file above the carver's default 512-byte
    # minimum without changing the structures the PDF validator checks.
    data.extend(b"% " + title.encode() + b" " + b"x" * 600 + b"\n")
    offsets = [0]
    for index, obj in enumerate(objects, 1):
        offsets.append(len(data))
        data.extend(f"{index} 0 obj\n".encode() + obj + b"\nendobj\n")
    xref = len(data)
    data.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        data.extend(f"{offset:010d} 00000 n \n".encode())
    data.extend(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return bytes(data)


def wav_bytes() -> bytes:
    """Generate a minimal WAV file."""
    samples = bytes((index * 37) & 0xFF for index in range(8192))
    return (b"RIFF" + struct.pack("<I", 36 + len(samples)) + b"WAVEfmt "
            + struct.pack("<IHHIIHH", 16, 1, 1, 8000, 8000, 1, 8)
            + b"data" + struct.pack("<I", len(samples)) + samples)


def jpg_bytes(seed: int) -> bytes:
    """Generate a structurally valid baseline JPEG that passes the carver's
    SOI/segments/SOF/SOS/EOI validator (scan data contains no 0xFF bytes)."""
    rng = random.Random(seed)

    def seg(marker: int, payload: bytes) -> bytes:
        return bytes([0xFF, marker]) + struct.pack(">H", len(payload) + 2) + payload

    data = bytearray(b"\xff\xd8")  # SOI
    jfif = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    data += seg(0xE0, jfif)  # APP0
    dqt = bytes([0x00]) + bytes((i * 7 + 3) & 0xFF for i in range(64))
    data += seg(0xDB, dqt)  # DQT
    sof = struct.pack(">BHHB", 8, 16, 16, 1) + bytes([1, 0x11, 0x00])
    data += seg(0xC0, sof)  # SOF0
    dht = bytes([0x00]) + bytes(16) + bytes(8)
    data += seg(0xC4, dht)  # DHT
    sos = bytes([1, 1, 0x00, 0, 63, 0])
    data += seg(0xDA, sos)  # SOS
    # Entropy-coded data: avoid 0xFF so the next real marker is the EOI.
    data += bytes(b for b in rng.randbytes(2048) if b != 0xFF)
    data += b"\xff\xd9"  # EOI
    return bytes(data)


def zip_bytes(seed: int) -> bytes:
    """Generate a real ZIP archive with a valid central directory and EOCD."""
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            "data/payload.bin", make_file_content(seed, 4096, b"relift zip payload\n")
        )
    return buf.getvalue()


def build_test_image(image_path: Path, seed: int = 42) -> dict:
    """
    Build a synthetic disk image with known files at known offsets.

    The image is NOT a real filesystem: the boot sector is a placeholder
    ("REL" "IFT" + 0x55AA) and the "directory" at 0x1000 is an invented
    layout that no filesystem parser (including Relift's) will read. Only
    signature carving can find the payloads here.

    Layout (all offsets in bytes from image start):
      - Offset 0x0000: Placeholder boot sector (not FAT/NTFS)
      - Offset 0x1000: Fake file table (not a real directory)
      - Offset 0x2000+: File data area

    Files placed:
      - documents/readme.txt (live, small)
      - docs/deleted_notes.txt (deleted, small text)
      - media/photo.jpg (deleted, medium JPEG)
      - media/snapshot.png (live, medium PNG)
      - data/report.pdf (deleted, medium PDF)
      - data/audio.wav (live, small WAV)
      - archive/backup.zip (deleted, medium ZIP-like)
      - data/secret.bin (deleted, large random)

    Returns a dict with expected recovered files and their SHA-256 hashes.
    """
    rng = random.Random(seed)
    image = bytearray(IMAGE_BYTES)

    # Boot sector (FAT32-like signature at offset 0)
    image[0:3] = b"REL"
    image[3:6] = b"IFT"
    image[510:512] = b"\x55\xAA"  # Boot signature

    # File table (simulated FAT directory area at 0x1000)
    ft_offset = 0x1000
    ft_entries = []

    # Define test files. Each entry is (relative_path, data, deleted, carvable).
    # "carvable" means the payload carries a signature the carver can validate;
    # signature-less payloads (plain text, random bytes) are controls that
    # carving is NOT expected to find and are excluded from recall scoring.
    files = [
        ("documents/readme.txt",
         make_file_content(seed + 1, 200, b"Relift validation test\n"),
         False, False),
        ("docs/deleted_notes.txt",
         make_file_content(seed + 2, 300, b"Deleted notes content\n"),
         True, False),
        ("media/photo.jpg",
         jpg_bytes(seed + 3),
         True, True),
        ("media/snapshot.png",
         png_bytes(64, 64, seed + 4),
         False, True),
        ("data/report.pdf",
         pdf_bytes("Validation Report"),
         True, True),
        ("data/audio.wav",
         wav_bytes(),
         False, True),
        ("archive/backup.zip",
         zip_bytes(seed + 5),
         True, True),
        ("data/secret.bin",
         rng.randbytes(4096),
         True, False),
    ]

    # Place files at known offsets in the data area
    data_offset = 0x2000
    current_offset = data_offset

    expected = []
    for rel_path, data, deleted, carvable in files:
        # Align to sector boundary
        current_offset = (current_offset + SECTOR - 1) & ~(SECTOR - 1)

        # Simulate directory entry (deleted entries have first byte 0xE5)
        dir_entry_offset = ft_offset + len(ft_entries) * 32
        first_byte = 0xE5 if deleted else 0x41  # 0xE5 = deleted in FAT
        image[dir_entry_offset:dir_entry_offset + 1] = bytes([first_byte])
        image[dir_entry_offset + 1:dir_entry_offset + 1 + len(rel_path.encode())] = rel_path.encode()
        # Store extent info at offset + 32
        image[dir_entry_offset + 32:dir_entry_offset + 36] = struct.pack("<I", current_offset)
        image[dir_entry_offset + 36:dir_entry_offset + 40] = struct.pack("<I", len(data))

        # Write file data
        image[current_offset:current_offset + len(data)] = data

        expected.append({
            "path": rel_path,
            "sha256": digest(data),
            "size": len(data),
            "deleted": deleted,
            "carvable": carvable,
            "offset": current_offset,
        })

        current_offset += len(data)

    # Write image
    image_path.parent.mkdir(parents=True, exist_ok=True)
    image_path.write_bytes(bytes(image))

    return {
        "image": str(image_path),
        "image_sha256": digest(bytes(image)),
        "expected": expected,
        "total_files": len(files),
        "deleted_files": sum(1 for _, _, d, _ in files if d),
        "live_files": sum(1 for _, _, d, _ in files if not d),
    }


def run_relift_scan(relift_bin: str, image_path: str, session_dir: str, recovery_dest: str) -> dict:
    """Run relift scan and return parsed results."""
    import subprocess
    from pathlib import Path

    session_dir = Path(session_dir)
    recovery_dest = Path(recovery_dest)

    # Run scan - session dir must be on a different volume from the image
    scan_cmd = [
        str(relift_bin), "scan", str(image_path),
        "--session", str(session_dir),
        "--mode", "deep",
        "--carve",
        "--json",
    ]
    result = subprocess.run(scan_cmd, capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        raise RuntimeError(f"relift scan failed: {result.stderr}")

    scan_output = json.loads(result.stdout)

    # Run dry-run recovery
    dry_cmd = [
        str(relift_bin), "recover", str(session_dir),
        "--dest", str(recovery_dest / "dry"),
        "--dry-run", "--json",
    ]
    result = subprocess.run(dry_cmd, capture_output=True, text=True, timeout=300)
    if result.returncode not in (0, 5):
        raise RuntimeError(f"relift dry-run failed: {result.stderr}")

    dry_output = json.loads(result.stdout)

    # Run actual recovery
    recover_cmd = [
        str(relift_bin), "recover", str(session_dir),
        "--dest", str(recovery_dest / "recovered"),
        "--json",
    ]
    result = subprocess.run(recover_cmd, capture_output=True, text=True, timeout=300)
    if result.returncode not in (0, 5):
        raise RuntimeError(f"relift recover failed: {result.stderr}")

    recover_output = json.loads(result.stdout)

    return {
        "scan": scan_output,
        "dry_run": dry_output,
        "recover": recover_output,
    }


def hash_recovered_tree(recovery_root: Path) -> list[dict]:
    """SHA-256 every file actually written under the recovery destination."""
    out = []
    if not recovery_root.is_dir():
        return out
    for path in sorted(recovery_root.rglob("*")):
        if path.is_file():
            out.append({
                "path": str(path.relative_to(recovery_root)),
                "sha256": digest(path.read_bytes()),
                "size": path.stat().st_size,
            })
    return out


def score_recovery(expected: list[dict], recovered_files: list[dict]) -> dict:
    """Score recovery results against expected files by content hash.

    Recall is scored over deleted *carvable* payloads only; signature-less
    controls are reported separately because no signature carver can find
    them by design (metadata recovery is out of scope for this synthetic
    image, which has no real filesystem).
    """
    expected_deleted = [r for r in expected if r["deleted"] and r.get("carvable", True)]
    expected_not_carvable = [r for r in expected if r["deleted"] and not r.get("carvable", True)]

    exact_matches = []
    path_preserved = 0
    missing = []
    unexpected = []

    recovered_by_hash = {}
    for r in recovered_files:
        recovered_by_hash.setdefault(r.get("sha256", ""), r)

    for exp in expected_deleted:
        if exp["sha256"] in recovered_by_hash:
            rec = recovered_by_hash[exp["sha256"]]
            exact_matches.append({
                "original": exp["path"],
                "output": rec.get("path", ""),
                "sha256": exp["sha256"],
                "path_preserved": rec.get("path", "").lstrip("/") == exp["path"].lstrip("/"),
            })
            if rec.get("path", "").lstrip("/") == exp["path"].lstrip("/"):
                path_preserved += 1
        else:
            missing.append(exp["path"])

    # Count unexpected outputs. In this synthetic image there is no real
    # filesystem, so live carvable payloads are legitimately carved too:
    # an output is "unexpected" only if its hash matches NO placed file.
    expected_hashes = {r["sha256"] for r in expected}
    live_carved = 0
    live_hashes = {r["sha256"] for r in expected if not r["deleted"]}
    for r in recovered_files:
        if r.get("sha256", "") not in expected_hashes:
            unexpected.append(r.get("path", ""))
        elif r.get("sha256", "") in live_hashes:
            live_carved += 1

    denominator = len(exact_matches) + len(unexpected)
    precision = len(exact_matches) / denominator if denominator else 0.0
    recall = len(exact_matches) / len(expected_deleted) if expected_deleted else 0.0

    return {
        "deleted_carvable_ground_truth": len(expected_deleted),
        "deleted_not_carvable_controls": [r["path"] for r in expected_not_carvable],
        "byte_exact": len(exact_matches),
        "missing": missing,
        "byte_exact_recall": recall,
        "path_preserved": path_preserved,
        "unexpected_outputs": unexpected,
        "live_carvable_also_carved": live_carved,
        "ground_truth_output_precision": precision,
        "matches": exact_matches,
    }


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Windows-compatible recovery validation")
    parser.add_argument("--relift", type=str, required=True, help="Path to relift binary")
    parser.add_argument("--work-dir", type=str, default=None, help="Working directory")
    parser.add_argument("--report", type=str, default="validation-report.json", help="Report output path")
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    parser.add_argument("--session-dir", type=str, default=None, help="Session directory (must be on different volume from image)")
    args = parser.parse_args()

    relift_bin = args.relift
    if not os.path.isfile(relift_bin):
        print(f"Error: relift binary not found: {relift_bin}")
        sys.exit(1)

    work_dir = Path(args.work_dir) if args.work_dir else Path(tempfile.mkdtemp(prefix="relift-validate-"))
    work_dir.mkdir(parents=True, exist_ok=True)

    print(f"Working directory: {work_dir}")
    print(f"Relift binary: {relift_bin}")
    print()

    # Build test image
    image_path = work_dir / "test_image.img"
    print(f"Building test image at {image_path}...")
    image_info = build_test_image(image_path, args.seed)
    print(f"  Image size: {image_info['image_sha256'][:16]}...")
    print(f"  Total files: {image_info['total_files']}")
    print(f"  Deleted files: {image_info['deleted_files']}")
    print(f"  Live files: {image_info['live_files']}")
    print()

    # Session directory must be on a different volume from the image (Relift safety rule)
    # Relift creates session and destination directories itself; they must not pre-exist.
    if args.session_dir:
        session_dir = Path(args.session_dir)
    else:
        # Default to the internal D: drive only. Never default onto external
        # or evidence drives (E: etc.): the session must stay on a different
        # physical volume from the image, and external/test drives must only
        # be touched when explicitly passed via --session-dir by a human.
        if os.path.exists('D:'):
            session_dir = Path('D:') / "relift_validate_session"
        else:
            print("Error: no --session-dir given and D: is unavailable; pass an "
                  "explicit session directory on a volume different from the image.")
            sys.exit(2)
    recovery_dest = Path(str(session_dir)) / "recovered"
    print(f"  Session dir: {session_dir}")
    print(f"  Recovery dest: {recovery_dest}")

    print(f"  Session dir: {session_dir}")
    print(f"  Recovery dest: {recovery_dest}")
    print()

    # Run relift
    print("Running relift scan + recover...")
    try:
        results = run_relift_scan(relift_bin, str(image_path), str(session_dir), str(recovery_dest))
    except Exception as e:
        print(f"ERROR: relift run failed: {e}")
        sys.exit(1)

    # Score
    print("Scoring recovery results...")
    scan_results = results.get("scan", {})
    recover_results = results.get("recover", {})

    # Score by hashing the files actually written to the recovery destination;
    # never trust JSON field names alone.
    recovered_files = hash_recovered_tree(recovery_dest / "recovered")

    score = score_recovery(image_info["expected"], recovered_files)

    # Build report
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "evidence_tier": ("synthetic carving smoke test only: the image has no real "
                          "filesystem, so metadata/path recovery is NOT exercised and "
                          "these numbers are not filesystem-recovery evidence"),
        "relift_binary": relift_bin,
        "image": image_info,
        "scan": {
            "status": scan_results.get("status", "unknown"),
            "candidates": scan_results.get("summary", {}).get("candidates", 0),
            "deleted": scan_results.get("summary", {}).get("deleted", 0),
            "live": scan_results.get("summary", {}).get("live", 0),
            "warnings": scan_results.get("warnings", []),
        },
        "recovery": {
            "destination": recover_results.get("destination", ""),
            "dry_run": recover_results.get("dry_run", False),
            "considered": recover_results.get("considered", 0),
            "attempted": recover_results.get("attempted", 0),
            "succeeded": recover_results.get("succeeded", 0),
            "partial": recover_results.get("partial", 0),
            "failed": recover_results.get("failed", 0),
            "skipped": recover_results.get("skipped", 0),
            "bytes_written": recover_results.get("bytes_written", 0),
            "bytes_planned": recover_results.get("bytes_planned", 0),
            "warnings": recover_results.get("warnings", []),
        },
        "scoring": score,
    }

    # Write report
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2))
    print(f"\nReport written to {report_path}")
    print()

    # Print summary
    s = score
    print("=" * 60)
    print("SYNTHETIC CARVING SMOKE TEST RESULTS (no real filesystem)")
    print("=" * 60)
    print(f"  Files considered:  {results.get('recover', {}).get('considered', 0)}")
    print(f"  Files attempted:   {results.get('recover', {}).get('attempted', 0)}")
    print(f"  Files succeeded:   {results.get('recover', {}).get('succeeded', 0)}")
    print(f"  Files partial:     {results.get('recover', {}).get('partial', 0)}")
    print(f"  Files failed:      {results.get('recover', {}).get('failed', 0)}")
    print(f"  Bytes written:     {results.get('recover', {}).get('bytes_written', 0)}")
    print()
    print(f"  Deleted carvable payloads: {s['deleted_carvable_ground_truth']}")
    print(f"  Byte-exact recovered:      {s['byte_exact']}")
    print(f"  Byte-exact recall:         {s['byte_exact_recall']:.1%}")
    print(f"  Not-carvable controls (expected missing): "
          f"{len(s['deleted_not_carvable_controls'])}")
    print(f"  Path preserved:            {s['path_preserved']} (carved names, not original paths)")
    print(f"  Live carvable also carved: {s['live_carvable_also_carved']} (no real FS to mark them live)")
    print(f"  Unexpected outputs:        {len(s['unexpected_outputs'])}")
    print(f"  Output precision:          {s['ground_truth_output_precision']:.1%}")
    print()

    if s["missing"]:
        print("  Missing files:")
        for m in s["missing"]:
            print(f"    - {m}")
    if s["unexpected_outputs"]:
        print("  Unexpected outputs:")
        for u in s["unexpected_outputs"]:
            print(f"    - {u}")

    print()
    if s["deleted_carvable_ground_truth"] == 0:
        print("RESULT: INFO (no carvable deleted payloads in test image - scan/recover pipeline works)")
        sys.exit(0)
    elif s["byte_exact_recall"] >= 0.8:
        print("RESULT: PASS (carved byte-exact recall >= 80%)")
        sys.exit(0)
    elif s["byte_exact_recall"] >= 0.5:
        print("RESULT: WARNING (carved byte-exact recall 50-80%)")
        sys.exit(0)
    else:
        print("RESULT: FAIL (carved byte-exact recall < 50%)")
        sys.exit(1)


if __name__ == "__main__":
    main()
