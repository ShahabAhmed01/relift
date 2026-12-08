#!/usr/bin/env python3
"""Operating-system-created filesystem recovery lab.

Linux/root only. Creates disposable regular-file images, populates and deletes
through real filesystem drivers, then scores recovered output by SHA-256.
Never accepts an existing device/image as input and never runs against physical
media. Loop mounts require the explicit --allow-loop-mounts acknowledgement.
"""

from __future__ import annotations

import argparse
import base64
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
import zlib
import zipfile

IMAGE_BYTES = 96 * 1024 * 1024
FILESYSTEMS = ("ext4", "fat32", "exfat", "ntfs")
SCENARIOS = ("simple-delete", "quick-format", "fragmented")
TOOLS = ("relift-quick", "relift-deep", "photorec", "tsk")
PHOTOREC_TIMEOUT_SECONDS = 120


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def run(command: list[str], *, timeout: int = 300, cwd: Path | None = None,
        accepted: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess:
    env = dict(os.environ, LC_ALL="C")
    result = subprocess.run(
        command, cwd=cwd, env=env, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=timeout, check=False,
    )
    if result.returncode not in accepted:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            + result.stderr.decode("utf-8", "replace")[-8192:]
        )
    return result


def png_bytes(width: int, height: int, seed: int) -> bytes:
    rng = random.Random(seed)
    raw = b"".join(b"\0" + rng.randbytes(width * 3) for _ in range(height))

    def chunk(kind: bytes, payload: bytes) -> bytes:
        return (struct.pack(">I", len(payload)) + kind + payload
                + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw, level=0)) + chunk(b"IEND", b""))


def pdf_bytes(title: str) -> bytes:
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R >>",
        (lambda stream: f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"endstream")(
            f"BT /F1 12 Tf 20 80 Td ({title}) Tj ET\n".encode()
        ),
        b"<< /Title (" + title.encode() + b") >>",
    ]
    data = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, 1):
        offsets.append(len(data))
        data.extend(f"{index} 0 obj\n".encode() + obj + b"\nendobj\n")
    xref = len(data)
    data.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        data.extend(f"{offset:010d} 00000 n \n".encode())
    data.extend(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return bytes(data)


def wav_bytes() -> bytes:
    samples = bytes((index * 37) & 0xFF for index in range(8192))
    return (b"RIFF" + struct.pack("<I", 36 + len(samples)) + b"WAVEfmt "
            + struct.pack("<IHHIIHH", 16, 1, 1, 8000, 8000, 1, 8)
            + b"data" + struct.pack("<I", len(samples)) + samples)


def make_corpus(root: Path, fragmented: bool, seed: int) -> list[dict]:
    rng = random.Random(seed)
    # `root` is already the case-specific originals directory. Creating another
    # nested originals/ directory here would make populate_mount read a path
    # that does not exist.
    originals = root
    originals.mkdir(parents=True, exist_ok=True)
    records: list[dict] = []

    def put(relative: str, data: bytes, deleted: bool = True, fragmented_file: bool = False) -> None:
        target = originals / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        records.append({
            "path": relative, "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data), "deleted": deleted, "fragmented": fragmented_file,
        })

    put("documents/readme.txt", b"Relift deterministic recovery lab\n" * 32)
    put("documents/report.pdf", pdf_bytes("Relift recovery lab"))
    put("media/pixel.png", png_bytes(24, 24, seed + 1))
    put("media/tone.wav", wav_bytes())
    put("media/tiny.jpg", base64.b64decode(
        "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////2wBDAf//////////////////////////////////////////////////////////////////////////////////////wAARCAABAAEDASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAX/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/9oADAMBAAIQAxAAAAF//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABBQJ//8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAgBAwEBPwF//8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAgBAgEBPwF//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQAGPwJ//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQAHfwJ//9k="
    ))
    put("data/values.csv", b"id,name,value\n1,alpha,42\n2,beta,84\n" * 16)
    put("data/random.bin", rng.randbytes(128 * 1024))
    (originals / "archives").mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(originals / "archives/package.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for name in ["content.txt", "nested/item.bin"]:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            archive.writestr(info, name.encode() * 128)
    put("archives/package.zip", (originals / "archives/package.zip").read_bytes())
    with zipfile.ZipFile(originals / "archives/document.docx", "w", zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo("[Content_Types].xml", (1980, 1, 1, 0, 0, 0))
        archive.writestr(info, '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>')
        archive.writestr("word/document.xml", '<?xml version="1.0"?><document>Relift</document>')
    put("archives/document.docx", (originals / "archives/document.docx").read_bytes())
    database = originals / "data/browser.sqlite"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE history(url TEXT, title TEXT, visits INTEGER)")
    connection.executemany("INSERT INTO history VALUES (?, ?, ?)", [
        (f"https://example.test/{index}", f"Page {index}", index) for index in range(16)
    ])
    connection.commit()
    connection.close()
    put("data/browser.sqlite", database.read_bytes())
    put("live/keep.txt", b"known live file; not part of deleted-file recall\n", deleted=False)

    if fragmented:
        large = png_bytes(1536, 1536, seed + 99)
        put("media/fragmented.png", large, fragmented_file=True)
        put("live/filler.bin", rng.randbytes(64 * 1024 * 1024), deleted=False)
    return records


def populate_mount(mount: Path, records: list[dict], originals: Path, fragmented: bool) -> None:
    for record in records:
        relative = record["path"]
        if fragmented and relative == "media/fragmented.png":
            data = (originals / relative).read_bytes()
            target = mount / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            # Keep the first fragment small and place a large allocation between
            # it and the remainder. This forces real extent separation rather
            # than relying on the allocator to fragment a large first write.
            split = min(4096, len(data) // 2)
            with target.open("wb") as stream:
                stream.write(data[:split])
                stream.flush()
                os.fsync(stream.fileno())
            filler = mount / "live/filler.bin"
            filler.parent.mkdir(parents=True, exist_ok=True)
            filler.write_bytes((originals / "live/filler.bin").read_bytes())
            with target.open("ab") as stream:
                stream.write(data[split:])
                stream.flush()
                os.fsync(stream.fileno())
        else:
            target = mount / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((originals / relative).read_bytes())
    run(["sync"])


def delete_corpus(mount: Path, records: list[dict]) -> None:
    for record in records:
        if record["deleted"]:
            (mount / record["path"]).unlink()
    for directory in sorted((path for path in mount.rglob("*") if path.is_dir()),
                            key=lambda path: len(path.parts), reverse=True):
        try:
            directory.rmdir()
        except OSError:
            pass
    run(["sync"])


class LoopLab:
    def __init__(self, work: Path):
        self.work = work
        self.mount_dir = work / "mnt"
        self.output = work / "output"
        self.mounted: list[tuple[Path, str | None]] = []
        self.tmpfs = False

    def __enter__(self):
        self.mount_dir.mkdir()
        self.output.mkdir()
        run(["mount", "-t", "tmpfs", "-o", "size=768m", "tmpfs", str(self.output)])
        self.tmpfs = True
        return self

    def mount_image(self, image: Path) -> Path:
        loop = run(["losetup", "--find", "--show", str(image)]).stdout.decode().strip()
        if not loop.startswith("/dev/loop"):
            raise RuntimeError(f"unexpected loop device: {loop}")
        try:
            run(["mount", loop, str(self.mount_dir)])
        except Exception:
            run(["losetup", "-d", loop])
            raise
        self.mounted.append((self.mount_dir, loop))
        return self.mount_dir

    def unmount_image(self) -> None:
        if not self.mounted:
            return
        mountpoint, loop = self.mounted.pop()
        try:
            run(["umount", str(mountpoint)])
        finally:
            if loop:
                run(["losetup", "-d", loop])

    def close(self) -> None:
        errors = []
        while self.mounted:
            try:
                self.unmount_image()
            except Exception as error:
                errors.append(str(error))
                self.mounted.pop()
        if self.tmpfs:
            try:
                run(["umount", str(self.output)])
            except Exception as error:
                errors.append(str(error))
            self.tmpfs = False
        if errors:
            raise RuntimeError("cleanup failed: " + " | ".join(errors))

    def __exit__(self, exc_type, exc, traceback):
        self.close()


def mkfs_command(filesystem: str, image: str | Path) -> list[str]:
    image_path = str(image)
    commands = {
        "ext4": ["mkfs.ext4", "-q", "-F", "-b", "1024", "-I", "256", image_path],
        "fat32": ["mkfs.fat", "-F", "32", "-S", "512", "-s", "4", image_path],
        "exfat": ["mkfs.exfat", "-c", "4096", image_path],
        "ntfs": ["mkfs.ntfs", "-F", "-c", "4096", image_path],
    }
    try:
        return commands[filesystem]
    except KeyError as error:
        raise ValueError(f"unsupported filesystem for mkfs: {filesystem}") from error


def mkfs(filesystem: str, image: Path) -> list[str]:
    command = mkfs_command(filesystem, image)
    run(command, timeout=600)
    return command


def case_format_commands(filesystem: str, scenario: str) -> list[list[str]]:
    commands = [mkfs_command(filesystem, "$IMAGE")]
    if scenario == "quick-format":
        commands.append(mkfs_command(filesystem, "$IMAGE"))
    return commands


def verify_fragmentation(image: Path, originals: Path) -> int:
    """Prove the fragmented payload is not one contiguous byte run.

    This works for ext4, FAT32, exFAT, and NTFS without relying on filefrag,
    which cannot describe every supported filesystem. The fixture's random tail
    makes a false match at the same offset practically impossible.
    """
    data = (originals / "media/fragmented.png").read_bytes()
    image_bytes = image.read_bytes()
    prefix_size = min(4096, len(data) // 2)
    tail_size = min(4096, len(data) // 2)
    prefix = data[:prefix_size]
    tail = data[-tail_size:]
    file_start = image_bytes.find(prefix)
    tail_start = image_bytes.rfind(tail)
    if file_start < 0 or tail_start < 0:
        raise RuntimeError("fragmented fixture payload is missing from the image")
    contiguous_tail = file_start + len(data) - tail_size
    if tail_start == contiguous_tail:
        raise RuntimeError(
            "fragmentation setup produced one contiguous payload; refusing to score it as fragmented"
        )
    return 2


def prepare_case(lab: LoopLab, filesystem: str, scenario: str, seed: int,
                 originals_root: Path) -> tuple[Path, list[dict], str]:
    image = lab.work / f"{filesystem}-{scenario}.img"
    # A larger FAT32 image exercises standard layouts in TSK as well as Relift.
    # Small forced-FAT32 layouts remain covered by a dedicated unit regression.
    image_size = 256 * 1024 * 1024 if filesystem == "fat32" else IMAGE_BYTES
    with image.open("xb") as stream:
        stream.truncate(image_size)
    mkfs(filesystem, image)
    records = make_corpus(originals_root, scenario == "fragmented", seed)
    lab.mount_image(image)
    try:
        populate_mount(lab.mount_dir, records, originals_root, scenario == "fragmented")
        if scenario == "simple-delete" or scenario == "fragmented":
            delete_corpus(lab.mount_dir, records)
    finally:
        lab.unmount_image()
    if scenario == "fragmented":
        count = verify_fragmentation(image, originals_root)
        for record in records:
            if record["path"] == "media/fragmented.png":
                record["verified_extents"] = count
    if scenario == "quick-format":
        # Use the real formatter a second time. Whether old structures remain is
        # an outcome to measure, not something the harness assumes.
        mkfs(filesystem, image)
        for record in records:
            record["deleted"] = True
    return image, records, digest(image)


def output_files(root: Path) -> list[dict]:
    if not root.exists():
        return []
    files = []
    total = 0
    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        total += 1
        if total > 100_000:
            raise RuntimeError("output exceeds 100,000-file scoring cap")
        size = path.stat().st_size
        if size > 256 * 1024 * 1024:
            raise RuntimeError(f"output exceeds per-file scoring cap: {path}")
        files.append({
            "path": path.relative_to(root).as_posix(), "sha256": digest(path), "size": size,
        })
    return files


def photorec_output_files(output_root: Path) -> list[dict]:
    """Harvest PhotoRec's numeric output siblings, not unrelated directories."""
    parent = output_root.parent
    roots = [output_root]
    prefix = output_root.name + "."
    siblings = []
    if parent.exists():
        for path in parent.iterdir():
            if (path != output_root and path.is_dir() and not path.is_symlink()
                    and path.name.startswith(prefix)
                    and path.name[len(prefix):].isdigit()):
                siblings.append(path)
    roots.extend(sorted(siblings, key=lambda path: int(path.name[len(prefix):])))
    outputs = []
    for root in roots:
        if not root.exists():
            continue
        for output in output_files(root):
            output["path"] = root.name + "/" + output["path"]
            outputs.append(output)
        if len(outputs) > 100_000:
            raise RuntimeError("PhotoRec output exceeds 100,000-file scoring cap")
    return outputs


def score_recovery(records: list[dict], outputs: list[dict]) -> dict:
    expected = [record for record in records if record["deleted"]]
    unused = list(range(len(outputs)))
    exact = []
    missing = []
    path_preserved = 0
    for record in expected:
        match = next((index for index in unused if outputs[index]["sha256"] == record["sha256"]), None)
        if match is None:
            missing.append(record["path"])
            continue
        unused.remove(match)
        output = outputs[match]
        preserved = output["path"].lstrip("/") == record["path"].lstrip("/")
        path_preserved += int(preserved)
        exact.append({
            "original": record["path"], "output": output["path"],
            "sha256": record["sha256"], "path_preserved": preserved,
        })
    known_hashes = {record["sha256"] for record in records}
    deleted_hashes = {record["sha256"] for record in expected}
    duplicate = known_live = unexpected = 0
    for index in unused:
        output_hash = outputs[index]["sha256"]
        if output_hash in deleted_hashes:
            duplicate += 1
        elif output_hash in known_hashes:
            known_live += 1
        else:
            unexpected += 1
    denominator = len(exact) + duplicate + unexpected
    return {
        "deleted_ground_truth": len(expected),
        "byte_exact": len(exact),
        "missing": missing,
        "byte_exact_recall": len(exact) / len(expected) if expected else None,
        "path_preserved": path_preserved,
        "duplicate_outputs": duplicate,
        "known_live_outputs": known_live,
        "unexpected_outputs": unexpected,
        "ground_truth_output_precision": len(exact) / denominator if denominator else None,
        "matches": exact,
        "note": "Unexpected outputs are not automatically false positives; partial outputs never count as byte-exact.",
    }


@lru_cache(maxsize=64)
def tool_version(command: str) -> str:
    try:
        version_flag = "-V" if Path(command).name in {"tsk_recover", "mkfs.ext4"} else "--version"
        result = subprocess.run([command, version_flag], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=15, check=False)
        output = result.stdout.decode("utf-8", "replace")[:4096].strip()
        if result.returncode != 0:
            version_patterns = {
                "mkfs.fat": r"(?m)^mkfs\.fat\s+\d+(?:\.\d+)+[^\r\n]*$",
                "mkfs.exfat": r"(?mi)^exfatprogs version\s*:\s*\d+(?:\.\d+)*[^\r\n]*$",
            }
            pattern = version_patterns.get(Path(command).name)
            if pattern:
                match = re.search(pattern, output)
                if match:
                    return match.group(0).strip()
            return f"unavailable (version command exited {result.returncode}): {output}"
        return output
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"unavailable: {error}"


def run_tool(tool: str, relift: Path, image: Path, records: list[dict], root: Path,
             filesystem: str) -> dict:
    root.mkdir(parents=True)
    started = time.monotonic()
    commands: list[list[str]] = []
    stdout = stderr = ""
    success = True
    error = None
    output_root = root / "recovered"
    try:
        if tool.startswith("relift-"):
            session = root / "session"
            mode = "quick" if tool == "relift-quick" else "deep"
            commands = [
                [str(relift), "scan", str(image), "--session", str(session), "--mode", mode, "--json"],
                [str(relift), "recover", str(session), "--dest", str(output_root), "--dry-run", "--json"],
                [str(relift), "recover", str(session), "--dest", str(output_root), "--json"],
            ]
            for index, command in enumerate(commands):
                result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        timeout=600, check=False)
                stdout += result.stdout.decode("utf-8", "replace")[-32_768:]
                stderr += result.stderr.decode("utf-8", "replace")[-32_768:]
                accepted = (0, 5) if index == 2 else (0,)
                if result.returncode not in accepted:
                    raise RuntimeError(f"Relift exited {result.returncode}: {stderr[-4096:]}")
        elif tool == "photorec":
            output_root.mkdir()
            commands = [[
                "photorec", "/log", "/d", str(output_root), "/cmd", str(image),
                "partition_none,options,paranoid,keep_corrupted_file_no,fileopt,everything,enable,search",
            ]]
            try:
                result = subprocess.run(
                    commands[0], cwd=root, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, timeout=PHOTOREC_TIMEOUT_SECONDS, check=False,
                )
            except subprocess.TimeoutExpired as caught:
                stdout = (caught.stdout or b"").decode("utf-8", "replace")
                stderr = (caught.stderr or b"").decode("utf-8", "replace")
                details = (stderr + "\n" + stdout).strip()
                raise RuntimeError(
                    f"photorec timed out after {PHOTOREC_TIMEOUT_SECONDS} seconds: "
                    f"{details[-8192:]}"
                ) from caught
            stdout = result.stdout.decode("utf-8", "replace")
            stderr = result.stderr.decode("utf-8", "replace")
            if result.returncode != 0:
                details = (stderr + "\n" + stdout).strip()
                raise RuntimeError(f"photorec exited {result.returncode}: {details[-8192:]}")
        elif tool == "tsk":
            output_root.mkdir()
            fs_types = {"ext4": "ext", "fat32": "fat32", "exfat": "exfat", "ntfs": "ntfs"}
            commands = [["tsk_recover", "-f", fs_types[filesystem], str(image), str(output_root)]]
            result = subprocess.run(commands[0], cwd=root, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=600, check=False)
            stdout = result.stdout.decode("utf-8", "replace")
            stderr = result.stderr.decode("utf-8", "replace")
            if result.returncode != 0:
                details = (stderr + "\n" + stdout).strip()
                raise RuntimeError(f"tsk_recover exited {result.returncode}: {details[-8192:]}")
        else:
            raise ValueError(tool)
        outputs = (photorec_output_files(output_root) if tool == "photorec"
                   else output_files(output_root))
        score = score_recovery(records, outputs)
    except Exception as caught:
        success = False
        error = str(caught)
        score = score_recovery(records, [])
    engine_log = ""
    if tool == "photorec":
        try:
            engine_log = (root / "photorec.log").read_bytes()[-16_384:].decode(
                "utf-8", "replace"
            )
        except OSError:
            pass
    return {
        "tool": tool, "success": success, "error": error,
        "duration_seconds": time.monotonic() - started,
        "commands": [[part.replace(str(image), "$IMAGE").replace(str(root), "$WORK").replace(str(relift), "$RELIFT") for part in command] for command in commands],
        "stdout_tail": stdout[-16_384:], "stderr_tail": stderr[-16_384:],
        "engine_log_tail": engine_log, **score,
    }


def write_report(report_path: Path, cases: list[dict], relift: Path, tools: list[str],
                 matrix_complete: bool = False, selection: dict | None = None) -> None:
    """Atomically preserve partial evidence after every attempted case."""
    report = {
        "schema": "relift-realfs-v3",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "matrix_complete": matrix_complete,
        "case_count": len(cases),
        "selection": selection,
        "code_revision": os.environ.get("LAB_CODE_REVISION", os.environ.get("GITHUB_SHA")),
        "workflow_run_id": os.environ.get("LAB_RUN_ID", os.environ.get("GITHUB_RUN_ID")),
        "workflow_run_attempt": os.environ.get("LAB_RUN_ATTEMPT", os.environ.get("GITHUB_RUN_ATTEMPT")),
        "host": {
            "os": platform.platform(), "python": platform.python_version(),
            "machine": platform.machine(),
        },
        "tool_versions": {
            "relift": tool_version(str(relift)),
            "mkfs.ext4": tool_version("mkfs.ext4"),
            "mkfs.fat": tool_version("mkfs.fat"),
            "mkfs.exfat": tool_version("mkfs.exfat"),
            "mkfs.ntfs": tool_version("mkfs.ntfs"),
        }
        | {
            name: tool_version(name)
            for name in ("photorec", "tsk_recover")
            if name in tools or (name == "tsk_recover" and "tsk" in tools)
        },
        "cases": cases,
        "limitations": [
            "Small disposable loopback images; no physical media tested.",
            "One deterministic run per selected case, not a statistical recovery-rate estimate.",
            "Exact SHA-256 recovery, path preservation, duplicates, live files, and unexpected outputs are reported separately.",
            "No superiority claim is supported without repeating this protocol across tools, versions, and corpora.",
            "matrix_complete is false while selected cases remain; it does not assert recovery success.",
        ],
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = report_path.with_name(report_path.name + ".tmp")
    temporary.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, report_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--relift", type=Path, default=Path("target/release/relift"))
    parser.add_argument("--filesystems", default=",".join(FILESYSTEMS))
    parser.add_argument("--scenarios", default=",".join(SCENARIOS))
    parser.add_argument("--tools", default=",".join(TOOLS))
    parser.add_argument("--work-dir", type=Path)
    parser.add_argument("--report", type=Path, default=Path("realfs-report.json"))
    parser.add_argument("--keep", action="store_true", help="keep generated images and recovered output")
    parser.add_argument("--allow-loop-mounts", action="store_true", required=True)
    args = parser.parse_args(argv)
    if platform.system() != "Linux" or os.geteuid() != 0:
        parser.error("this lab requires Linux root for disposable loop/tmpfs mounts")
    relift = args.relift.resolve()
    if not relift.is_file():
        parser.error(f"Relift binary not found: {relift}")
    filesystems = args.filesystems.split(",")
    scenarios = args.scenarios.split(",")
    tools = args.tools.split(",")
    selection = {"filesystems": filesystems, "scenarios": scenarios, "tools": tools}
    if not set(filesystems) <= set(FILESYSTEMS) or not set(scenarios) <= set(SCENARIOS) or not set(tools) <= set(TOOLS):
        parser.error("unknown filesystem, scenario, or tool")
    required = ["mount", "umount", "losetup", "mkfs.ext4", "mkfs.fat", "mkfs.exfat", "mkfs.ntfs"]
    if "photorec" in tools:
        required.append("photorec")
    if "tsk" in tools:
        required.append("tsk_recover")
    missing = [command for command in required if shutil.which(command) is None]
    if missing:
        parser.error("missing required commands: " + ", ".join(missing))
    if args.work_dir and args.work_dir.exists():
        parser.error("--work-dir must not already exist")
    work = args.work_dir or Path(tempfile.mkdtemp(prefix="relift-realfs-"))
    work.mkdir(parents=True, exist_ok=args.work_dir is None)
    report_path = args.report.resolve()
    cases = []
    exit_code = 0
    # Create a valid empty report immediately so even a first-case timeout
    # leaves machine-readable evidence for the artifact uploader.
    write_report(report_path, cases, relift, tools, selection=selection)
    try:
        with LoopLab(work) as lab:
            for fs_index, filesystem in enumerate(filesystems):
                for sc_index, scenario in enumerate(scenarios):
                    case_name = f"{filesystem}-{scenario}"
                    originals = work / "originals" / case_name
                    generation_seed = 10_000 + fs_index * 100 + sc_index
                    format_commands = case_format_commands(filesystem, scenario)
                    try:
                        image, records, image_hash = prepare_case(
                            lab, filesystem, scenario, generation_seed, originals,
                        )
                    except Exception as error:
                        cases.append({
                            "case": case_name, "filesystem": filesystem, "scenario": scenario,
                            "generation_seed": generation_seed,
                            "format_commands": format_commands,
                            "preparation_error": str(error), "tools": [],
                        })
                        exit_code = 1
                        write_report(report_path, cases, relift, tools, selection=selection)
                        continue
                    case_results = []
                    for tool in tools:
                        result = run_tool(tool, relift, image, records, lab.output / case_name / tool, filesystem)
                        case_results.append(result)
                        if not result["success"]:
                            exit_code = 1
                    if digest(image) != image_hash:
                        raise RuntimeError(f"source image changed while testing {case_name}")
                    cases.append({
                        "case": case_name, "filesystem": filesystem, "scenario": scenario,
                        "generation_seed": generation_seed,
                        "format_commands": format_commands,
                        "image_sha256": image_hash, "image_size": image.stat().st_size,
                        "ground_truth": records, "tools": case_results,
                    })
                    write_report(report_path, cases, relift, tools, selection=selection)
                    print(case_name + ": " + "; ".join(
                        f"{r['tool']}={r['byte_exact']}/{r['deleted_ground_truth']}" for r in case_results
                    ), flush=True)
                    if not args.keep:
                        # Scores and hashes are durable in the report. Reclaim
                        # this case's outputs so false-positive floods cannot
                        # exhaust the shared tmpfs before later cases run.
                        shutil.rmtree(lab.output / case_name, ignore_errors=True)
        write_report(report_path, cases, relift, tools, matrix_complete=True,
                     selection=selection)
        print(f"Report: {report_path}")
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
