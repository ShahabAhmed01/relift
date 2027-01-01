"""Relift Python SDK — client library for the Relift data recovery CLI.

All commands shell out to the `relift` binary and parse its JSON output.
The SDK is read-only by construction: it never writes to a source device and
relies on the CLI's own destination-safety checks.

Example::

    from relift_sdk import ReliftClient

    client = ReliftClient()
    session = client.scan("image.dd", session_dir="./session", deep=True, carve=True)
    candidates = client.list(session_dir="./session", ext=["jpg", "png"])
    client.recover(session_dir="./session", dest="/mnt/recovery", ids=[c.id for c in candidates])
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Optional, Sequence

__all__ = [
    "ReliftClient",
    "ReliftError",
    "ReliftNotFound",
    "Candidate",
    "ScanResult",
    "RecoveryResult",
    "ConfidenceLabel",
]

DEFAULT_RELIFT_BIN = "relift"


class ReliftError(RuntimeError):
    """Raised when the relift CLI returns a non-zero exit code."""


class ReliftNotFound(FileNotFoundError):
    """Raised when the `relift` binary cannot be located on PATH."""


@dataclass(frozen=True)
class ConfidenceLabel:
    label: str
    score: int
    reasons: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Candidate:
    id: int
    name: str
    path: str
    size: int
    format: str
    category: str
    method: str
    state: str
    complete: bool
    filesystem: str
    confidence: ConfidenceLabel
    created: Optional[str] = None
    modified: Optional[str] = None
    deleted: Optional[str] = None
    record_id: Optional[str] = None
    content_sha256: Optional[str] = None
    entropy: Optional[float] = None
    validation: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> "Candidate":
        conf = data.get("confidence", {}) or {}
        return cls(
            id=int(data.get("id", 0)),
            name=str(data.get("name", "")),
            path=str(data.get("path", "")),
            size=int(data.get("size", 0)),
            format=str(data.get("format", "")),
            category=str(data.get("category", "")),
            method=str(data.get("method", "")),
            state=str(data.get("state", "")),
            complete=bool(data.get("complete", False)),
            filesystem=str(data.get("filesystem", "")),
            confidence=ConfidenceLabel(
                label=str(conf.get("label", "unverified")),
                score=int(conf.get("score", 0)),
                reasons=list(conf.get("reasons", [])),
            ),
            created=data.get("created"),
            modified=data.get("modified"),
            deleted=data.get("deleted"),
            record_id=data.get("record_id"),
            content_sha256=data.get("content_sha256"),
            entropy=data.get("entropy"),
            validation=list(data.get("validation", [])),
            notes=list(data.get("notes", [])),
        )

    @property
    def is_recoverable(self) -> bool:
        return self.confidence.label in {"verified", "likely", "partial"}

    @property
    def display_path(self) -> str:
        p = self.path.strip("/")
        if not p:
            return self.name
        if not self.name:
            return p
        return f"{p}/{self.name}"


@dataclass(frozen=True)
class ScanResult:
    source: str
    session_dir: str
    summary: dict
    status: str
    filesystems: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class RecoveryResult:
    destination: str
    considered: int
    attempted: int
    succeeded: int
    partial: int
    failed: int
    skipped: int
    bytes_written: int
    dry_run: bool
    results: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class ReliftClient:
    """Thin wrapper around the `relift` CLI.

    Parameters
    ----------
    binary:
        Path or name of the `relift` executable. Defaults to ``relift`` on
        ``PATH``. Pass an absolute path when the binary is not on PATH.
    """

    def __init__(self, binary: str = DEFAULT_RELIFT_BIN) -> None:
        self.binary = binary
        if shutil_which(binary) is None and not os.path.exists(binary):
            raise ReliftNotFound(
                f"relift binary not found: {binary!r}. Install Relift or pass "
                "the absolute path to ReliftClient(binary=...)."
            )

    # -- internal helpers ---------------------------------------------------

    def _run(self, args: Sequence[str], *, json_out: bool = True) -> object:
        cmd = [self.binary, *args]
        if json_out:
            cmd.append("--json")
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
            )
        except FileNotFoundError as exc:
            raise ReliftNotFound(f"relift binary not executable: {self.binary}") from exc

        if proc.returncode != 0:
            detail = proc.stderr.strip() or proc.stdout.strip()
            raise ReliftError(
                f"relift {' '.join(args)} exited {proc.returncode}: {detail}"
            )

        if not json_out:
            return proc.stdout
        text = proc.stdout.strip()
        if not text:
            return None
        return json.loads(text)

    # -- commands ----------------------------------------------------------

    def scan(
        self,
        source: str,
        session_dir: str | os.PathLike[str],
        *,
        deep: bool = False,
        carve: bool = False,
        fragmented: bool = False,
        unallocated: bool = False,
        ntfs_extra_found: bool = False,
        journal: bool = True,
        carve_formats: Optional[Sequence[str]] = None,
        min_confidence: str = "likely",
        resume: bool = False,
        jobs: int = 1,
    ) -> ScanResult:
        """Run a scan and persist a session.

        Parameters mirror the `relift scan` CLI options.
        """
        session_dir = str(session_dir)
        args: list[str] = [
            "scan",
            source,
            "--session",
            session_dir,
            "--min-confidence",
            min_confidence,
        ]
        if deep:
            args.append("--mode")
            args.append("deep")
        elif carve:
            args.append("--carve")
        if fragmented:
            args.append("--fragmented")
        if unallocated:
            args.append("--unallocated")
        if ntfs_extra_found:
            args.append("--ntfs-extra-found")
        if not journal:
            args.append("--no-journal")
        if carve_formats:
            for fmt in carve_formats:
                args.extend(["--carve-format", fmt])
        if resume:
            args.append("--resume")
        if jobs and jobs > 1:
            args.extend(["--jobs", str(jobs)])

        data = self._run(args)
        if not isinstance(data, dict):
            raise ReliftError("unexpected scan output")
        return ScanResult(
            source=str(data.get("source", source)),
            session_dir=session_dir,
            summary=data.get("summary", {}),
            status=str(data.get("status", "")),
            filesystems=list(data.get("filesystems", [])),
            warnings=list(data.get("warnings", [])),
        )

    def list_candidates(
        self,
        session_dir: str | os.PathLike[str],
        *,
        ext: Optional[Sequence[str]] = None,
        fmt: Optional[Sequence[str]] = None,
        name: Optional[Sequence[str]] = None,
        path: Optional[Sequence[str]] = None,
        min_confidence: Optional[str] = None,
        size: Optional[str] = None,
        entropy: Optional[str] = None,
        state: Optional[str] = None,
        page: int = 1,
        page_size: int = 100,
    ) -> list[Candidate]:
        """List filtered candidates from a session."""
        session_dir = str(session_dir)
        args: list[str] = ["list", session_dir, "--page", str(page), "--page-size", str(page_size)]
        if ext:
            args.extend(["--filter", f"ext:{','.join(ext)}"])
        if fmt:
            args.extend(["--filter", f"format:{','.join(fmt)}"])
        if name:
            args.extend(["--filter", f"name:{','.join(name)}"])
        if path:
            args.extend(["--filter", f"path:{','.join(path)}"])
        if min_confidence:
            args.extend(["--filter", f"min_confidence:{min_confidence}"])
        if size:
            args.extend(["--filter", f"size:{size}"])
        if entropy:
            args.extend(["--filter", f"entropy:{entropy}"])
        if state:
            args.extend(["--filter", f"state:{state}"])

        data = self._run(args)
        if not isinstance(data, dict):
            raise ReliftError("unexpected list output")
        return [Candidate.from_dict(c) for c in data.get("candidates", [])]

    def recover(
        self,
        session_dir: str | os.PathLike[str],
        dest: str | os.PathLike[str],
        *,
        ids: Optional[Sequence[int]] = None,
        selection_file: Optional[str | os.PathLike[str]] = None,
        min_confidence: Optional[str] = None,
        ext: Optional[Sequence[str]] = None,
        dry_run: bool = True,
        verify: bool = True,
        allow_map_partial: bool = False,
    ) -> RecoveryResult:
        """Recover candidates to a destination volume.

        Defaults to ``dry_run=True`` so nothing is written until confirmed.
        """
        session_dir = str(session_dir)
        dest = str(dest)
        args: list[str] = ["recover", session_dir, "--dest", dest]
        if dry_run:
            args.append("--dry-run")
        if not verify:
            args.append("--no-verify")
        if allow_map_partial:
            args.append("--allow-map-partial")
        if min_confidence:
            args.extend(["--min-confidence", min_confidence])
        if ids:
            for i in ids:
                args.extend(["--id", str(i)])
        if selection_file:
            args.extend(["--selection-file", str(selection_file)])
        if ext:
            args.extend(["--filter", f"ext:{','.join(ext)}"])

        data = self._run(args)
        if not isinstance(data, dict):
            raise ReliftError("unexpected recover output")
        return RecoveryResult(
            destination=str(data.get("destination", dest)),
            considered=int(data.get("considered", 0)),
            attempted=int(data.get("attempted", 0)),
            succeeded=int(data.get("succeeded", 0)),
            partial=int(data.get("partial", 0)),
            failed=int(data.get("failed", 0)),
            skipped=int(data.get("skipped", 0)),
            bytes_written=int(data.get("bytes_written", 0)),
            dry_run=bool(data.get("dry_run", True)),
            results=list(data.get("results", [])),
            warnings=list(data.get("warnings", [])),
        )

    def unlock(
        self,
        source: str,
        *,
        out: str | os.PathLike[str],
        unlock: str,
        cred_type: Optional[str] = None,
        cred: Optional[str] = None,
        cred_file: Optional[str | os.PathLike[str]] = None,
    ) -> dict:
        """Unlock an encrypted volume to a plaintext image on a separate volume."""
        args: list[str] = [
            "unlock",
            source,
            "--unlock",
            unlock,
            "--out",
            str(out),
        ]
        if cred_type:
            args.extend(["--unlock-cred-type", cred_type])
        if cred:
            args.extend(["--unlock-cred", cred])
        if cred_file:
            args.extend(["--unlock-cred-file", str(cred_file)])

        data = self._run(args)
        if not isinstance(data, dict):
            raise ReliftError("unexpected unlock output")
        return data

    def report(
        self,
        session_dir: str | os.PathLike[str],
        *,
        out: str | os.PathLike[str],
        fmt: str = "html",
    ) -> str:
        """Write a forensic report (json, html, csv, dfxml, pdf)."""
        session_dir = str(session_dir)
        out = str(out)
        args = ["report", session_dir, "--format", fmt, "--out", out]
        self._run(args, json_out=False)
        return out

    def devices(self) -> list[dict]:
        """List visible devices and access status (metadata-only)."""
        data = self._run(["devices"])
        if not isinstance(data, list):
            raise ReliftError("unexpected devices output")
        return data

    def doctor(self) -> dict:
        """Run local self-tests without raw access."""
        data = self._run(["doctor"])
        if not isinstance(data, dict):
            raise ReliftError("unexpected doctor output")
        return data

    def version(self) -> str:
        """Return the relift version string."""
        data = self._run(["--version"])
        if isinstance(data, dict):
            return str(data.get("version", ""))
        return str(data).strip()


def shutil_which(exe: str) -> Optional[str]:
    return shutil.which(exe)
