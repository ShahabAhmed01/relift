#!/usr/bin/env python3
"""Root-free tests for the operating-system recovery lab helpers."""

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
import zipfile

MODULE_PATH = Path(__file__).with_name("realfs_bakeoff.py")
SPEC = importlib.util.spec_from_file_location("realfs_bakeoff", MODULE_PATH)
lab = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lab)


class CorpusTests(unittest.TestCase):
    def setUp(self):
        lab.tool_version.cache_clear()

    def test_corpus_hashes_and_containers_are_independent(self):
        with tempfile.TemporaryDirectory() as directory:
            records = lab.make_corpus(Path(directory), False, 42)
            self.assertGreater(len(records), 8)
            self.assertEqual(sum(1 for record in records if not record["deleted"]), 1)
            for record in records:
                payload = (Path(directory) / record["path"]).read_bytes()
                self.assertEqual(len(payload), record["size"])
                self.assertEqual(hashlib.sha256(payload).hexdigest(), record["sha256"])
            with zipfile.ZipFile(Path(directory) / "archives/package.zip") as archive:
                self.assertIsNone(archive.testzip())
            self.assertTrue((Path(directory) / "media/pixel.png").read_bytes().startswith(b"\x89PNG"))
            self.assertTrue((Path(directory) / "documents/report.pdf").read_bytes().startswith(b"%PDF-"))

    def test_populate_mount_reads_the_same_case_specific_originals(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            originals = root / "case-originals"
            records = lab.make_corpus(originals, False, 42)
            mount = root / "mount"
            mount.mkdir()
            # Avoid requiring the Unix sync command in this root-free test.
            with mock.patch.object(lab, "run", return_value=None):
                lab.populate_mount(mount, records, originals, False)
            for record in records:
                expected = (originals / record["path"]).read_bytes()
                self.assertEqual((mount / record["path"]).read_bytes(), expected)

    def test_exfat_cluster_size_is_bytes_not_sectors(self):
        with mock.patch.object(lab, "run", return_value=None) as runner:
            lab.mkfs("exfat", Path("case.img"))
        command = runner.call_args.args[0]
        self.assertEqual(command[command.index("-c") + 1], "4096")

    def test_format_command_is_reproducible_without_a_runner_path(self):
        self.assertEqual(
            lab.mkfs_command("fat32", "$IMAGE"),
            ["mkfs.fat", "-F", "32", "-S", "512", "-s", "4", "$IMAGE"],
        )
        commands = lab.case_format_commands("ntfs", "quick-format")
        self.assertEqual(len(commands), 2)
        self.assertTrue(all(command[-1] == "$IMAGE" for command in commands))
        self.assertEqual(len(lab.case_format_commands("ntfs", "simple-delete")), 1)
        with self.assertRaisesRegex(ValueError, "unsupported filesystem"):
            lab.mkfs_command("unknown", "$IMAGE")

    def test_tsk_uses_its_short_version_flag(self):
        completed = mock.Mock(returncode=0)
        completed.stdout = b"TSK 4.14.0"
        with mock.patch.object(lab.subprocess, "run", return_value=completed) as runner:
            self.assertEqual(lab.tool_version("tsk_recover"), "TSK 4.14.0")
        self.assertEqual(runner.call_args.args[0], ["tsk_recover", "-V"])

    def test_ext4_formatter_uses_its_short_version_flag(self):
        completed = mock.Mock()
        completed.returncode = 0
        completed.stdout = b"mke2fs 1.47.2"
        with mock.patch.object(lab.subprocess, "run", return_value=completed) as runner:
            self.assertEqual(lab.tool_version("mkfs.ext4"), "mke2fs 1.47.2")
        self.assertEqual(runner.call_args.args[0], ["mkfs.ext4", "-V"])

    def test_failed_version_command_is_not_reported_as_a_version(self):
        completed = mock.Mock(returncode=2, stdout=b"unknown option")
        with mock.patch.object(lab.subprocess, "run", return_value=completed):
            self.assertEqual(
                lab.tool_version("mkfs.fat"),
                "unavailable (version command exited 2): unknown option",
            )

    def test_dosfstools_version_is_extracted_from_nonzero_version_output(self):
        completed = mock.Mock(
            returncode=1,
            stdout=b"mkfs.fat: unrecognized option '--version'\nmkfs.fat 4.2 (2021-01-31)",
        )
        with mock.patch.object(lab.subprocess, "run", return_value=completed):
            self.assertEqual(lab.tool_version("mkfs.fat"), "mkfs.fat 4.2 (2021-01-31)")

    def test_exfatprogs_version_is_extracted_from_nonzero_version_output(self):
        completed = mock.Mock(returncode=1, stdout=b"exfatprogs version : 1.3.2\n")
        with mock.patch.object(lab.subprocess, "run", return_value=completed):
            self.assertEqual(lab.tool_version("mkfs.exfat"), "exfatprogs version : 1.3.2")


class FragmentationAndToolTests(unittest.TestCase):
    def test_fragmentation_verification_rejects_contiguous_and_accepts_gap(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "originals/media").mkdir(parents=True)
            data = bytes(range(256)) * 32
            (root / "originals/media/fragmented.png").write_bytes(data)
            contiguous = root / "contiguous.img"
            contiguous.write_bytes(data)
            with self.assertRaisesRegex(RuntimeError, "contiguous payload"):
                lab.verify_fragmentation(contiguous, root / "originals")
            split = root / "split.img"
            split.write_bytes(data[:4096] + bytes(4096) + data[4096:])
            self.assertEqual(lab.verify_fragmentation(split, root / "originals"), 2)

    def test_tsk_receives_the_known_filesystem_type(self):
        with tempfile.TemporaryDirectory() as directory:
            completed = mock.Mock(returncode=0, stdout=b"", stderr=b"")
            with mock.patch.object(lab.subprocess, "run", return_value=completed) as runner:
                result = lab.run_tool("tsk", Path("relift"), Path("case.img"), [],
                                      Path(directory) / "work", "fat32")
            self.assertTrue(result["success"])
            command = runner.call_args.args[0]
            self.assertEqual(command[:3], ["tsk_recover", "-f", "fat32"])

    def test_photorec_uses_one_canonical_scripted_command_sequence(self):
        with tempfile.TemporaryDirectory() as directory:
            completed = mock.Mock(returncode=0, stdout=b"", stderr=b"")
            with mock.patch.object(lab.subprocess, "run", return_value=completed) as runner:
                result = lab.run_tool("photorec", Path("relift"), Path("case.img"), [],
                                      Path(directory) / "work", "ntfs")
            self.assertTrue(result["success"])
            command = runner.call_args.args[0]
            self.assertEqual(command[:6], [
                "photorec", "/log", "/d", str(Path(directory) / "work/recovered"),
                "/cmd", "case.img",
            ])
            self.assertEqual(command[6:], [
                "partition_none,options,paranoid,keep_corrupted_file_no,fileopt,everything,enable,search",
            ])
            self.assertEqual(
                runner.call_args.kwargs["timeout"], lab.PHOTOREC_TIMEOUT_SECONDS
            )

    def test_external_tool_error_keeps_stderr(self):
        with tempfile.TemporaryDirectory() as directory:
            completed = mock.Mock(returncode=1, stdout=b"", stderr=b"bad option")
            with mock.patch.object(lab.subprocess, "run", return_value=completed):
                result = lab.run_tool("photorec", Path("relift"), Path("case.img"), [],
                                      Path(directory) / "work", "ntfs")
            self.assertFalse(result["success"])
            self.assertIn("bad option", result["error"])

    def test_photorec_timeout_preserves_partial_output(self):
        expired = subprocess.TimeoutExpired(
            cmd=["photorec"], timeout=lab.PHOTOREC_TIMEOUT_SECONDS,
            output=b"partial stdout", stderr=b"interactive prompt",
        )
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(lab.subprocess, "run", side_effect=expired):
                result = lab.run_tool("photorec", Path("relift"), Path("case.img"), [],
                                      Path(directory) / "work", "exfat")
            self.assertFalse(result["success"])
            self.assertIn("timed out after 120 seconds", result["error"])
            self.assertIn("interactive prompt", result["error"])
            self.assertEqual(result["stdout_tail"], "partial stdout")
            self.assertEqual(result["stderr_tail"], "interactive prompt")

    def test_photorec_engine_log_is_preserved(self):
        completed = mock.Mock(returncode=0, stdout=b"", stderr=b"")

        def write_engine_log(command, **kwargs):
            Path(kwargs["cwd"], "photorec.log").write_bytes(b"scan diagnostics")
            return completed

        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(lab.subprocess, "run", side_effect=write_engine_log):
                result = lab.run_tool("photorec", Path("relift"), Path("case.img"), [],
                                      Path(directory) / "work", "exfat")
            self.assertTrue(result["success"])
            self.assertEqual(result["engine_log_tail"], "scan diagnostics")

    def test_photorec_numeric_output_siblings_are_scored(self):
        completed = mock.Mock(returncode=0, stdout=b"", stderr=b"")
        expected = b"known recovered payload"
        records = [{
            "path": "deleted/a.bin", "sha256": hashlib.sha256(expected).hexdigest(),
            "size": len(expected), "deleted": True,
        }]

        def create_outputs(command, **kwargs):
            base = Path(command[3])
            first = base.with_name(base.name + ".1")
            second = base.with_name(base.name + ".2")
            unrelated = base.with_name(base.name + "-old")
            first.mkdir()
            second.mkdir()
            unrelated.mkdir()
            (first / "a.bin").write_bytes(expected)
            (second / "noise.bin").write_bytes(b"noise")
            (unrelated / "ignored.bin").write_bytes(b"ignored")
            return completed

        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(lab.subprocess, "run", side_effect=create_outputs):
                result = lab.run_tool("photorec", Path("relift"), Path("case.img"), records,
                                      Path(directory) / "work", "exfat")
            self.assertTrue(result["success"])
            self.assertEqual(result["byte_exact"], 1)
            self.assertEqual(result["unexpected_outputs"], 1)
            self.assertEqual(result["matches"][0]["output"], "recovered.1/a.bin")

    def test_partial_report_is_atomic_and_explicitly_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence/report.json"
            cases = [{"case": "completed-case", "tools": []}]
            with mock.patch.object(lab, "tool_version", return_value="test-version"), \
                 mock.patch.dict(lab.os.environ, {
                     "LAB_CODE_REVISION": "abc123",
                     "LAB_RUN_ID": "42",
                     "LAB_RUN_ATTEMPT": "2",
                 }):
                lab.write_report(
                    path, cases, Path("relift"), ["photorec"],
                    selection={"filesystems": ["ext4"], "scenarios": ["simple-delete"],
                               "tools": ["photorec"]},
                )
            document = json.loads(path.read_text(encoding="utf-8"))
            self.assertFalse(document["matrix_complete"])
            self.assertEqual(document["schema"], "relift-realfs-v3")
            self.assertEqual(document["case_count"], 1)
            self.assertEqual(document["selection"]["filesystems"], ["ext4"])
            self.assertEqual(document["selection"]["scenarios"], ["simple-delete"])
            self.assertEqual(document["selection"]["tools"], ["photorec"])
            self.assertEqual(document["code_revision"], "abc123")
            self.assertEqual(document["workflow_run_id"], "42")
            self.assertEqual(document["workflow_run_attempt"], "2")
            self.assertEqual(document["cases"], cases)
            self.assertEqual(document["tool_versions"]["photorec"], "test-version")
            self.assertEqual(document["tool_versions"]["mkfs.exfat"], "test-version")
            self.assertFalse(path.with_name(path.name + ".tmp").exists())


class ScoreTests(unittest.TestCase):
    def setUp(self):
        self.records = [
            {"path": "deleted/a.bin", "sha256": "a" * 64, "deleted": True},
            {"path": "deleted/b.bin", "sha256": "b" * 64, "deleted": True},
            {"path": "live/keep.bin", "sha256": "c" * 64, "deleted": False},
        ]

    def test_exact_duplicate_live_unexpected_and_missing_are_separate(self):
        outputs = [
            {"path": "carved/one.bin", "sha256": "a" * 64},
            {"path": "carved/duplicate.bin", "sha256": "a" * 64},
            {"path": "live/keep.bin", "sha256": "c" * 64},
            {"path": "unexpected.bin", "sha256": "d" * 64},
        ]
        result = lab.score_recovery(self.records, outputs)
        self.assertEqual(result["byte_exact"], 1)
        self.assertEqual(result["missing"], ["deleted/b.bin"])
        self.assertEqual(result["duplicate_outputs"], 1)
        self.assertEqual(result["known_live_outputs"], 1)
        self.assertEqual(result["unexpected_outputs"], 1)
        self.assertEqual(result["byte_exact_recall"], 0.5)
        self.assertEqual(result["ground_truth_output_precision"], 1 / 3)

    def test_original_path_is_not_required_for_exact_content(self):
        outputs = [{"path": "recup_dir.1/f0001.bin", "sha256": "a" * 64},
                   {"path": "deleted/b.bin", "sha256": "b" * 64}]
        result = lab.score_recovery(self.records, outputs)
        self.assertEqual(result["byte_exact"], 2)
        self.assertEqual(result["path_preserved"], 1)
        self.assertEqual(result["byte_exact_recall"], 1.0)

    def test_empty_expected_set_has_null_rate_not_division_error(self):
        result = lab.score_recovery([self.records[2]], [])
        self.assertIsNone(result["byte_exact_recall"])


if __name__ == "__main__":
    unittest.main()
