#!/usr/bin/env python3
"""Root-free tests for the operating-system recovery lab helpers."""

import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile

MODULE_PATH = Path(__file__).with_name("realfs_bakeoff.py")
SPEC = importlib.util.spec_from_file_location("realfs_bakeoff", MODULE_PATH)
lab = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lab)


class CorpusTests(unittest.TestCase):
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

    def test_tsk_uses_its_short_version_flag(self):
        completed = mock.Mock()
        completed.stdout = b"TSK 4.14.0"
        with mock.patch.object(lab.subprocess, "run", return_value=completed) as runner:
            self.assertEqual(lab.tool_version("tsk_recover"), "TSK 4.14.0")
        self.assertEqual(runner.call_args.args[0], ["tsk_recover", "-V"])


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
                "options,paranoid,keep_corrupted_file_no,fileopt,everything,enable,search",
            ])

    def test_external_tool_error_keeps_stderr(self):
        with tempfile.TemporaryDirectory() as directory:
            completed = mock.Mock(returncode=1, stdout=b"", stderr=b"bad option")
            with mock.patch.object(lab.subprocess, "run", return_value=completed):
                result = lab.run_tool("photorec", Path("relift"), Path("case.img"), [],
                                      Path(directory) / "work", "ntfs")
            self.assertFalse(result["success"])
            self.assertIn("bad option", result["error"])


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
