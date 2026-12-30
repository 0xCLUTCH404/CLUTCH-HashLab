import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("main.py")


class VerifyTests(unittest.TestCase):
    def test_hashes_and_verifies_a_binary_stream(self) -> None:
        payload = b"\x00\xff\r\n" * 300_000
        expected = hashlib.sha384(payload).hexdigest()
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--stdin", "--algorithm", "sha384",
             "--verify", expected, "--format", "json"],
            input=payload, capture_output=True, check=False, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "algorithm": "sha384",
            "files": [{"path": "-", "digest": expected}],
            "verified": True,
        })

    def test_rejects_mixing_stdin_and_a_file(self) -> None:
        result = self.run_cli("--stdin", "unused.bin")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("cannot be combined", result.stderr)

    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_accepts_uppercase_digests_for_all_algorithms(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample"
            sample.write_bytes(b"test data")
            for algorithm in ("sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512"):
                with self.subTest(algorithm=algorithm):
                    digest = hashlib.new(algorithm, b"test data").hexdigest()
                    result = self.run_cli(
                        str(sample), "--algorithm", algorithm, "--verify", f" {digest.upper()} "
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), digest)

    def test_rejects_malformed_digests_before_reading_input(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            absent = Path(directory) / "missing"
            for expected in ("abc", "g" * 64, "é" * 64, "a" * 128):
                with self.subTest(expected=expected):
                    result = self.run_cli(str(absent), "--verify", expected)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("requires exactly 64 hexadecimal digits", result.stderr)

    def test_verify_file_accepts_plain_hex_and_rejects_bad_input(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample"
            checksum = Path(directory) / "sample.sha256"
            sample.write_bytes(b"fixture")
            expected = hashlib.sha256(b"fixture").hexdigest()
            checksum.write_text(expected.upper() + "\n", encoding="utf-8-sig")
            verified = self.run_cli(str(sample), "--verify-file", str(checksum), "--format", "json")
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertTrue(json.loads(verified.stdout)["verified"])
            self.assertEqual(self.run_cli(str(sample), "--verify", expected,
                                          "--verify-file", str(checksum)).returncode, 2)
            checksum.write_text(expected + "  sample\n", encoding="utf-8")
            self.assertEqual(self.run_cli(str(sample), "--verify-file", str(checksum)).returncode, 2)
            checksum.unlink()
            self.assertEqual(self.run_cli(str(sample), "--verify-file", str(checksum)).returncode, 1)

    def test_reports_distinct_mismatch_and_input_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample"
            missing = self.run_cli(str(sample), "--verify", "0" * 64)
            self.assertEqual(missing.returncode, 1)
            sample.write_bytes(b"test data")
            mismatch = self.run_cli(str(sample), "--verify", "0" * 64)
            self.assertEqual(mismatch.returncode, 2)
            self.assertIn("Digest mismatch", mismatch.stderr)

    def test_batch_json_preserves_order_and_handles_paths_with_spaces(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first file"
            second = Path(directory) / "second"
            first.write_bytes(b"first")
            second.write_bytes(b"second")
            result = self.run_cli(str(second), str(first), "--algorithm", "sha512", "--format", "json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {
                "algorithm": "sha512",
                "files": [
                    {"path": str(second), "digest": hashlib.sha512(b"second").hexdigest()},
                    {"path": str(first), "digest": hashlib.sha512(b"first").hexdigest()},
                ],
            })

    def test_batch_failures_do_not_emit_partial_reports(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first"
            first.write_bytes(b"data")
            missing = Path(directory) / "missing"
            result = self.run_cli(str(first), str(missing), "--format", "json")
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            result = self.run_cli(str(first), str(missing), "--verify", "0" * 64)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")

    def test_batch_text_round_trips_unicode_paths_on_ascii_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / "plain", Path(directory) / "caf\u00e9"]
            for path in paths:
                path.write_bytes(b"fixture")
            with patch.dict(os.environ, {"PYTHONIOENCODING": "ascii"}):
                result = self.run_cli(*(str(path) for path in paths))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stdout.isascii())
            rows = [line.split("  ", 1) for line in result.stdout.splitlines()]
            self.assertEqual([json.loads(encoded_path) for _, encoded_path in rows], list(map(str, paths)))

    def test_single_file_json_reports_verification_status(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample"
            sample.write_bytes(b"data")
            for expected, status in ((hashlib.sha256(b"data").hexdigest(), 0), ("0" * 64, 2)):
                with self.subTest(status=status):
                    result = self.run_cli(str(sample), "--verify", expected, "--format", "json")
                    self.assertEqual(result.returncode, status)
                    self.assertEqual(json.loads(result.stdout)["verified"], status == 0)

    def test_quiet_verification_reports_only_errors(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample"
            sample.write_bytes(b"fixture")
            expected = hashlib.sha256(b"fixture").hexdigest()
            for digest, code, error in ((expected, 0, ""), ("0" * 64, 2, "Digest mismatch")):
                result = self.run_cli(str(sample), "--verify", digest, "--quiet")
                self.assertEqual(result.returncode, code)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr.strip(), error)
            self.assertEqual(self.run_cli(str(sample), "--quiet").returncode, 2)

    def test_accepts_options_between_input_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first"
            second = Path(directory) / "second"
            first.write_bytes(b"first")
            second.write_bytes(b"second")
            result = self.run_cli(str(first), "--format", "json", str(second))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual([entry["path"] for entry in json.loads(result.stdout)["files"]],
                             [str(first), str(second)])

    def test_checksum_output_includes_binary_marker_and_path(self):
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample file"
            sample.write_bytes(b"fixture")
            expected = hashlib.sha256(b"fixture").hexdigest()
            result = self.run_cli(str(sample), "--format", "checksum")
            self.assertEqual(result.returncode, 0, result.stderr)
            # POSIX filenames without reserved characters need no escaping.
            if os.name == "posix":
                self.assertEqual(result.stdout, f"{expected} *{sample}\n")
            else:
                self.assertIn(f"{expected} *", result.stdout)

    def test_checksum_output_for_binary_standard_input(self):
        payload = b"\x00\xff"
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--stdin", "--format", "checksum"],
            input=payload, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, hashlib.sha256(payload).hexdigest().encode() + b" *-\n")
