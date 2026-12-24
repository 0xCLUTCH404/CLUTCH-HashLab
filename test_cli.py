import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("main.py")


class VerifyTests(unittest.TestCase):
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
            for algorithm in ("sha256", "sha384", "sha512"):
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

    def test_reports_distinct_mismatch_and_input_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample"
            missing = self.run_cli(str(sample), "--verify", "0" * 64)
            self.assertEqual(missing.returncode, 1)
            sample.write_bytes(b"test data")
            mismatch = self.run_cli(str(sample), "--verify", "0" * 64)
            self.assertEqual(mismatch.returncode, 2)
            self.assertIn("Digest mismatch", mismatch.stderr)
