import json
import sys
import tempfile
import unittest
from pathlib import Path

import desktop


class DesktopTests(unittest.TestCase):
    def test_engine_roundtrip(self):
        values = {field[0]: field[3] for field in desktop.FIELDS}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            p = root / "file space.bin"
            p.write_bytes(b"abc")
            values["file"] = str(p)
            values["verify"] = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            code, out, err = desktop.execute(desktop.arguments(values))
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(out)["verified"])
            values["verify"] = "0" * 64
            code, out, err = desktop.execute(desktop.arguments(values))
            self.assertEqual(code, 2)
            self.assertFalse(json.loads(out)["verified"])

    def test_checksum_file_roundtrip(self):
        values = {field[0]: field[3] for field in desktop.FIELDS}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "file space.bin"
            checksum = root / "trusted checksum.sha256"
            sample.write_bytes(b"abc")
            checksum.write_text(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n",
                encoding="utf-8-sig",
            )
            values["file"] = str(sample)
            values["verify-file"] = str(checksum)
            args = desktop.arguments(values)
            self.assertIn("--verify-file=" + str(checksum), args)
            code, out, err = desktop.execute(args)
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(out)["verified"])
            checksum.write_text("0" * 64, encoding="utf-8")
            code, out, _ = desktop.execute(args)
            self.assertEqual(code, 2)
            self.assertFalse(json.loads(out)["verified"])
            values["verify"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "not both"):
                desktop.arguments(values)
            values["verify"] = ""
            checksum.unlink()
            with self.assertRaisesRegex(ValueError, "does not exist"):
                desktop.arguments(values)

    def test_restores_argv_on_invalid_input(self):
        before = sys.argv
        code, _, diagnostic = desktop.execute(["--definitely-invalid-flag"])
        self.assertNotEqual(code, 0)
        self.assertTrue(diagnostic)
        self.assertIs(sys.argv, before)


if __name__ == "__main__":
    unittest.main()
