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

    def test_restores_argv_on_invalid_input(self):
        before = sys.argv
        code, _, diagnostic = desktop.execute(["--definitely-invalid-flag"])
        self.assertNotEqual(code, 0)
        self.assertTrue(diagnostic)
        self.assertIs(sys.argv, before)


if __name__ == "__main__":
    unittest.main()
