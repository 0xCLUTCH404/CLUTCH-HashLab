import hashlib
import tempfile
import unittest
from pathlib import Path
from main import file_digest

class HashTests(unittest.TestCase):
    def test_streaming(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample"
            for data in (b"", b"abc", b"x" * 1100000):
                path.write_bytes(data)
                for algorithm in ("sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512"):
                    self.assertEqual(file_digest(path, algorithm), hashlib.new(algorithm, data).hexdigest())

if __name__ == "__main__":
    unittest.main()
