"""Calculate file digests without loading entire files into memory."""
import argparse
import hashlib
import hmac
import re
from pathlib import Path

def digest(data):
    return hashlib.sha256(data).hexdigest()

def file_digest(path, algorithm="sha256"):
    h = hashlib.new(algorithm)
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--algorithm", choices=["sha256", "sha384", "sha512"], default="sha256")
    parser.add_argument('--verify', help='Expected hexadecimal digest')
    args = parser.parse_args()
    expected: str | None = None
    if args.verify is not None:
        expected = args.verify.strip().lower()
        width = 2 * hashlib.new(args.algorithm).digest_size
        if len(expected) != width or re.fullmatch(r"[0-9a-f]+", expected) is None:
            parser.error(f"--verify requires exactly {width} hexadecimal digits for {args.algorithm}")
    try:
        actual = file_digest(args.file, args.algorithm)
        print(actual)
        if expected is not None and not hmac.compare_digest(actual, expected):
            parser.exit(2, 'Digest mismatch\n')
    except OSError as exc:
        parser.exit(1, f"Error: {exc}\n")

if __name__ == "__main__":
    main()
