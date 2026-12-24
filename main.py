"""Calculate file digests without loading entire files into memory."""
import argparse
import hashlib
from pathlib import Path

def digest(data):
    return hashlib.sha256(data).hexdigest()

def file_digest(path, algorithm="sha256"):
    h = hashlib.new(algorithm)
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--algorithm", choices=["sha256", "sha384", "sha512"], default="sha256")
    parser.add_argument('--verify', help='Expected hexadecimal digest')
    args = parser.parse_args()
    try:
        actual = file_digest(args.file, args.algorithm)
        print(actual)
        if args.verify is not None:
            import hmac
            if not hmac.compare_digest(actual, args.verify.strip().lower()):
                parser.exit(2, 'Digest mismatch\n')
    except OSError as exc:
        parser.exit(1, f"Error: {exc}\n")

if __name__ == "__main__":
    main()
