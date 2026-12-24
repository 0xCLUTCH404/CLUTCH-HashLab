"""Calculate file digests without loading entire files into memory."""
import argparse
import hashlib
import hmac
import json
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
    parser.add_argument("files", metavar="file", nargs="+", type=Path)
    parser.add_argument("--algorithm", choices=["sha256", "sha384", "sha512"], default="sha256")
    parser.add_argument('--verify', help='Expected hexadecimal digest')
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args()
    expected: str | None = None
    if args.verify is not None:
        if len(args.files) != 1:
            parser.error("--verify requires exactly one input file")
        expected = args.verify.strip().lower()
        width = 2 * hashlib.new(args.algorithm).digest_size
        if len(expected) != width or re.fullmatch(r"[0-9a-f]+", expected) is None:
            parser.error(f"--verify requires exactly {width} hexadecimal digits for {args.algorithm}")
    try:
        results = [(path, file_digest(path, args.algorithm)) for path in args.files]
    except OSError as exc:
        parser.exit(1, f"Error: {exc}\n")

    matched = expected is None or hmac.compare_digest(results[0][1], expected)
    if args.format == "json":
        report: dict = {
            "algorithm": args.algorithm,
            "files": [{"path": str(path), "digest": actual} for path, actual in results],
        }
        if expected is not None:
            report["verified"] = matched
        print(json.dumps(report, indent=2))
    elif len(results) == 1:
        print(results[0][1])
    else:
        for path, actual in results:
            print(f"{actual}  {json.dumps(str(path), ensure_ascii=False)}")

    if not matched:
        parser.exit(2, "Digest mismatch\n")

if __name__ == "__main__":
    main()
