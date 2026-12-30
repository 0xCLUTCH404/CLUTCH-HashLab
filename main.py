"""Calculate file digests without loading entire files into memory."""
import argparse
import hashlib
import hmac
import json
import os
import re
import sys
from pathlib import Path
from typing import BinaryIO

def digest(data):
    return hashlib.sha256(data).hexdigest()

def stream_digest(stream: BinaryIO, algorithm: str) -> str:
    h = hashlib.new(algorithm)
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        h.update(chunk)
    return h.hexdigest()


def file_digest(path: str | Path, algorithm: str = "sha256") -> str:
    with Path(path).open("rb") as stream:
        return stream_digest(stream, algorithm)

def checksum_line(path: str, actual: str) -> bytes:
    """Format a binary-mode GNU coreutils checksum record."""
    filename = os.fsencode(path)
    escaped = any(char in filename for char in (b"\\", b"\n", b"\r"))
    if escaped:
        filename = filename.replace(b"\\", b"\\\\").replace(b"\n", b"\\n").replace(b"\r", b"\\r")
    return (b"\\" if escaped else b"") + actual.encode("ascii") + b" *" + filename + b"\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", metavar="file", nargs="*", type=Path)
    parser.add_argument("--stdin", action="store_true", help="Read one binary stream from standard input")
    parser.add_argument("--algorithm", choices=["sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512"], default="sha256")
    verification = parser.add_mutually_exclusive_group()
    verification.add_argument("--verify", help="Expected hexadecimal digest")
    verification.add_argument("--verify-file", type=Path, help="File containing only the expected hexadecimal digest")
    parser.add_argument("--format", choices=("text", "json", "checksum"), default="text")
    parser.add_argument("--quiet", action="store_true", help="Suppress digest output in text verification mode")
    args = parser.parse_intermixed_args()
    if args.quiet and (args.format != "text" or (args.verify is None and args.verify_file is None)):
        parser.error("--quiet requires text output and --verify or --verify-file")
    if args.stdin and args.files:
        parser.error("--stdin cannot be combined with file arguments")
    if not args.stdin and not args.files:
        parser.error("provide at least one file or use --stdin")
    expected: str | None = None
    if args.verify is not None or args.verify_file is not None:
        if not args.stdin and len(args.files) != 1:
            parser.error("--verify requires exactly one input file")
        expected = args.verify
        if args.verify_file is not None:
            try:
                with args.verify_file.open(encoding="utf-8-sig") as checksum:
                    expected = checksum.read(4097)
            except OSError as exc:
                parser.exit(1, f"Could not read checksum file: {exc}\n")
            except UnicodeError:
                parser.error("--verify-file must contain a UTF-8 hexadecimal digest")
            if len(expected) > 4096:
                parser.error("--verify-file must contain a single hexadecimal digest")
        expected = expected.strip().lower()
        width = 2 * hashlib.new(args.algorithm).digest_size
        if len(expected) != width or re.fullmatch(r"[0-9a-f]+", expected) is None:
            parser.error(f"--verify requires exactly {width} hexadecimal digits for {args.algorithm}")
    try:
        if args.stdin:
            results = [("-", stream_digest(sys.stdin.buffer, args.algorithm))]
        else:
            results = [(str(path), file_digest(path, args.algorithm)) for path in args.files]
    except OSError as exc:
        parser.exit(1, f"Error: {exc}\n")

    matched = expected is None or hmac.compare_digest(results[0][1], expected)
    if args.format == "json":
        report: dict = {
            "algorithm": args.algorithm,
            "files": [{"path": path, "digest": actual} for path, actual in results],
        }
        if expected is not None:
            report["verified"] = matched
        print(json.dumps(report, indent=2))
    elif args.format == "checksum":
        for path, actual in results:
            if path == "-" and not args.stdin:
                path = "./-"
            sys.stdout.buffer.write(checksum_line(path, actual))
    elif not args.quiet:
        if len(results) == 1:
            print(results[0][1])
        else:
            for path, actual in results:
                print(f"{actual}  {json.dumps(str(path))}")

    if not matched:
        parser.exit(2, "Digest mismatch\n")

if __name__ == "__main__":
    main()
