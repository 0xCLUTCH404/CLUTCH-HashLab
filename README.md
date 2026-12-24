# CLUTCH-HashLab

Local file integrity verification using Python 3 and the standard library.

## Usage

```sh
python main.py example.bin
python main.py example.bin --algorithm sha512
python main.py example.bin --verify EXPECTED_SHA256_HEX
```

Files are read in 1 MiB chunks. Supported algorithms are SHA-256, SHA-384 and
SHA-512. Set `--verify` to an ASCII hexadecimal digest of the selected
algorithm (64, 96 or 128 digits, respectively). Uppercase digits and
surrounding whitespace are accepted. Invalid digests are rejected before the
input file is opened.

Exit status 0 indicates success, 1 indicates an I/O error, and 2 indicates a
mismatch or invalid CLI arguments. Obtain expected digests from a trusted
source. A digest alone does not establish authenticity.

## Tests

```sh
python -m unittest discover -v
```

## Status

Development prototype. Not a password cracking tool. No external service or network access required.
