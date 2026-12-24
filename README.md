# CLUTCH-HashLab

## English

A tool that calculates a digital fingerprint (hash) for one or more files. Compare it with a trusted fingerprint to check whether a file has changed.

## Français

Un outil qui calcule une empreinte numérique (hash) pour un ou plusieurs fichiers. Compare-la à une empreinte de confiance pour vérifier si un fichier a changé.

## Usage

```sh
python main.py example.bin
python main.py example.bin --algorithm sha512
python main.py example.bin --verify EXPECTED_SHA256_HEX
python main.py first.bin second.bin --algorithm sha512 --format json
```

Files are read in 1 MiB chunks. Supported algorithms are SHA-256, SHA-384 and
SHA-512. Set `--verify` to an ASCII hexadecimal digest of the selected
algorithm (64, 96 or 128 digits, respectively). Uppercase digits and
surrounding whitespace are accepted. Invalid digests are rejected before the
input file is opened.

Pass one or more files to calculate digests in input order. The text format
prints only the digest for a single file and includes a quoted path on each
line for multiple files. Use JSON for processing results programmatically.
An I/O error prevents a partial report. Verification takes one file and
includes a Boolean result in JSON mode.

Exit status 0 indicates success, 1 indicates an I/O error, and 2 indicates a
mismatch or invalid CLI arguments. Obtain expected digests from a trusted
source. A digest alone does not establish authenticity.

## Tests

```sh
python -m unittest discover -v
```

## Status

Development prototype. Not a password cracking tool. No external service or network access required.

— **CLUTCH0x**
