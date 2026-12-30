# CLUTCH-HashLab

## Windows desktop

Download and extract the repository, then double-click `Launch-Windows.cmd` (Python 3.10+ with Tk and the Windows Python launcher required), or run `python desktop.py`. The red, white and black interface uses the same CLI engine, runs analysis in a worker thread and supports copying and exporting reports. The terminal commands below remain available.

To build locally, run `Build-Windows.cmd` (installs PyInstaller 6.14.2 and creates `dist/CLUTCH-HashLab.exe`). The [Windows Actions workflow](https://github.com/0xCLUTCH404/CLUTCH-HashLab/actions/workflows/desktop-windows.yml) is intended to build a downloadable executable artifact; check its status before downloading. Review reports before sharing.

### 🇬🇧 English · Did the downloaded file change?

Calculate its SHA-256 fingerprint and compare it with the one published by a source you trust. A mismatch tells you the bytes differ. You can also calculate fingerprints for several files in one run.

### 🇫🇷 French · Le fichier est-il intact ?

**Fichier téléchargé → empreinte calculée → comparaison avec l’empreinte de référence.**

L’empreinte de référence doit venir d’une source de confiance. HashLab effectue le calcul en local, même sur de gros fichiers, qu’il lit par blocs.

## Usage

```sh
python main.py example.bin
python main.py example.bin --algorithm sha512
python main.py example.bin --algorithm sha3_256
python main.py example.bin --verify EXPECTED_SHA256_HEX
python main.py first.bin second.bin --algorithm sha512 --format json
python main.py --stdin < example.bin
python main.py file1.bin file2.bin --format checksum > SHA256SUMS
sha256sum -c SHA256SUMS
```

Files are read in 1 MiB chunks. Supported algorithms are SHA-256, SHA-384, SHA-512 and their SHA-3
counterparts (`sha3_256`, `sha3_384`, `sha3_512`). Set `--verify` to an
ASCII hexadecimal digest of the selected algorithm (64, 96 or 128 digits
for 256-, 384- or 512-bit digests, respectively). Uppercase digits and
surrounding whitespace are accepted. Invalid digests are rejected before the
input file is opened.

Pass one or more files to calculate digests in input order. The text format
prints only the digest for a single file and includes a quoted path on each
line for multiple files, escaping non-ASCII path characters for portability.
Use JSON for processing results programmatically. For GNU coreutils
interoperability, `--format checksum` writes binary-mode checksum records,
including escaped filenames, suitable for `sha256sum -c` (or the matching
SHA-384/SHA-512 utility). Run verification from the same directory for
relative paths. Only verify manifests from trusted sources.
An I/O error prevents a partial report. Verification takes one file and
includes a Boolean result in JSON mode.

Use `--stdin` instead of file arguments to hash one binary stream, for example
in a pipeline. Digest verification works with streams too. In JSON, the stream
is represented by the path `-`.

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

Use `--verify-file checksum.txt` to read one expected hexadecimal digest
from a UTF-8 text file. Provide the digest alone, without a filename.

Add `--quiet` to text-mode verification to suppress digest output. Exit
status and errors still indicate whether verification succeeded.

## Documentation and contributing

- [Architecture](ARCHITECTURE.md) · [Technical guide](docs/technical-guide.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
- [CI runs](https://github.com/0xCLUTCH404/CLUTCH-HashLab/actions)


## Windows Desktop Preview

![CLUTCH-HashLab Windows interface](docs/screenshots/CLUTCH-HashLab.webp)

*Preview with CLUTCH logo added to the original screenshot; updated runtime capture pending.*
