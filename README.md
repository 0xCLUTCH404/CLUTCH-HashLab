# CLUTCH-HashLab

## Current release — 1 January 2027 · Reference catalog preview

**Windows x64 (desktop and laptop):** [Download CLUTCH-HashLab.exe](https://github.com/0xCLUTCH404/CLUTCH-HashLab/releases/download/desktop-preview-2027-01-01-seclists/CLUTCH-HashLab.exe) · [SHA256SUMS.txt](https://github.com/0xCLUTCH404/CLUTCH-HashLab/releases/download/desktop-preview-2027-01-01-seclists/SHA256SUMS.txt) · [Release details](https://github.com/0xCLUTCH404/CLUTCH-HashLab/releases/tag/desktop-preview-2027-01-01-seclists). Verify the checksum before running. The portable executable is unsigned; source files are for developers.

## CLUTCH Studio — development preview

**Forensic integrity workspace.** Build SHA-2/SHA-3 directory manifests with relative paths, compare later snapshots and show matching/added/missing/modified files.

Choose examples/evidence in Build integrity manifest, export JSON outside that folder, then use the exported file as the baseline for Verify baseline. Alter only a disposable copy.

See [Studio operator guide](docs/STUDIO.md) for workflow, limitations and verification. This is an experimental local workspace, not a production security product.
For development, launch the current Studio workspace with `python src/desktop.py`. The command-line interface remains supported.

## Windows desktop

For development from source, download and extract the repository, then double-click `scripts/Launch-Windows.cmd` (Python 3.10+ with Tk and the Windows Python launcher required), or run `python src/desktop.py`. The red, white and black interface uses the same CLI engine, runs analysis in a worker thread and supports copying and exporting reports. The terminal commands below remain available.

To build locally, run `scripts/Build-Windows.cmd` (installs PyInstaller 6.14.2 and creates `dist/CLUTCH-HashLab.exe`). The Windows Actions workflow builds and validates developer artifacts. Use the published executable above for normal installation. Review reports before sharing.

### 🇬🇧 English · Did the downloaded file change?

Calculate its SHA-256 fingerprint and compare it with the one published by a source you trust. A mismatch tells you the bytes differ. You can also calculate fingerprints for several files in one run.

### 🇫🇷 French · Le fichier est-il intact ?

**Fichier téléchargé → empreinte calculée → comparaison avec l’empreinte de référence.**

L’empreinte de référence doit venir d’une source de confiance. HashLab effectue le calcul en local, même sur de gros fichiers, qu’il lit par blocs.

## Usage

```sh
python src/main.py example.bin
python src/main.py example.bin --algorithm sha512
python src/main.py example.bin --algorithm sha3_256
python src/main.py example.bin --verify EXPECTED_SHA256_HEX
python src/main.py first.bin second.bin --algorithm sha512 --format json
python src/main.py --stdin < example.bin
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
Use JSON for processing results programmatically.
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

- [Architecture](docs/ARCHITECTURE.md) · [Technical guide](docs/technical-guide.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
- [CI runs](https://github.com/0xCLUTCH404/CLUTCH-HashLab/actions)


### Advanced Studio workflow

Use **Compare evidence manifests** to compare two validated JSON baselines with the same hash algorithm without opening any referenced file. Added, missing, modified and unchanged paths include both digests. Unique equal-size/hash pairs are possible relocations; repeated matches are explicitly ambiguous.

Use **Identify duplicate content** on one validated manifest to group equal size and digest records and estimate logical repeated bytes. It never opens or deletes referenced evidence; the estimate does not represent recoverable disk space. Studio supports the same six SHA-2/SHA-3 algorithms as the CLI.

## Local reference catalog

From the Windows executable, run `.\CLUTCH-HashLab.exe --reference-catalog` in PowerShell to open the offline catalog. The normal launch mode is unchanged.

Inventory a locally installed SecLists-compatible reference library by file metadata and SHA-256, with duplicate detection and JSON comparison. See the [catalog guide](docs/SECLISTS.md). No data is bundled or transmitted.
