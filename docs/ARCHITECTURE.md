# Architecture

## Data flow

`main()` validates selected algorithm and expected ASCII hex, then `file_digest()` streams files in 1 MiB chunks via hashlib. `hmac.compare_digest()` checks the expected hash. Reports are assembled before output.

## Runtime and trust boundaries

Python 3.10+; standard library only. Run from repository root; no package installation for application runtime.

A digest verifies integrity against a trusted expected value, not authorship. Local input paths may disclose sensitive metadata in reports; the tool does not encrypt data or crack passwords.

## Verification

Test all supported algorithms, uppercase reference digests, batch paths with spaces, invalid digest syntax and failure without partial output.

See [technical guide](technical-guide.md) and [security policy](../SECURITY.md).

## Studio workspace (development preview)

Build SHA-2/SHA-3 directory manifests with relative paths, compare later snapshots and show matching/added/missing/modified files.

The UI in src/studio_ui.py consumes Operation/Field/Report contracts in studio_common.py. Module-specific analysis is in src/studio_core.py; src/desktop.py preserves the original engine and classic view. Workers return structured results, without executing shell commands.
