# Architecture

## Data flow

`main()` validates selected algorithm and expected ASCII hex, then `file_digest()` streams files in 1 MiB chunks via hashlib. `hmac.compare_digest()` checks the expected hash. Reports are assembled before output.

## Runtime and trust boundaries

Python 3.10+; standard library only. Run from repository root; no package installation for application runtime.

A digest verifies integrity against a trusted expected value, not authorship. Local input paths may disclose sensitive metadata in reports; the tool does not encrypt data or crack passwords.

## Verification

Test all supported algorithms, uppercase reference digests, batch paths with spaces, invalid digest syntax and failure without partial output.

See [technical guide](docs/technical-guide.md) and [security policy](SECURITY.md).
