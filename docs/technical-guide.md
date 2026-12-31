# Technical guide

## Prerequisites

Python 3.10+; standard library only. Run from repository root; no package installation for application runtime.

## Reproducible example

```sh
python src/main.py README.md --algorithm sha512 --format json
```

Test all supported algorithms, uppercase reference digests, batch paths with spaces, invalid digest syntax and failure without partial output.

## Validation and CI

```sh
python -m unittest discover -v
python -m compileall -q src/main.py
python src/main.py --help
```

CI runs on Python 3.10 and 3.12, checks syntax, unit tests and CLI startup, and uses Ruff and Bandit for a focused static check. Bandit gates high severity findings with at least medium confidence; this does not establish that lower-severity findings are absent. No third-party Python runtime dependencies are declared.

## Operational limitations

A digest verifies integrity against a trusted expected value, not authorship. Local input paths may disclose sensitive metadata in reports; the tool does not encrypt data or crack passwords.

See [architecture](ARCHITECTURE.md), [security](../SECURITY.md) and [contribution workflow](../CONTRIBUTING.md).
