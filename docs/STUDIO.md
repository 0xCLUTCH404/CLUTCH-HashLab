# CLUTCH Studio — Forensic integrity workspace

## Workflow

Build SHA-2/SHA-3 directory manifests with relative paths, compare later snapshots and show matching/added/missing/modified files.

Choose examples/evidence in Build integrity manifest, export JSON outside that folder, then use the exported file as the baseline for Verify baseline. Alter only a disposable copy.

The analysis workspace runs in a worker thread. Search or sort the result table, navigate its pages, select an evidence row and review the chart/graph and explanatory notes. JSON exports use the versioned clutch-report/v1 schema; CSV exports contain result rows. The printable HTML report includes metrics, explanatory notes, metadata and up to 2,000 available evidence rows and relationships; the limits are shown explicitly. Open the HTML locally in a browser and use Print to save PDF. The presentation contains no scripts or external resources; sensitive text remains sensitive. Export destinations must not exist. Review outputs before sharing.

Use **Identify duplicate content** with a previously exported manifest. Groups are ordered by logical repeated bytes (all but one path in each group), and paths within a group are sorted. Empty files can form a group with zero repeated bytes. A match means equal recorded size and digest, not a proof of authenticity or a storage saving. The operation reads only the manifest; it does not open, move or delete the listed files. All six SHA-2/SHA-3 algorithms are available for building and verifying manifests.

## Boundaries

Up to 10,000 files/16 GiB; skips links and special files. Use trusted, quiescent directories. A manifest is not a signature, a proof of provenance or a formal chain of custody.

Use only permitted data and trusted local directories. The desktop preview requires a successful platform build and further user acceptance testing.

## Verification

Run `python -m unittest discover -v` after installing the supported Python/Tk runtime.
