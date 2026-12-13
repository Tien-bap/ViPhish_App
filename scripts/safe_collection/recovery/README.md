# Safe collection recovery diagnostics

`analyze.py` reads the existing ViPhish SQLite database with `mode=ro` and
`PRAGMA query_only=ON`, checks artifact paths through the same safe resolver
used by the ML artifact service, verifies SHA-256 values, examines capture
metadata and stable manifests, and writes reports only under
`reports/safe_collection_recovery/`.

It does not fetch candidate URLs, start a collector, retry captures, change
review labels or stages, import staging files, or overwrite the collection
manifest. The optional `--probe-local-api` flag sends read-only GET requests to
`127.0.0.1:8000` only.

Examples from the project root:

```bash
python -B scripts/safe_collection/recovery/analyze.py --dry-run
python -B scripts/safe_collection/recovery/analyze.py --dry-run --probe-local-api
python -B scripts/safe_collection/recovery/analyze.py --probe-local-api
python -B scripts/safe_collection/recovery/analyze.py \
  --url https://login.example.com/ --registered-domain example.com --dry-run
```

The default run writes these five requested files:

- `diagnostic_report.md`
- `sample_error_analysis.csv`
- `root_cause_summary.json`
- `recovery_plan.csv`
- `recovery_readiness.json`

`recovery_plan.csv` includes sample rows and distinct `SKIPPED` manifest
attempt rows. A skipped attempt is not counted as a new sample and is linked
back to its existing sample. Retry eligibility is conditional on explicit
approval and a fresh no-writer check. There is intentionally no recovery
executor in this directory.

Offline fixtures use only temporary files and pure classification helpers:

```bash
python -B -m unittest scripts.safe_collection.recovery.test_analyze
```
