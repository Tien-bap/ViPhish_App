# Trusted Safe collection plan

`safe_master_plan_348.csv` and `trusted_safe_pilot_plan.csv` are offline candidate plans. The validator in `plan.py` reads CSV/JSON only and does not access the database or network.

To validate the plan:

```sh
python -m scripts.safe_collection.plan --dry-run
```

Live capture uses the official six-table runtime through `backend.importers.trusted_safe`. It revalidates the approved manifest, accepts only `VERIFIED_FUNCTION` candidates, runs one browser page at a time, sanitizes persisted artifacts and URL identifiers, and writes no review labels or Stage D decisions.

```sh
python -m backend.importers.trusted_safe --dry-run --scope pilot
python -m backend.importers.trusted_safe --execute --owner-approved --scope pilot
```

The default live command uses the official `data/viphish.db` and `data/web_collection/captures/`. Each invocation creates one Collection and uses the same RAM/IPC TaskService as the application. A live capture requires the explicit `--owner-approved` flag.
