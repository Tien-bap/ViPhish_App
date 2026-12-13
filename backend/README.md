# ViPhish backend

The official app is `python -m backend.viphish_app.main` or `./manager.sh start`. The CLI is `python -m backend.cli` and offers `serve`, `status`, `capture` and `discover`.

All official services use `data/viphish.db`, whose only business tables are `collection_types`, `collections`, `urls`, `samples`, `sample_labels` and `sample_errors`. Task status, progress, worker ownership and URL reservations stay in TaskService memory; no operational database is created.

See [the app README](viphish_app/README.md), [the collection runtime](modules/collection/README.md) and [the module map](modules/README.md).
