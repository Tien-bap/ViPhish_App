# Official research database

`data/viphish.db` is the only operational research database. Its business schema consists of exactly six tables: `collection_types`, `collections`, `urls`, `samples`, `sample_labels`, and `sample_errors`.

`ResearchCoreDatabase` rejects any other schema and never upgrades a legacy database. It writes research records and artifact paths only. Task state, workers, progress, PID ownership, pause/resume intent and URL reservations remain in TaskService RAM; a process lock only prevents a second active Collection.

The official schema is `research_core.sql`. Run `python -m backend.core.database.main` to validate the configured database, or to create an empty database if the target does not exist. It does not migrate or overwrite existing files. `python -m backend.cli status` reports table counts, SQLite integrity and foreign-key status.

Sample ID is the research record identity. URL rows are normalized references; repeated original URLs are rejected within one Collection, and URL reuse across Collections remains valid. Samples require a valid HTML or DOM artifact. Capture failures are represented in `sample_errors`, without fabricated Samples.
