# Application services

`tasks.py` owns the process-local task manager and child-process lifecycle. `research_core_ml_export.py` builds the ML dataset from Stage A/B/C/D labels joined to exact Sample IDs. Services do not create or read an operational task database.
