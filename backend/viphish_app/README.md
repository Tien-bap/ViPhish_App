# ViPhish application

Start the official local application with `python -m backend.viphish_app.main` or `python -m backend.cli serve`. It binds to `127.0.0.1:8000`, reads `data/viphish.db` directly, and serves `frontend/public/app/`.

The API, repository, task manager and ML exporter use the six-table research schema and Sample ID. The frontend provides paginated Collection and Sample views, URL search and label filters, artifact access, A/B/C/D review, CQF/VRF evaluation and rules, ML INCLUDE review/export, TaskService controls and task progress over SSE.

Collection tasks use RAM state and bounded IPC. A restart clears task history and does not recreate an operational database. Results already committed to the research database remain available.
