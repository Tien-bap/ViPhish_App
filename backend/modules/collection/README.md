# Collection runtime

The official runtime is `backend.viphish_app.services.tasks.TaskService`. It creates one Collection per task, keeps task state, URL reservations and progress in RAM, and communicates with provider/capture child processes over bounded JSON-lines IPC. SQLite stores only the six research tables. A process lock prevents multiple active Collections across backend processes.

The supported capture flow is:

1. A user supplies URLs, or selects URLScan, VN Collection, or a Blacklist provider.
2. The discovery child validates and deduplicates provider candidates without opening SQLite.
3. The capture child uses the isolated Playwright collector and publishes bounded artifacts.
4. The backend commits one Sample or Sample Error per URL result, keyed by Sample ID and Collection ID.

Use `python -m backend.cli capture --help` or `python -m backend.cli discover --help` for the official command interface. The web application exposes the same TaskService through `/api/tasks` and Server-Sent Events. Pause and resume are scoped to the current backend session; a backend restart does not recover operational task state.

`backend/modules/collection/live_check/target.py` contains the shared HTTP URL and public-address validation used before a candidate can reach the collector. Provider adapters and browser isolation code remain under `discovery/` and `playwright/`.
