# ViPhish App frontend

`public/app/` contains the official local application served by `backend.viphish_app.main`. The four pages are Dashboard, Collection, Data Review and ML Training Data. Dashboard loads one research-statistics and system-status snapshot on entry or manual refresh, and manages URLScan API Key in a small modal. The app uses the `/api/*` contract for Collection management, paginated Samples and Errors, A/B/C/D labels, CQF/VRF execution and progress, ML INCLUDE review/export, TaskService controls and task events over SSE. The standalone system-configuration page and CQF/VRF rules-list UI are removed.

Sample lists are fetched only after entering a filter, and every response is paginated. The frontend does not ship a separate preview app.
