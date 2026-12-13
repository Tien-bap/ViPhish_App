# Backend modules

The supported application entry point is `backend.viphish_app.main`; the command line is `backend.cli`. Both use the same six-table database contract and TaskService.

| Location | Responsibility |
|---|---|
| `core/database/` | Six-table SQLite schema, transactions and in-memory Collection coordination |
| `repositories/research_core.py` | Collection, Sample, Error, label and ML dataset queries |
| `modules/collection/discovery/` | URLScan, Vietnam-targeted URLScan and public blacklist providers |
| `modules/collection/playwright/` | Browser capture, network isolation, artifact bundles and IPC worker |
| `importers/` | F0 and approved Trusted Safe plan importers |
| `repositories/cqf.py`, `repositories/vrf.py` | Review rules and Sample-ID-based CQF/VRF proposals |
| `viphish_app/` | Local HTTP API, app composition, RAM TaskService and ML exporter |
| `research/archive/url_scoring/` | Historical model reproduction code; not loaded by app or collectors |

`live_check/target.py` is the shared URL and public-address validator. The old standalone Live Check runtime was removed; its safe target validation remains shared by discovery and capture.
