# Collection runtime

The supported runtime is `backend.viphish_app.services.tasks.TaskService`, exposed by the web app and `backend.cli`. The module entrypoints under `backend.modules.collection.*.main` forward into that same CLI. They do not run the historical SQLite queue/checkpoint implementation.

All supported collection paths use `data/viphish.db`, `ResearchCoreDatabase`, `ResearchCoreRepository`, and the six research tables. Task state, progress, reservations, pause/resume intent, and worker ownership stay in process memory. Discovery and capture subprocesses communicate with the parent through bounded JSON-lines IPC. A backend restart discards task state; it does not resume an old task or create an operational database. Samples and errors already committed remain available.

## Supported commands

Run commands from the project root:

```bash
python -m backend.cli --help
python -m backend.cli status
```

The app uses the same runtime:

```bash
./manager.sh start
./manager.sh status
```

Use `./manager.sh stop` only when you intend to stop the app. A Collection task is limited to one active Collection at a time.

### URLScan

The CLI requires explicit UTC-offset timestamps. The web form can instead send a preset duration; the API fixes that window once when the task starts.

```bash
python -m backend.cli discover \
  --collection-type URLScan --name "URLScan collection" \
  --source urlscan --start 2026-12-12T00:00:00Z --end 2026-12-13T00:00:00Z \
  --request-budget 20 --max-candidates 500
```

A URLScan API key is read from `URLSCAN_API_KEY` or `data/secrets/urlscan_api_key`. The app never returns the key in API responses.

### VN Collection

Strategies may be combined. `targets` requires one or more target terms.

```bash
python -m backend.cli discover \
  --collection-type "VN Collection" --name "VN Collection" \
  --source vn_collection --start 2026-12-12T00:00:00Z --end 2026-12-13T00:00:00Z \
  --strategy domain --strategy language --strategy infrastructure \
  --strategy targets --target-term "Example Service" \
  --request-budget 20 --max-candidates 500
```

### Blacklist

Repeat `--provider` to select multiple available providers. Supported modes depend on provider capability; `full_of_day` selects a fixed 24-hour UTC window at task start. OpenPhish contributes its current snapshot without an inferred detection timestamp; Phishunt and TweetFeed apply the fixed window to their timestamped records.

```bash
python -m backend.cli discover \
  --collection-type Blacklist --name "Blacklist Full of Day" \
  --source blacklist --provider openphish --provider phishunt --provider tweetfeed \
  --mode full_of_day
```

### Direct URL capture

`capture` sends explicit URLs to the same Live Check, Playwright, IPC, and repository pipeline used after provider discovery.

```bash
# Set APPROVED_PUBLIC_URL to an explicitly selected URL before running.
python -m backend.cli capture \
  --collection-type URLScan --name "Approved capture" \
  --url "$APPROVED_PUBLIC_URL"
```

For Trusted Safe plans, prefer the manifest-aware importer. It validates the checked-in collection plan and defaults to an offline dry run; live capture requires both `--execute` and `--owner-approved`:

```bash
python -m backend.importers.trusted_safe --dry-run --scope pilot
```

F0 is a fixed historical collection. Its importer supports initial offline import/inspection only; it does not collect new URLs, resume, or append to the production F0 Collection.

## Task lifecycle and data safety

Pause and resume apply only while the owning backend session is alive. Stop/cancel ends that in-memory task. There is no persistent task checkpoint, startup recovery, alternate operational database, or collection worker path that bypasses TaskService.

The discovery worker validates and deduplicates provider candidates without opening SQLite. The capture worker performs the shared Live Check and Playwright stages, then sends bounded results over IPC. The parent commits each result to the six-table research database as a Sample or Sample Error. Duplicate handling uses the original URL within its Collection; separate Collections retain separate Samples.

Use a six-table fixture database, temporary artifact directory, local HTTP fixture, and provider-response fixtures for regression testing. Do not use production data for test records or run a large production Collection as a health check.
