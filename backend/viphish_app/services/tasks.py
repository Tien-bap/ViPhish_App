"""RAM TaskService with scoped process/IPC control for Core capture workers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
import uuid

from backend.core.database.research_core import CollectionCoordinator
from backend.core.urls import canonical_http_url
from backend.modules.collection.urlscan.api_key import configure_worker_environment
from backend.modules.collection.live_check.target import target as validate_target
from backend.repositories.research_core import ResearchCoreRepository


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _process_start_time(pid: int) -> str | None:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        close = stat.rfind(")")
        return stat[close + 2:].split()[19]
    except (FileNotFoundError, IndexError, OSError):
        return None


def _candidate(value: dict) -> dict:
    if not isinstance(value, dict) or set(value) - {
        "original_url", "normalized_url", "hostname", "registered_domain", "metadata"
    }:
        raise ValueError("Invalid URL candidate")
    original = value.get("original_url")
    if not isinstance(original, str) or not original.strip() or len(original) > 8192:
        raise ValueError("Original URL must be a non-empty string of at most 8192 characters")
    original = original.strip()
    supplied_normalized = value.get("normalized_url")
    normalized_source = supplied_normalized or original
    validate_target(original)
    normalized, hostname = canonical_http_url(normalized_source)
    supplied_host = value.get("hostname")
    if supplied_host is not None and str(supplied_host).lower().rstrip(".") != hostname:
        raise ValueError("Candidate hostname does not match its normalized_url")
    registered_domain = value.get("registered_domain")
    if registered_domain is not None and (not isinstance(registered_domain, str) or len(registered_domain) > 253):
        raise ValueError("Invalid registered domain")
    metadata = value.get("metadata") or {}
    if not isinstance(metadata, dict):
        raise ValueError("Candidate metadata must be an object")
    encoded_metadata = json.dumps(metadata, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    if len(encoded_metadata.encode("utf-8")) > 65536:
        raise ValueError("Candidate metadata exceeds 64 KiB")
    return {"original_url": original, "stored_original_url": original, "normalized_url": normalized,
            "hostname": hostname, "registered_domain": registered_domain,
            "metadata": metadata}


class TaskService:
    """Own one active Collection process; task/progress/URL queues live only in RAM."""

    TASK_LIMIT = 50
    DEFAULT_CAPTURE_WORKERS = 4
    MIN_CAPTURE_WORKERS = 4
    MAX_CAPTURE_WORKERS = 8
    LOG_LIMIT = 20_000
    MAX_CANDIDATES = 100_000
    MAX_IPC_BYTES = 128 * 1024 * 1024
    ACTIVE_STATUSES = ("DISCOVERING", "RUNNING", "PAUSED", "CANCELLING", "STOPPING")

    def __init__(self, coordinator: CollectionCoordinator, artifacts: str | Path,
                 project_root: str | Path, repository: ResearchCoreRepository | None = None,
                 urlscan_data_root: str | Path | None = None):
        self.coordinator = coordinator
        self.repository = repository or ResearchCoreRepository(coordinator.database)
        self.artifacts = Path(artifacts).resolve(strict=True)
        self.project_root = Path(project_root).resolve()
        self.urlscan_data_root = (Path(urlscan_data_root).resolve() if urlscan_data_root is not None
                                  else self.project_root / "data")
        self.lock = threading.RLock()
        self.tasks: dict[str, dict] = {}
        self.process: subprocess.Popen | None = None
        self.task_id: str | None = None
        self.monitor: threading.Thread | None = None
        self._shutdown = False
        self.blacklist_capacity_cache: dict[str, dict] = {}
        self.blacklist_provider_state_cache: dict[str, dict] = {}

    @classmethod
    def _validate_capture_workers(cls, workers: int) -> int:
        if type(workers) is not int or not cls.MIN_CAPTURE_WORKERS <= workers <= cls.MAX_CAPTURE_WORKERS:
            raise ValueError("capture_workers must be an integer from 4 to 8")
        return workers

    def _append_log(self, task_id: str, message: str) -> None:
        with self.lock:
            task = self.tasks.get(task_id)
            if task:
                line = f"[{_utc_now()}] {message}\n"
                task["log"] = (task["log"] + line)[-self.LOG_LIMIT:]
                task["revision"] += 1

    @staticmethod
    def _public(task: dict) -> dict:
        fields = ("task_id", "collection_id", "collection_name", "collection_type", "name", "status", "phase",
                  "started_at", "finished_at", "total", "completed", "sample_count",
                  "error_count", "skipped_count", "capture_workers", "counts",
                  "discovered", "discovery", "live_check", "live_check_skipped_count",
                  "revision", "log")
        result = {key: task.get(key) if key == "collection_name" else task[key]
                  for key in fields}
        task_id = task["task_id"]
        collection_id = task["collection_id"]
        config = dict(task.get("config") or {})
        if "mode" in config:
            config["collection_mode"] = config["mode"]
        if "max_candidates" in config:
            source = config.get("source")
            config["max_unique_urls" if source in ("blacklist", "vn_collection") else "max_urls"] = config["max_candidates"]
        live = task.get("live_check", {})
        live_counts = live.get("counts", {})
        summary = task.get("worker_summary") or {}
        capture_counts = summary.get("counts") or task.get("counts", {})
        configured_capture_workers = task.get("capture_workers")
        capture_worker_limit = (1 if task.get("collection_type") == "Trusted Safe"
                                else configured_capture_workers)
        progress = {
            "cycle_id": str(collection_id),
            "status": task["status"],
            "collection": {**(task.get("discovery") or {}),
                           "source": config.get("source")},
            "stages": {
                "live": {"accepted": live.get("selected", 0),
                         "completed": live.get("completed", 0), "statuses": live_counts},
                "capture": {"accepted": max(0, task.get("total", 0) -
                                             task.get("live_check_skipped_count", 0)),
                            "completed": task.get("completed", 0), "statuses": capture_counts},
            },
            "live": {"accepted": live.get("selected", 0),
                     "completed": live.get("completed", 0), "statuses": live_counts},
            "capture": {"accepted": max(0, task.get("total", 0) -
                                         task.get("live_check_skipped_count", 0)),
                        "completed": task.get("completed", 0), "statuses": capture_counts},
            "live_statuses": live_counts,
            "capture_statuses": capture_counts,
            "runtime": {"configured": {"capture": configured_capture_workers},
                        "limits": {"capture": capture_worker_limit},
                        "active": {}, "queues": {}},
            "error": task.get("worker_error"),
        }
        result.update({
            "id": task_id,
            "run_id": str(collection_id),
            "cycle_id": str(collection_id),
            "kind": task.get("collection_type"),
            "resume_available": task.get("status") == "PAUSED",
            "config_json": json.dumps(config, ensure_ascii=False),
            "progress": progress,
        })
        return result

    def _trusted_safe_candidates(self) -> dict[str, dict]:
        """Load only preverified, still-planned SAFE candidates from the offline manifest."""
        import csv
        from backend.modules.collection.playwright.safe_storage import redact_url

        plan_dir = self.project_root / "reports" / "safe_collection_plan"
        manifest = plan_dir / "safe_master_plan_348.csv"
        config = plan_dir / "safe_collection_config.example.json"
        from scripts.safe_collection import plan as safe_plan
        validation = safe_plan.validate_manifest(manifest, safe_plan.read_config(config))
        if validation.get("valid") is not True:
            raise ValueError("Trusted Safe manifest did not pass offline validation")
        approved = {}
        with manifest.open("r", encoding="utf-8-sig", newline="") as stream:
            for row in csv.DictReader(stream):
                if (row.get("verification_status") != "VERIFIED_FUNCTION"
                        or row.get("slot_status") != "CANDIDATE_ASSIGNED"
                        or row.get("collection_status") != "PLANNED_NOT_CAPTURED"):
                    continue
                original = row.get("proposed_url", "").strip()
                domain = row.get("registered_domain", "").strip().lower()
                hostname = row.get("hostname", "").strip().lower()
                if (not original or not domain or not hostname
                        or not (hostname == domain or hostname.endswith("." + domain))
                        or not row.get("verification_evidence")
                        or not row.get("verification_checked_at")):
                    raise ValueError("Trusted Safe candidate provenance is incomplete")
                approved[original] = row
                approved[redact_url(original)] = row
        if not approved:
            raise ValueError("Trusted Safe manifest contains no approved candidates")
        return approved

    def list(self, *, limit: int = 50, offset: int = 0) -> dict:
        if not 1 <= limit <= 100 or offset < 0:
            raise ValueError("Invalid task page")
        with self.lock:
            rows = sorted(self.tasks.values(), key=lambda task: task["started_at"], reverse=True)
            return {"items": [self._public(task) for task in rows[offset:offset + limit]],
                    "total": len(rows), "limit": limit, "offset": offset,
                    "blacklist_capacity": {name: {
                        **value,
                        "source_capacity": dict(value.get("source_capacity") or {}),
                    } for name, value in self.blacklist_capacity_cache.items()}}

    @staticmethod
    def _partial_discovery(summary: dict | None) -> bool:
        if not isinstance(summary, dict) or summary.get("source") != "blacklist":
            return False
        providers = summary.get("providers")
        return (bool(summary.get("truncated")) or (isinstance(providers, list)
                and any(item.get("complete") is not True
                    for item in providers if isinstance(item, dict))))

    @staticmethod
    def _candidate_provider_occurrences(candidate: dict) -> list[dict]:
        metadata = candidate.get("metadata")
        if not isinstance(metadata, dict):
            return []
        occurrences = metadata.get("provider_occurrences")
        if isinstance(occurrences, list):
            values = [item for item in occurrences if isinstance(item, dict)]
            if values:
                return values
        return [metadata] if isinstance(metadata.get("provider"), str) else []

    def _filter_incremental_blacklist(self, candidates: list[dict], summary: dict,
                                      task: dict) -> tuple[list[dict], dict]:
        config = task.get("config") or {}
        if config.get("source") != "blacklist" or config.get("mode") != "incremental":
            return candidates, summary
        history = self.repository.blacklist_historical_urls()
        selected = []
        skipped_by_provider: dict[str, int] = {}
        skipped = 0
        for candidate in candidates:
            normalized = candidate.get("normalized_url")
            if isinstance(normalized, str) and normalized in history:
                skipped += 1
                for occurrence in self._candidate_provider_occurrences(candidate):
                    provider = occurrence.get("provider")
                    if isinstance(provider, str):
                        skipped_by_provider[provider] = skipped_by_provider.get(provider, 0) + 1
                continue
            selected.append(candidate)
        result = dict(summary)
        result["history_url_filter"] = {
            "basis": "normalized_url",
            "collection_source": "blacklist",
            "historical_urls": len(history),
            "skipped_candidates": skipped,
            "complete": True,
        }
        result["selected"] = len(selected)
        result["selected_urls"] = len(selected)
        result["unique_urls"] = len(selected)
        result["incremental_urls_skipped"] = skipped
        providers = result.get("providers")
        if isinstance(providers, list):
            for item in providers:
                if not isinstance(item, dict):
                    continue
                removed = skipped_by_provider.get(item.get("provider"), 0)
                item["known_urls_skipped"] = removed
                item["selected"] = max(0, int(item.get("items", 0)) - removed)
                item["history_url_filter_complete"] = True
        result["providers_progress"] = providers
        return selected, result

    def _update_blacklist_capacity(self, task: dict, summary: dict) -> None:
        if summary.get("source") != "blacklist":
            return
        for item in summary.get("providers", []):
            if not isinstance(item, dict) or not isinstance(item.get("source_capacity"), dict):
                continue
            capacity = item["source_capacity"]
            self.blacklist_capacity_cache[item["provider"]] = {
                "source_capacity": dict(capacity),
                "mode": summary.get("mode"),
                "collection_id": task["collection_id"],
                "task_id": task["task_id"],
                "last_fetch_at": capacity.get("checked_at"),
                "complete": item.get("complete") is True,
                "warning": item.get("warning"),
            }

    def _update_blacklist_provider_state(self, summary: dict) -> None:
        provider_states = summary.pop("_provider_cache_state", None)
        if not isinstance(provider_states, dict):
            return
        allowed_keys = {
            "openphish": {"baseline_initialized", "snapshot_id", "etag", "snapshot_urls",
                           "last_checked_at", "last_successful_sync_at", "next_retry_at",
                           "retry_attempts", "source_capacity", "last_error"},
            "phishunt": {"pagination_cursor", "phishunt_total_active", "window_start", "window_end"},
            "tweetfeed": {"watermark", "pagination_cursor", "month_etag", "week_etag",
                          "last_week_audit_at", "full_of_day_phase", "window_start", "window_end"},
        }
        with self.lock:
            for provider, value in provider_states.items():
                if provider not in allowed_keys or not isinstance(value, dict):
                    continue
                bounded = {key: value[key] for key in allowed_keys[provider] if key in value}
                try:
                    size = len(json.dumps(bounded, ensure_ascii=False,
                                          separators=(",", ":")).encode("utf-8"))
                except (TypeError, ValueError):
                    continue
                if size <= 1024 * 1024:
                    self.blacklist_provider_state_cache[provider] = bounded

    def get(self, task_id: str) -> dict:
        with self.lock:
            task = self.tasks.get(task_id)
            if task is None:
                raise KeyError("Task not found in this backend session")
            return self._public(task)

    def wait_for_update(self, task_id: str, revision: int, timeout: float = 1.0) -> dict:
        deadline = time.monotonic() + max(0.0, min(timeout, 2.0))
        while time.monotonic() < deadline:
            current = self.get(task_id)
            if current["revision"] != revision or current["status"] not in self.ACTIVE_STATUSES:
                return current
            time.sleep(.1)
        return self.get(task_id)

    def start_discovery(self, collection_type: str, name: str, discovery: dict, *,
                        description: str | None = None,
                        capture_workers: int = DEFAULT_CAPTURE_WORKERS) -> dict:
        """Create one Collection, discover provider results in a child, then capture them."""
        if collection_type == "F0":
            raise ValueError("F0 is a fixed historical Collection and cannot be collected")
        if self._shutdown:
            raise RuntimeError("TaskService is shutting down")
        capture_workers = self._validate_capture_workers(capture_workers)
        if not isinstance(name, str) or not name.strip() or len(name) > 200:
            raise ValueError("Collection name is required and must be at most 200 characters")
        if description is not None and (not isinstance(description, str) or len(description) > 2000):
            raise ValueError("Collection description must be at most 2000 characters")
        if not isinstance(discovery, dict) or discovery.get("source") not in (
            "urlscan", "vn_collection", "blacklist"
        ):
            raise ValueError("Unsupported discovery configuration")
        if collection_type == "Trusted Safe":
            raise ValueError("Trusted Safe accepts only candidates from its verified manifest")
        source = discovery["source"]
        allowed = {
            "urlscan": {"source", "start", "end", "request_budget", "max_candidates"},
            "vn_collection": {"source", "start", "end", "request_budget", "max_candidates",
                              "strategies", "target_terms"},
            "blacklist": {"source", "providers", "mode", "recent_days", "window_start",
                           "window_end", "max_candidates"},
        }[source]
        if set(discovery) - allowed:
            raise ValueError("Discovery options contain unsupported fields")
        expected_collection_type = {
            "urlscan": "URLScan",
            "vn_collection": "VN Collection",
            "blacklist": "Blacklist",
        }[source]
        if collection_type != expected_collection_type:
            raise ValueError(
                f"{source} discovery must use Collection Type {expected_collection_type}"
            )
        if source in ("urlscan", "vn_collection"):
            if not isinstance(discovery.get("start"), str) or not isinstance(discovery.get("end"), str):
                raise ValueError("Discovery start/end timestamps are required")
        budget = discovery.get("request_budget", 20)
        default_maximum = (self.MAX_CANDIDATES
                           if source == "blacklist" and discovery.get("mode") == "full_of_day"
                           else 500)
        maximum = discovery.get("max_candidates", default_maximum)
        if type(budget) is not int or not 2 <= budget <= 1000:
            raise ValueError("request_budget must be an integer from 2 to 1000")
        if type(maximum) is not int or not 1 <= maximum <= self.MAX_CANDIDATES:
            raise ValueError(f"max_candidates must be an integer from 1 to {self.MAX_CANDIDATES}")
        if source == "vn_collection":
            strategies = discovery.get("strategies", ["domain", "language"])
            if not isinstance(strategies, list) or not strategies:
                raise ValueError("VN Collection requires at least one discovery strategy")
            from backend.modules.collection.discovery.vn_urlscan import build_queries, normalize_target_terms
            terms = normalize_target_terms(discovery.get("target_terms", []))
            build_queries(strategies, discovery["start"], discovery["end"], terms)
        if source == "blacklist":
            from backend.modules.collection.discovery.blacklist import PROVIDER_NAMES, supports_mode
            providers = discovery.get("providers", ["openphish"])
            mode = discovery.get("mode", "incremental")
            if (not isinstance(providers, list) or not providers
                    or any(not isinstance(provider, str) or provider not in PROVIDER_NAMES
                           for provider in providers)
                    or len(providers) != len(set(providers))
                    or not supports_mode(providers, mode)):
                raise ValueError("Blacklist providers or mode are invalid")
            if mode == "recent" and type(discovery.get("recent_days", 7)) is not int:
                raise ValueError("Blacklist Recent days must be 1, 3, 7 or 30")
            if mode == "recent" and discovery.get("recent_days", 7) not in (1, 3, 7, 30):
                raise ValueError("Blacklist Recent days must be 1, 3, 7 or 30")
            if mode == "full_of_day":
                discovery = dict(discovery)
                supplied_window = ("window_start" in discovery, "window_end" in discovery)
                if supplied_window == (False, False):
                    window_end = datetime.now(timezone.utc).replace(microsecond=0)
                    window_start = window_end - timedelta(hours=24)

                    def utc_stamp(value: datetime) -> str:
                        return value.isoformat(timespec="seconds").replace("+00:00", "Z")

                    discovery["window_start"] = utc_stamp(window_start)
                    discovery["window_end"] = utc_stamp(window_end)
                elif supplied_window != (True, True):
                    raise ValueError("Blacklist Full of Day requires both window boundaries")
                if not isinstance(discovery.get("window_start"), str) or not isinstance(
                    discovery.get("window_end"), str
                ):
                    raise ValueError("Blacklist Full of Day requires a fixed 24-hour UTC window")
                from backend.modules.collection.discovery.core_discovery import _stamp
                normalized_start = _stamp(discovery["window_start"])
                normalized_end = _stamp(discovery["window_end"])
                start = datetime.fromisoformat(normalized_start.replace("Z", "+00:00"))
                end = datetime.fromisoformat(normalized_end.replace("Z", "+00:00"))
                if end - start != timedelta(hours=24):
                    raise ValueError("Blacklist Full of Day window must be exactly 24 hours")
                discovery["window_start"] = normalized_start
                discovery["window_end"] = normalized_end

        task_id = uuid.uuid4().hex
        collection_id = self.coordinator.start(collection_type, name.strip(), description)
        collection_name = self.coordinator.database.collection_detail(collection_id)["name"]
        now = _utc_now()
        task = {
            "task_id": task_id, "collection_id": collection_id,
            "collection_name": collection_name,
            "collection_type": collection_type, "name": name.strip(),
            "status": "DISCOVERING", "phase": "DISCOVERY", "started_at": now,
            "finished_at": None, "total": 0, "completed": 0, "sample_count": 0,
            "error_count": 0, "skipped_count": 0, "discovered": 0,
            "discovery": {}, "capture_workers": capture_workers,
            "config": {**discovery, "capture_workers": capture_workers},
            "live_check": {"selected": 0, "completed": 0, "counts": {}, "phase": "QUEUED"},
            "live_check_skipped_count": 0,
            "live_check": {"selected": 0, "completed": 0, "counts": {}, "phase": "QUEUED"},
            "live_check_skipped_count": 0,
            "counts": dict.fromkeys(("SUCCESS", "PARTIAL", "FAILED", "TIMEOUT"), 0),
            "revision": 1, "log": "", "process": None, "pending_urls": set(),
            "stop_mode": None, "worker_error": None, "discovery_candidates": None,
        }
        with self.lock:
            self.tasks[task_id] = task
            self.task_id = task_id
            self._prune_tasks()
        payload = {"task_id": task_id, "parent_pid": os.getpid(),
                   "parent_start_time": _process_start_time(os.getpid()),
                   "discovery": discovery}
        if source == "blacklist":
            worker_discovery = dict(discovery)
            providers = discovery.get("providers", ["openphish"])
            with self.lock:
                provider_states = {
                    provider: json.loads(json.dumps(self.blacklist_provider_state_cache[provider]))
                    for provider in providers if provider in self.blacklist_provider_state_cache
                }
            if provider_states:
                worker_discovery["provider_states"] = provider_states
            payload["discovery"] = worker_discovery
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"),
                             allow_nan=False).encode("utf-8")
        environment = dict(os.environ)
        configure_worker_environment(environment, self.urlscan_data_root, source)
        try:
            process = self._spawn_json_worker(
                "backend.modules.collection.discovery.core_discovery_runner",
                encoded, environment,
            )
        except BaseException as exc:
            self._abort_start(task, f"Could not start discovery worker: {type(exc).__name__}: {exc}")
            raise
        task["process"] = process
        with self.lock:
            self.process = process
            task["revision"] += 1
        self._start_monitor(task)
        self._append_log(task_id, f"{collection_name} discovery started ({source}).")
        return self.get(task_id)

    def _prune_tasks(self):
        if len(self.tasks) <= self.TASK_LIMIT:
            return
        terminal = [key for key, value in self.tasks.items()
                    if value["status"] not in self.ACTIVE_STATUSES]
        for key in terminal[:-self.TASK_LIMIT]:
            self.tasks.pop(key, None)

    def _spawn_json_worker(self, module: str, encoded: bytes, environment: dict) -> subprocess.Popen:
        process = subprocess.Popen(
            [sys.executable, "-B", "-u", "-m", module], cwd=self.project_root,
            env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace",
            start_new_session=True, bufsize=1,
        )
        try:
            assert process.stdin is not None
            process.stdin.write(encoded.decode("utf-8") + "\n")
            process.stdin.flush()
            process.stdin.close()
        except BaseException:
            self._signal_owned(process, signal.SIGINT)
            self._reap_owned(process)
            raise
        return process

    def _start_monitor(self, task: dict) -> None:
        monitor = threading.Thread(target=self._monitor, args=(task["task_id"], task["process"]),
                                   name=f"viphish-task-{task['task_id'][:8]}", daemon=True)
        task["monitor"] = monitor
        self.monitor = monitor
        try:
            monitor.start()
        except BaseException:
            self._signal_owned(task["process"], signal.SIGINT)
            self._reap_owned(task["process"])
            self._abort_start(task, "Could not start the task IPC monitor")
            raise

    def start(self, collection_type: str, name: str, candidates: list[dict], *,
              description: str | None = None,
              capture_workers: int = DEFAULT_CAPTURE_WORKERS) -> dict:
        if collection_type == "F0":
            raise ValueError("F0 is a fixed historical Collection and cannot be collected")
        if self._shutdown:
            raise RuntimeError("TaskService is shutting down")
        capture_workers = self._validate_capture_workers(capture_workers)
        if not isinstance(candidates, list) or len(candidates) > self.MAX_CANDIDATES:
            raise ValueError(f"At most {self.MAX_CANDIDATES} URL candidates are allowed")
        if not candidates:
            raise ValueError("At least one URL candidate is required")
        if not isinstance(name, str) or not name.strip() or len(name) > 200:
            raise ValueError("Collection name is required and must be at most 200 characters")
        if description is not None and (not isinstance(description, str) or len(description) > 2000):
            raise ValueError("Collection description must be at most 2000 characters")

        normalized = [_candidate(item) for item in candidates]
        if collection_type == "Trusted Safe":
            approved = self._trusted_safe_candidates()
            from backend.modules.collection.playwright.safe_storage import redact_url
            seen_stored_urls = set()
            for item in normalized:
                record = approved.get(item["original_url"])
                if record is None:
                    raise ValueError("Trusted Safe URL is not in the verified collection plan")
                stored_url = redact_url(item["original_url"])
                if stored_url in seen_stored_urls:
                    raise ValueError("Trusted Safe URLs collide after privacy redaction")
                seen_stored_urls.add(stored_url)
                item["stored_original_url"] = stored_url
                item["registered_domain"] = record["registered_domain"]
                item["metadata"] = {
                    "source_collection": "trusted_safe",
                    "candidate_id": record["candidate_id"],
                    "slot_id": record["slot_id"],
                    "dataset_tier": record["dataset_tier"],
                    "verification_status": record["verification_status"],
                    "verification_checked_at": record["verification_checked_at"],
                }
        candidate_payload = json.dumps(normalized, ensure_ascii=False, separators=(",", ":"),
                                       allow_nan=False).encode("utf-8")
        if len(candidate_payload) > self.MAX_IPC_BYTES - 4096:
            raise ValueError("URL queue exceeds the 128 MiB IPC payload limit")
        task_id = uuid.uuid4().hex
        collection_id = self.coordinator.start(collection_type, name.strip(), description)
        collection_name = self.coordinator.database.collection_detail(collection_id)["name"]
        accepted = []
        try:
            for item in normalized:
                if self.coordinator.reserve_original_url(collection_id, item["original_url"]):
                    accepted.append(item)
        except BaseException:
            for item in accepted:
                self.coordinator.release_original_url(collection_id, item["original_url"])
            self.coordinator.finish(collection_id)
            raise
        now = _utc_now()
        task = {
            "task_id": task_id, "collection_id": collection_id,
            "collection_name": collection_name,
            "collection_type": collection_type, "name": name.strip(),
            "status": "QUEUED", "phase": "LIVE_CHECK", "started_at": now, "finished_at": None,
            "total": len(accepted), "completed": 0, "sample_count": 0,
            "error_count": 0, "skipped_count": len(normalized) - len(accepted),
            "discovered": len(normalized), "discovery": {},
            "config": {"source": collection_type, "capture_workers": capture_workers},
            "live_check": {"selected": 0, "completed": 0, "counts": {}, "phase": "QUEUED"},
            "live_check_skipped_count": 0,
            "capture_workers": capture_workers, "counts": dict.fromkeys(("SUCCESS", "PARTIAL", "FAILED", "TIMEOUT"), 0),
            "revision": 1, "log": "", "process": None,
            "pending_urls": {item["original_url"] for item in accepted},
            "storage_urls": {item["original_url"]: item["stored_original_url"] for item in accepted},
            "stop_mode": None, "worker_error": None,
        }
        with self.lock:
            self.tasks[task_id] = task
            self.task_id = task_id
            self._prune_tasks()

        if not accepted:
            self.coordinator.finish(collection_id)
            with self.lock:
                task["status"] = "COMPLETED"
                task["finished_at"] = _utc_now()
                task["revision"] += 1
            return self._public(task)

        payload = {"task_id": task_id, "collection_id": collection_id,
                   "collection_type": collection_type,
                   "artifact_root": str(self.artifacts), "capture_workers": capture_workers,
                   "parent_pid": os.getpid(), "parent_start_time": _process_start_time(os.getpid()),
                   "candidates": accepted}
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(encoded) > self.MAX_IPC_BYTES:
            for item in accepted:
                self.coordinator.release_original_url(collection_id, item["original_url"])
            self.coordinator.finish(collection_id)
            with self.lock:
                task["status"] = "FAILED"
                task["finished_at"] = _utc_now()
                task["worker_error"] = "URL queue exceeds the IPC payload limit"
                task["revision"] += 1
            raise ValueError("URL queue exceeds the 128 MiB IPC payload limit")

        environment = dict(os.environ)
        environment.pop("URLSCAN_API_KEY", None)
        try:
            process = subprocess.Popen(
                [sys.executable, "-B", "-u", "-m", "backend.modules.collection.playwright.core_runner"],
                cwd=self.project_root, env=environment, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                encoding="utf-8", errors="replace", start_new_session=True,
                bufsize=1,
            )
        except BaseException as exc:
            self._abort_start(task, f"Could not start capture worker: {type(exc).__name__}: {exc}")
            raise
        task["process"] = process
        with self.lock:
            self.process = process
            task["status"] = "RUNNING"
            task["revision"] += 1
        try:
            assert process.stdin is not None
            process.stdin.write(encoded.decode("utf-8") + "\n")
            process.stdin.flush()
            process.stdin.close()
        except BaseException:
            self._signal_owned(process, signal.SIGINT)
            self._reap_owned(process)
            self._abort_start(task, "Could not deliver the capture task over IPC")
            raise

        self._start_monitor(task)
        self._append_log(task_id, f"{collection_name} started with {len(accepted)} queued URL(s).")
        return self.get(task_id)

    def _abort_start(self, task: dict, message: str) -> None:
        self._release_and_finish(task, "FAILED")
        with self.lock:
            task["status"] = "FAILED"
            task["finished_at"] = _utc_now()
            task["worker_error"] = message[:1200]
            task["revision"] += 1
            if self.task_id == task["task_id"]:
                self.task_id = None
                self.process = None
        self._append_log(task["task_id"], message[:1000])

    def _reap_owned(self, process: subprocess.Popen) -> None:
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self._signal_owned(process, signal.SIGTERM)
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._signal_owned(process, signal.SIGKILL)
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass

    @staticmethod
    def _signal_owned(process: subprocess.Popen, sig: int) -> None:
        if process.poll() is not None:
            return
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            pass

    def _monitor(self, task_id: str, process: subprocess.Popen) -> None:
        task = self.tasks[task_id]
        while True:
            task["process"] = process
            with self.lock:
                self.process = process
            stream = process.stdout
            if stream is not None:
                for line in stream:
                    try:
                        if len(line.encode("utf-8", errors="replace")) > self.MAX_IPC_BYTES:
                            raise ValueError("IPC event exceeds the 128 MiB message limit")
                        event = json.loads(line)
                        if not isinstance(event, dict):
                            raise ValueError("IPC event is not an object")
                        self._handle_event(task_id, event)
                    except Exception as exc:
                        with self.lock:
                            task["worker_error"] = f"Invalid worker IPC event: {type(exc).__name__}: {exc}"[:1200]
                            task["revision"] += 1
                        self._append_log(task_id, f"Invalid worker IPC event: {exc}")
                        self._signal_owned(process, signal.SIGTERM)
            exit_code = process.wait()
            requested = task.get("stop_mode")
            if requested is not None:
                status = "CANCELLED" if requested == "CANCELLED" else "STOPPED"
            elif task["phase"] == "DISCOVERY":
                if exit_code == 0 and task.get("discovery_candidates") is not None and not task.get("worker_error"):
                    try:
                        process = self._capture_discovery_results(task)
                    except BaseException as exc:
                        task["worker_error"] = f"Could not start capture after discovery: {type(exc).__name__}: {exc}"[:1200]
                        process = None
                    if process is not None:
                        continue
                status = ("FAILED" if task.get("worker_error") or exit_code != 0 else
                          "PARTIAL" if self._partial_discovery(task.get("discovery")) else "COMPLETED")
            else:
                if (exit_code == 0 and
                        task["completed"] + task.get("live_check_skipped_count", 0) == task["total"]):
                    status = ("PARTIAL" if self._partial_discovery(task.get("discovery"))
                              else "COMPLETED")
                else:
                    status = "FAILED"
            if task.get("worker_error") and status == "COMPLETED":
                status = "FAILED"
            if status == "FAILED" and task["phase"] == "CAPTURE":
                self._record_worker_crash(task, exit_code)
            self._release_and_finish(task, status)
            with self.lock:
                task["finished_at"] = _utc_now()
                task["status"] = status
                task["phase"] = "DONE"
                task["revision"] += 1
                if self.process is process or self.task_id == task_id:
                    self.process = None
                    self.task_id = None
            if status == "FAILED":
                self._append_log(task_id, f"Task worker exited with status {exit_code}.")
            else:
                self._append_log(task_id, f"Collection finished with status {status}.")
            return

    def _capture_discovery_results(self, task: dict) -> subprocess.Popen | None:
        candidates = task.get("discovery_candidates")
        if not isinstance(candidates, list) or len(candidates) > self.MAX_CANDIDATES:
            raise ValueError("Discovery worker returned an invalid candidate list")
        accepted = []
        rejected = 0
        for value in candidates:
            try:
                item = _candidate(value)
            except (ValueError, TypeError):
                rejected += 1
                continue
            if self.coordinator.reserve_original_url(task["collection_id"], item["original_url"]):
                accepted.append(item)
            else:
                rejected += 1
        task["total"] = len(accepted)
        task["skipped_count"] += rejected
        task["pending_urls"] = {item["original_url"] for item in accepted}
        task["discovered"] = len(candidates)
        if not accepted:
            self.coordinator.finish(task["collection_id"])
            with self.lock:
                task["status"] = ("PARTIAL" if self._partial_discovery(task.get("discovery"))
                                   else "COMPLETED")
                task["phase"] = "DONE"
                task["finished_at"] = _utc_now()
                task["revision"] += 1
                self.process = None
                self.task_id = None
            return None
        task["storage_urls"] = {item["original_url"]: item["stored_original_url"] for item in accepted}
        payload = {"task_id": task["task_id"], "collection_id": task["collection_id"],
                   "collection_type": task["collection_type"],
                   "artifact_root": str(self.artifacts), "capture_workers": task["capture_workers"],
                   "parent_pid": os.getpid(), "parent_start_time": _process_start_time(os.getpid()),
                   "candidates": accepted}
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"),
                             allow_nan=False).encode("utf-8")
        if len(encoded) > self.MAX_IPC_BYTES:
            for item in accepted:
                self.coordinator.release_original_url(task["collection_id"], item["original_url"])
            task["pending_urls"].clear()
            raise ValueError("Discovered URL queue exceeds the 128 MiB IPC payload limit")
        environment = dict(os.environ)
        environment.pop("URLSCAN_API_KEY", None)
        process = self._spawn_json_worker(
            "backend.modules.collection.playwright.core_runner", encoded, environment
        )
        with self.lock:
            task["process"] = process
            task["phase"] = "LIVE_CHECK"
            task["status"] = "RUNNING"
            task["revision"] += 1
            self.process = process
        self._append_log(task["task_id"], f"Discovery completed; {len(accepted)} URL(s) queued for Live Check.")
        return process

    def _handle_event(self, task_id: str, event: dict) -> None:
        task = self.tasks[task_id]
        kind = event.get("type")
        if kind == "live_check_progress":
            if event.get("task_id") != task_id or task["phase"] != "LIVE_CHECK":
                raise ValueError("Unexpected Live Check progress event")
            selected = event.get("selected")
            completed = event.get("completed")
            counts = event.get("counts")
            if (type(selected) is not int or type(completed) is not int or
                    not 0 <= completed <= selected or not isinstance(counts, dict)):
                raise ValueError("Invalid Live Check progress payload")
            with self.lock:
                task["live_check"] = {"selected": selected, "completed": completed,
                                      "counts": dict(counts), "phase": str(event.get("phase", "REQUESTING"))}
                task["revision"] += 1
            return
        if kind == "live_check_finished":
            if event.get("task_id") != task_id or task["phase"] != "LIVE_CHECK":
                raise ValueError("Unexpected Live Check completion event")
            selected = event.get("selected")
            completed = event.get("completed")
            capture_selected = event.get("capture_selected")
            live_urls = event.get("live_urls")
            counts = event.get("counts")
            if (type(selected) is not int or type(completed) is not int or
                    type(capture_selected) is not int or selected != task["total"] or
                    completed != selected or not 0 <= capture_selected <= selected or
                    not isinstance(live_urls, list) or len(live_urls) != capture_selected or
                    not isinstance(counts, dict) or any(not isinstance(url, str) for url in live_urls) or
                    len(set(live_urls)) != len(live_urls) or not set(live_urls) <= task["pending_urls"]):
                raise ValueError("Invalid Live Check completion payload")
            live_set = set(live_urls)
            for original_url in tuple(task["pending_urls"] - live_set):
                self.coordinator.release_original_url(task["collection_id"], original_url)
                task["pending_urls"].discard(original_url)
            with self.lock:
                task["live_check"] = {"selected": selected, "completed": completed,
                                      "counts": dict(counts), "phase": "DONE"}
                task["live_check_skipped_count"] = selected - capture_selected
                task["skipped_count"] += selected - capture_selected
                task["phase"] = "CAPTURE"
                task["revision"] += 1
            self._append_log(task_id, f"Live Check completed; {capture_selected} URL(s) queued for capture.")
            return
        if kind == "worker_error":
            message = str(event.get("error", "WorkerError")) + ": " + str(event.get("message", ""))
            with self.lock:
                task["worker_error"] = message[:1200]
                task["revision"] += 1
            self._append_log(task_id, "Worker error: " + message[:1000])
            return
        if kind == "worker_finished":
            if event.get("task_id") != task_id:
                raise ValueError("Unexpected worker completion event")
            with self.lock:
                task["worker_summary"] = {key: event.get(key) for key in ("completed", "selected", "counts", "interrupted")}
                task["revision"] += 1
            return
        if kind == "discovery_candidates":
            if task["phase"] != "DISCOVERY" or event.get("task_id") != task_id:
                raise ValueError("Unexpected discovery IPC event")
            candidates = event.get("candidates")
            summary = event.get("summary")
            if not isinstance(candidates, list) or len(candidates) > self.MAX_CANDIDATES:
                raise ValueError("Discovery candidate list is invalid")
            if not isinstance(summary, dict):
                raise ValueError("Discovery summary is invalid")
            self._update_blacklist_provider_state(summary)
            candidates, summary = self._filter_incremental_blacklist(candidates, summary, task)
            with self.lock:
                self._update_blacklist_capacity(task, summary)
            task["discovery_candidates"] = candidates
            task["discovery"] = summary
            task["discovered"] = len(candidates)
            with self.lock:
                task["revision"] += 1
            return
        if kind != "capture_result" or event.get("task_id") != task_id:
            raise ValueError("Unexpected worker IPC event")

        original_url = event.get("original_url")
        if not isinstance(original_url, str) or original_url not in task["pending_urls"]:
            raise ValueError("Worker returned an unreserved URL")
        sample = event.get("sample")
        error = event.get("error")
        if sample is not None and (not isinstance(sample, dict) or set(sample) - {
            "normalized_url", "hostname", "registered_domain", "artifacts", "collected_at"
        }):
            raise ValueError("Worker returned an invalid Sample payload")
        if error is not None and (not isinstance(error, dict) or set(error) - {
            "error_stage", "error_code", "error_message", "http_status", "created_at"
        }):
            raise ValueError("Worker returned an invalid Error payload")
        if sample is None and error is None:
            raise ValueError("Worker result has neither Sample nor Error")
        stored_original_url = event.get("stored_original_url", original_url)
        if (not isinstance(stored_original_url, str) or not stored_original_url
                or len(stored_original_url) > 8192
                or stored_original_url != task.get("storage_urls", {}).get(original_url, original_url)):
            raise ValueError("Worker returned an invalid stored URL")
        self.coordinator.record_capture(task["collection_id"], original_url,
                                        sample=sample, error=error,
                                        stored_original_url=stored_original_url)
        task["pending_urls"].discard(original_url)
        with self.lock:
            task["completed"] += 1
            if sample is not None:
                task["sample_count"] += 1
            if error is not None:
                task["error_count"] += 1
            capture_status = event.get("capture_status")
            if isinstance(capture_status, str) and capture_status in task["counts"]:
                task["counts"][capture_status] += 1
            task["revision"] += 1

    def _record_worker_crash(self, task: dict, exit_code: int) -> None:
        message = str(task.get("worker_error") or f"Capture worker exited with status {exit_code}.")[:1000]
        for original_url in list(task["pending_urls"]):
            try:
                self.coordinator.record_capture(
                    task["collection_id"], original_url,
                    stored_original_url=task.get("storage_urls", {}).get(original_url, original_url),
                    error={"error_stage": "CAPTURE", "error_code": "WORKER_CRASH",
                           "error_message": message},
                )
            except (RuntimeError, ValueError, OSError) as exc:
                self.coordinator.release_original_url(task["collection_id"], original_url)
                self._append_log(task["task_id"],
                                 f"Could not commit worker crash error for URL: {type(exc).__name__}")
            else:
                task["pending_urls"].discard(original_url)
                with self.lock:
                    task["completed"] += 1
                    task["error_count"] += 1
                    task["revision"] += 1

    def _release_and_finish(self, task: dict, status: str) -> None:
        collection_id = task["collection_id"]
        for original_url in list(task["pending_urls"]):
            self.coordinator.release_original_url(collection_id, original_url)
        task["pending_urls"].clear()
        if self.coordinator.active_collection_id == collection_id:
            try:
                self.coordinator.finish(collection_id)
            except (ValueError, RuntimeError) as exc:
                task["worker_error"] = (str(task.get("worker_error") or "") + f"; finish: {exc}")[:1200]

    def pause(self, task_id: str) -> dict:
        with self.lock:
            task = self._require_active(task_id, ("DISCOVERING", "RUNNING"))
            process = task["process"]
            self._signal_owned(process, signal.SIGSTOP)
            task["status"] = "PAUSED"
            task["revision"] += 1
        self._append_log(task_id, "Capture worker process group paused.")
        return self.get(task_id)

    def resume(self, task_id: str) -> dict:
        with self.lock:
            task = self._require_active(task_id, "PAUSED")
            process = task["process"]
            self._signal_owned(process, signal.SIGCONT)
            task["status"] = "DISCOVERING" if task["phase"] == "DISCOVERY" else "RUNNING"
            task["revision"] += 1
        self._append_log(task_id, "Capture worker process group resumed.")
        return self.get(task_id)

    def stop(self, task_id: str) -> dict:
        return self._stop(task_id, "STOPPED")

    def cancel(self, task_id: str) -> dict:
        return self._stop(task_id, "CANCELLED")

    def end(self, task_id: str) -> dict:
        with self.lock:
            task = self.tasks.get(task_id)
            if task is None:
                raise KeyError("Task not found in this backend session")
            if task["status"] in self.ACTIVE_STATUSES:
                return self.stop(task_id)
            if task["status"] not in ("STOPPED", "CANCELLED", "FAILED", "ENDED"):
                raise RuntimeError("Only a stopped or failed task can be ended")
            task["status"] = "ENDED"
            task["revision"] += 1
        self._append_log(task_id, "Task ended in this backend session.")
        return self.get(task_id)

    def _stop(self, task_id: str, mode: str) -> dict:
        with self.lock:
            task = self._require_active(task_id, ("DISCOVERING", "RUNNING", "PAUSED"))
            process = task["process"]
            task["status"] = "STOPPING" if mode == "STOPPED" else "CANCELLING"
            task["stop_mode"] = mode
            task["revision"] += 1
        self._signal_owned(process, signal.SIGCONT)
        self._signal_owned(process, signal.SIGINT)
        self._append_log(task_id, f"{mode} requested; committed results are retained.")
        return self.get(task_id)

    def _require_active(self, task_id: str, statuses: str | tuple[str, ...]) -> dict:
        if isinstance(statuses, str):
            statuses = (statuses,)
        task = self.tasks.get(task_id)
        if task is None:
            raise KeyError("Task not found in this backend session")
        if task["status"] not in statuses or task["process"].poll() is not None:
            raise RuntimeError("Task is not active in this backend session")
        return task

    def shutdown(self) -> None:
        self._shutdown = True
        with self.lock:
            tasks = [task for task in self.tasks.values()
                     if task["status"] in self.ACTIVE_STATUSES and task.get("process") is not None]
        for task in tasks:
            process = task["process"]
            task["stop_mode"] = "CANCELLED"
            self._signal_owned(process, signal.SIGCONT)
            self._signal_owned(process, signal.SIGINT)
        deadline = time.monotonic() + 12
        for task in tasks:
            process = task["process"]
            remaining = max(0, deadline - time.monotonic())
            try:
                process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                self._signal_owned(process, signal.SIGTERM)
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self._signal_owned(process, signal.SIGKILL)
                    process.wait(timeout=3)
        for task in tasks:
            monitor = task.get("monitor")
            if monitor and monitor is not threading.current_thread():
                monitor.join(timeout=3)
        with self.lock:
            self.process = None
            self.task_id = None
