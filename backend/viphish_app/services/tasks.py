"""RAM TaskService with scoped process/IPC control for Core capture workers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import copy
import json
import os
from pathlib import Path
import queue
import sqlite3
import signal
import subprocess
import sys
import threading
import time
import uuid

from backend.core.database.research_core import CollectionCoordinator
from backend.core.collection_statistics import empty_collection_statistics, merge_statistics
from backend.core.urls import canonical_http_url
from backend.modules.collection.discovery.core_discovery import (
    urlscan_request_statistics, vn_request_statistics, validate_urlscan_checkpoint,
)
from backend.modules.collection.urlscan.api_key import configure_worker_environment
from backend.modules.collection.live_check.target import target as validate_target
from backend.repositories.research_core import ResearchCoreRepository
from backend.viphish_app.services.checkpoints import CheckpointError, CollectionCheckpointManager


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _process_start_time(pid: int) -> str | None:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        close = stat.rfind(")")
        return stat[close + 2:].split()[19]
    except (FileNotFoundError, IndexError, OSError):
        return None


def _process_details(pid: int) -> dict | None:
    """Read only the identity fields needed to verify an owned worker group."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        close = stat.rfind(")")
        fields = stat[close + 2:].split()
        return {"pid": pid, "state": fields[0], "pgrp": int(fields[2]),
                "session": int(fields[3]), "start_time": fields[19]}
    except (FileNotFoundError, IndexError, ValueError, OSError):
        return None


def _process_markers(pid: int) -> dict[str, str]:
    allowed = {"VIPHISH_TASK_ID", "VIPHISH_COLLECTION_ID", "VIPHISH_WORKER_TOKEN"}
    try:
        values = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
    except OSError:
        return {}
    result = {}
    for value in values:
        key, separator, content = value.partition(b"=")
        if separator and key.decode("ascii", errors="ignore") in allowed:
            result[key.decode("ascii")] = content.decode("utf-8", errors="replace")
    return result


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
    ACTIVE_STATUSES = ("DISCOVERING", "RUNNING", "PAUSING", "PAUSED", "CANCELLING", "STOPPING")
    RECOVERY_STATUSES = ("RECOVERABLE", "INTERRUPTED")

    def __init__(self, coordinator: CollectionCoordinator, artifacts: str | Path,
                 project_root: str | Path, repository: ResearchCoreRepository | None = None,
                 urlscan_data_root: str | Path | None = None,
                 checkpoint_interval: float = 30.0):
        self.coordinator = coordinator
        self.repository = repository or ResearchCoreRepository(coordinator.database)
        self.artifacts = Path(artifacts).resolve(strict=True)
        self.project_root = Path(project_root).resolve()
        self.urlscan_data_root = (Path(urlscan_data_root).resolve() if urlscan_data_root is not None
                                  else self.project_root / "data")
        self.lock = threading.RLock()
        self._checkpoint_io_lock = threading.RLock()
        self.tasks: dict[str, dict] = {}
        self.process: subprocess.Popen | None = None
        self.task_id: str | None = None
        self.monitor: threading.Thread | None = None
        self._shutdown = False
        self.blacklist_capacity_cache: dict[str, dict] = {}
        self.blacklist_provider_state_cache: dict[str, dict] = {}
        if not isinstance(checkpoint_interval, (int, float)) or checkpoint_interval <= 0:
            raise ValueError("checkpoint_interval must be positive")
        self.checkpoint_interval = float(checkpoint_interval)
        checkpoint_root = Path(self.coordinator.database.path).parent / "checkpoints"
        self.checkpoints = CollectionCheckpointManager(checkpoint_root)
        self._checkpoint_stop = threading.Event()
        self._checkpoint_jobs: queue.Queue = queue.Queue()
        self._checkpoint_jobs_stop = threading.Event()
        self._restore_checkpoints()
        self._candidate_checkpoint_thread = threading.Thread(
            target=self._candidate_checkpoint_loop,
            name="viphish-candidate-checkpoint-writer", daemon=True,
        )
        self._checkpoint_thread = threading.Thread(
            target=self._checkpoint_loop, name="viphish-checkpoint-monitor", daemon=True
        )
        self._candidate_checkpoint_thread.start()
        self._checkpoint_thread.start()

    @staticmethod
    def _checkpoint_state(task: dict) -> dict:
        phase = task.get("phase", "UNKNOWN")
        if phase == "DISCOVERY" and isinstance(task.get("discovery_candidates"), list):
            phase = "LIVE_CHECK"
        fields = (
            "task_id", "collection_id", "collection_name", "collection_type", "name",
            "description", "status", "started_at", "finished_at", "total", "completed",
            "sample_count", "error_count", "skipped_count", "discovered", "discovery",
            "capture_workers", "config", "live_check", "live_check_skipped_count", "counts",
            "revision", "worker", "provider_states", "worker_token", "worker_selected",
            "statistics",
        )
        snapshot = {key: task.get(key) for key in fields}
        snapshot["phase"] = phase
        snapshot["schema_version"] = 1
        snapshot["worker_error"] = task.get("worker_error")
        snapshot["recovery_error"] = task.get("recovery_error")
        return snapshot

    def _recovery_task(self, detail: dict, task_id: str, saved: dict | None,
                       updated_at: str | None, checkpoint_error: str | None = None) -> dict:
        saved = saved if isinstance(saved, dict) else {}
        collection_id = int(detail["id"])
        task = {
            "task_id": task_id, "collection_id": collection_id,
            "collection_name": detail.get("name"), "collection_type": detail.get("collection_type"),
            "name": saved.get("name") or detail.get("name"), "description": saved.get("description"),
            "status": "RECOVERABLE", "phase": saved.get("phase", "UNKNOWN"),
            "started_at": saved.get("started_at") or detail.get("started_at"),
            "finished_at": None, "total": int(saved.get("total") or 0),
            "completed": int(saved.get("completed") or 0),
            "sample_count": int(detail.get("sample_count") if detail.get("sample_count") is not None
                                 else saved.get("sample_count", 0)),
            "error_count": int(detail.get("error_count") if detail.get("error_count") is not None
                                else saved.get("error_count", 0)),
            "skipped_count": int(saved.get("skipped_count") or 0),
            "discovered": int(saved.get("discovered") or 0),
            "discovery": saved.get("discovery") if isinstance(saved.get("discovery"), dict) else {},
            "capture_workers": int(saved.get("capture_workers") or 0),
            "config": saved.get("config") if isinstance(saved.get("config"), dict) else {},
            "live_check": saved.get("live_check") if isinstance(saved.get("live_check"), dict)
                else {"selected": 0, "completed": 0, "counts": {}, "phase": "RECOVERABLE"},
            "live_check_skipped_count": int(saved.get("live_check_skipped_count") or 0),
            "worker_selected": int(saved.get("worker_selected") if saved.get("worker_selected") is not None
                                    else saved.get("total") or 0),
            "counts": saved.get("counts") if isinstance(saved.get("counts"), dict)
                else dict.fromkeys(("SUCCESS", "PARTIAL", "FAILED", "TIMEOUT"), 0),
            "revision": int(saved.get("revision") or 1), "log": str(saved.get("log") or ""),
            "process": None, "monitor": None, "pending_urls": set(), "storage_urls": {},
            "stop_mode": None, "worker_error": saved.get("worker_error"),
            "discovery_candidates": None, "provider_states": saved.get("provider_states") or {},
            "worker_token": saved.get("worker_token"), "worker": saved.get("worker") or {},
            "recovery": True, "resume_available": False, "stop_available": True,
            "checkpointed_at": updated_at, "recovery_error": checkpoint_error,
            "checkpoint_error": checkpoint_error, "resume_reason": None,
            "resume_warning": None, "worker_state": "UNKNOWN",
            # SQLite holds the last committed snapshot; an older checkpoint
            # must not replace values already persisted there.
            "statistics": merge_statistics(
                saved.get("statistics"),
                self.coordinator.database.collection_statistics(collection_id),
            ),
        }
        if checkpoint_error or saved is None:
            task["stop_available"] = False
        manifest_ok = False
        if checkpoint_error is None:
            if task["phase"] == "DISCOVERY":
                manifest_ok = isinstance(task["config"].get("source"), str)
                if manifest_ok and task["config"].get("source") == "urlscan":
                    manifest_ok = validate_urlscan_checkpoint(
                        self.checkpoints.discovery_checkpoint_directory(collection_id), task["config"]
                    )
            else:
                try:
                    self.checkpoints.read_candidates(collection_id)
                    manifest_ok = True
                except CheckpointError as exc:
                    task["recovery_error"] = str(exc)
                    task["checkpoint_error"] = str(exc)
        worker_identity = dict(task.get("worker") or {})
        if saved.get("worker_token") and not worker_identity.get("token"):
            worker_identity["token"] = saved["worker_token"]
        task["worker"] = worker_identity
        if not (isinstance(worker_identity.get("token"), str)
                or (type(worker_identity.get("pid")) is int
                    and isinstance(worker_identity.get("start_time"), str))):
            task["stop_available"] = False
        worker = self._inspect_worker(task_id, worker_identity)
        task["worker_state"] = worker.get("state") or ("RUNNING" if worker["alive"] else "STOPPED")
        if worker["alive"] and not worker["verified"]:
            task["resume_reason"] = "Worker cũ còn tồn tại nhưng chưa xác minh được an toàn."
            task["stop_available"] = False
        elif worker["alive"]:
            task["resume_warning"] = "Worker cũ còn sống; thao tác Resume sẽ dừng process group đã xác minh trước khi tạo worker mới."
        task["resume_available"] = manifest_ok and not (worker["alive"] and not worker["verified"])
        if checkpoint_error:
            task["resume_reason"] = checkpoint_error
        elif not manifest_ok:
            task["resume_reason"] = task.get("recovery_error") or "Checkpoint không có manifest đầy đủ."
        return task

    def _restore_checkpoints(self) -> None:
        """Reconcile the one-time checkpoint load against terminal SQLite rows."""
        entries = self.checkpoints.list_recoverable()
        unfinished = {int(row["id"]): row for row in self.coordinator.database.unfinished_collections()}
        terminal_ids = []
        for entry in entries:
            collection_id = entry["collection_id"]
            try:
                detail = self.coordinator.database.collection_detail(collection_id)
            except ValueError:
                continue
            if detail.get("finished_at") is not None:
                terminal_ids.append(collection_id)
        self.checkpoints.reconcile(terminal_ids)
        for entry in self.checkpoints.list_recoverable():
            collection_id = entry["collection_id"]
            detail = unfinished.get(collection_id)
            if detail is None:
                try:
                    detail = self.coordinator.database.collection_detail(collection_id)
                except ValueError:
                    detail = {"id": collection_id, "name": f"Collection-{collection_id}",
                              "collection_type": "Unknown", "started_at": entry.get("updated_at"),
                              "finished_at": None, "sample_count": 0, "error_count": 0}
                    error = "Checkpoint Collection does not exist in SQLite."
                else:
                    # SQLite is terminal, so reconciliation should already have removed this entry.
                    continue
            else:
                error = None
            checkpoint = self.checkpoints.load_collection(collection_id)
            saved = checkpoint.get("task") if checkpoint else None
            if saved is None:
                error = error or (checkpoint or {}).get("error") or "Checkpoint state is missing or invalid."
            task_id = entry["task_id"]
            task = self._recovery_task(detail, task_id, saved, entry.get("updated_at"), error)
            self.tasks[task_id] = task
        registered = {entry["collection_id"] for entry in self.checkpoints.list_recoverable()}
        for collection_id, detail in unfinished.items():
            if collection_id in registered:
                continue
            task_id = uuid.uuid5(uuid.NAMESPACE_URL, f"viphish-recovery:{collection_id}").hex
            task = self._recovery_task(
                detail, task_id, None, None,
                "No durable checkpoint was found; this Collection cannot be resumed safely.",
            )
            self.tasks[task_id] = task
            try:
                self.checkpoints.register(self._checkpoint_state(task))
                task["checkpointed_at"] = _utc_now()
            except (CheckpointError, OSError) as exc:
                task["checkpoint_error"] = f"Could not index interrupted Collection: {exc}"

    def _checkpoint_update(self, task: dict, *, candidates: list[dict] | None = None,
                           register: bool = False, required: bool = False) -> bool:
        with self._checkpoint_io_lock:
            while True:
                with self.lock:
                    manifest_job = task.get("manifest_checkpoint_job")
                if manifest_job is not None:
                    if not manifest_job["done"].is_set():
                        if not required:
                            return False
                        if not manifest_job["done"].wait(timeout=120):
                            raise RuntimeError("Timed out waiting for candidate checkpoint write")
                    if manifest_job.get("error"):
                        if required:
                            raise RuntimeError(manifest_job["error"])
                        return False
                with self.lock:
                    # Candidate manifest transitions and task phase changes are
                    # published together under this lock.
                    if task.get("manifest_checkpoint_job") is not manifest_job:
                        continue
                    state = copy.deepcopy(self._checkpoint_state(task))
                break
            try:
                if register:
                    self.checkpoints.register(state, candidates)
                elif candidates is not None:
                    self.checkpoints.save_candidates(state, candidates)
                else:
                    self.checkpoints.update(state)
            except (CheckpointError, OSError, ValueError, RuntimeError) as exc:
                message = f"Checkpoint write failed: {type(exc).__name__}: {exc}"[:1000]
                with self.lock:
                    task["checkpoint_error"] = message
                    task["revision"] += 1
                self._append_log(task["task_id"], message)
                if required:
                    raise RuntimeError(message) from exc
                return False
            with self.lock:
                task["checkpointed_at"] = _utc_now()
                task["checkpoint_error"] = None
            return True

    def _enqueue_candidate_checkpoint(self, task: dict, candidates: list[dict]) -> None:
        with self.lock:
            state = copy.deepcopy(self._checkpoint_state(task))
            job = {"task_id": task["task_id"], "state": state,
                   "candidates": candidates, "done": threading.Event(), "error": None}
            task["manifest_checkpoint_job"] = job
        self._checkpoint_jobs.put(job)

    def _candidate_checkpoint_loop(self) -> None:
        while True:
            job = self._checkpoint_jobs.get()
            if job is None:
                self._checkpoint_jobs.task_done()
                return
            try:
                self.checkpoints.save_candidates(job["state"], job["candidates"])
            except Exception as exc:
                job["error"] = f"Candidate checkpoint write failed: {type(exc).__name__}: {exc}"[:1000]
                with self.lock:
                    task = self.tasks.get(job["task_id"])
                    if task is not None:
                        task["checkpoint_error"] = job["error"]
                        task["revision"] += 1
                self._append_log(job["task_id"], job["error"])
            else:
                with self.lock:
                    task = self.tasks.get(job["task_id"])
                    if task is not None:
                        task["checkpointed_at"] = _utc_now()
                        task["checkpoint_error"] = None
            finally:
                job["done"].set()
                self._checkpoint_jobs.task_done()

    def _flush_candidate_checkpoint(self, task: dict, *, required: bool = False) -> bool:
        job = task.get("manifest_checkpoint_job")
        if job is None:
            return True
        if not job["done"].wait(timeout=120):
            if required:
                raise RuntimeError("Timed out waiting for candidate checkpoint write")
            return False
        if job.get("error"):
            if required:
                raise RuntimeError(job["error"])
            return False
        return True

    def _checkpoint_loop(self) -> None:
        while not self._checkpoint_stop.wait(self.checkpoint_interval):
            with self.lock:
                tasks = [task for task in self.tasks.values()
                         if task.get("status") in self.ACTIVE_STATUSES]
            for task in tasks:
                self._persist_collection_statistics(task)
                self._checkpoint_update(task)

    def _persist_collection_statistics(self, task: dict, *, finished: bool = False,
                                       replace_source_timestamps: bool = False) -> None:
        statistics = task.get("statistics")
        if not isinstance(statistics, dict):
            statistics = empty_collection_statistics()
        update = copy.deepcopy(statistics)
        try:
            config = task.get("config") or {}
            checkpoint_directory = self.checkpoints.discovery_checkpoint_directory(
                task["collection_id"]
            )
            if config.get("source") == "urlscan":
                request_stats = urlscan_request_statistics(checkpoint_directory)
            elif config.get("source") == "vn_collection":
                request_stats = vn_request_statistics(checkpoint_directory)
            else:
                request_stats = None
            if request_stats:
                update["discovery"].update(request_stats)
                update["discovery"]["urlscan_requests"] = request_stats["requests"]
            if config.get("source") in ("urlscan", "vn_collection"):
                budget = config.get("request_budget")
                if type(budget) is int and budget >= 0:
                    update["discovery"]["request_budget"] = budget

            capture_snapshot = self.coordinator.database.collection_capture_statistics(
                task["collection_id"]
            )
            capture_start = capture_snapshot.pop("capture_start")
            capture_end = capture_snapshot.pop("capture_end")
            capture_update = dict(update.get("capture") or {})
            capture_update.update(capture_snapshot)
            update["capture"] = capture_update
            update["timestamps"].update({"capture_start": capture_start,
                                         "capture_end": capture_end})
            update["_replace_timestamps"] = ["capture_start", "capture_end"]
            if replace_source_timestamps:
                update["_replace_timestamps"].extend(
                    ("source_scan_start", "source_scan_end")
                )
            task["statistics"] = self.coordinator.database.update_collection_statistics(
                task["collection_id"], update
            )
        except (OSError, sqlite3.Error, ValueError, RuntimeError):
            # These snapshots supplement the existing collection path.
            return

    def _assert_no_recovery_blocker(self) -> None:
        with self.lock:
            blockers = [task for task in self.tasks.values()
                        if task.get("recovery") and task.get("status") in self.RECOVERY_STATUSES]
        unresolved = False
        for task in blockers:
            try:
                detail = self.coordinator.database.collection_detail(task["collection_id"])
            except ValueError:
                unresolved = True
                continue
            if detail.get("finished_at") is None:
                unresolved = True
                continue
            with self.lock:
                task["status"] = "COMPLETED"
                task["finished_at"] = detail["finished_at"]
                task["phase"] = "DONE"
                task["recovery"] = False
                task["resume_available"] = False
                task["stop_available"] = False
        if unresolved:
            raise RuntimeError("A recoverable or interrupted Collection must be resumed or stopped first")

    @staticmethod
    def _checkpoint_candidate(task: dict, candidate: dict) -> dict:
        if task.get("collection_type") != "Trusted Safe":
            return dict(candidate)
        metadata = candidate.get("metadata") or {}
        candidate_id = metadata.get("candidate_id")
        if not isinstance(candidate_id, str) or not candidate_id:
            raise CheckpointError("Trusted Safe candidate has no stable plan ID")
        return {"candidate_id": candidate_id,
                "stored_original_url": candidate.get("stored_original_url"),
                "registered_domain": candidate.get("registered_domain"),
                "metadata": dict(metadata)}

    def _restore_candidate(self, task: dict, value: dict) -> dict:
        if task.get("collection_type") == "Trusted Safe":
            candidate_id = value.get("candidate_id")
            if not isinstance(candidate_id, str):
                raise CheckpointError("Trusted Safe checkpoint candidate is missing its plan ID")
            approved = self._trusted_safe_candidates()
            record = next((row for row in approved.values()
                           if row.get("candidate_id") == candidate_id), None)
            if record is None:
                raise CheckpointError("Trusted Safe candidate is no longer approved by its plan")
            original = record.get("proposed_url", "").strip()
            if not original:
                raise CheckpointError("Trusted Safe plan no longer contains the candidate URL")
            from backend.modules.collection.playwright.safe_storage import redact_url
            candidate = _candidate({"original_url": original,
                                    "registered_domain": record["registered_domain"],
                                    "metadata": value.get("metadata") or {}})
            expected_stored = redact_url(original)
            if value.get("stored_original_url") != expected_stored:
                raise CheckpointError("Trusted Safe stored URL does not match the approved plan")
            candidate["stored_original_url"] = expected_stored
            candidate["registered_domain"] = record["registered_domain"]
            candidate["metadata"] = value.get("metadata") or {}
            return candidate
        allowed = {"original_url", "normalized_url", "hostname", "registered_domain", "metadata"}
        raw = {key: value[key] for key in allowed if key in value}
        candidate = _candidate(raw)
        stored = value.get("stored_original_url", candidate["original_url"])
        if not isinstance(stored, str) or not stored or len(stored) > 8192:
            raise CheckpointError("Stored candidate URL is invalid")
        candidate["stored_original_url"] = stored
        capture_url = value.get("capture_url")
        if capture_url is not None:
            if not isinstance(capture_url, str) or len(capture_url) > 8192:
                raise CheckpointError("Capture URL is invalid")
            validate_target(capture_url)
            candidate["capture_url"] = capture_url
        return candidate

    @staticmethod
    def _proc_processes() -> list[tuple[dict, dict[str, str]]]:
        processes = []
        try:
            entries = Path("/proc").iterdir()
        except OSError:
            return processes
        for entry in entries:
            if not entry.name.isdigit():
                continue
            details = _process_details(int(entry.name))
            if details is not None:
                processes.append((details, _process_markers(details["pid"])))
        return processes

    def _inspect_worker(self, task_id: str, worker: dict | None) -> dict:
        worker = worker if isinstance(worker, dict) else {}
        pid = worker.get("pid")
        token = worker.get("token")
        details = _process_details(pid) if type(pid) is int and pid > 1 else None
        if details is not None and details["state"] not in ("Z", "X"):
            markers = _process_markers(pid)
            start_matches = (worker.get("start_time") is None
                             or details["start_time"] == str(worker.get("start_time")))
            marker_matches = (markers.get("VIPHISH_TASK_ID") == task_id
                              and (token is None or markers.get("VIPHISH_WORKER_TOKEN") == token))
            group_matches = details["pgrp"] == pid and details["session"] == pid
            if start_matches and group_matches and (marker_matches or worker.get("start_time")):
                return {"alive": True, "verified": True, "state": details["state"],
                        "identity": {**worker, "pid": pid,
                                     "start_time": details["start_time"]}}
        saved_pid = pid if type(pid) is int and pid > 1 else None
        saved_token = token if isinstance(token, str) else None
        processes = self._proc_processes()
        for process, markers in processes:
            if process["state"] in ("Z", "X"):
                continue
            matches = (markers.get("VIPHISH_TASK_ID") == task_id
                       and (saved_token is None or markers.get("VIPHISH_WORKER_TOKEN") == saved_token))
            if not matches or process["pgrp"] != process["session"]:
                continue
            group_id = process["pgrp"]
            leader = _process_details(group_id)
            identity = {"pid": group_id,
                        "start_time": leader["start_time"] if leader else None,
                        "token": markers.get("VIPHISH_WORKER_TOKEN")}
            return {"alive": True, "verified": bool(saved_token or markers.get("VIPHISH_TASK_ID")),
                    "state": leader["state"] if leader else process["state"],
                    "identity": identity}
        if saved_pid is not None:
            group_members = [process for process, _markers in processes
                             if process["pgrp"] == saved_pid and process["session"] == saved_pid]
            if group_members and not any(process["state"] not in ("Z", "X")
                                         for process in group_members):
                return {"alive": False, "verified": True, "state": None, "identity": worker}
            try:
                os.killpg(saved_pid, 0)
            except ProcessLookupError:
                return {"alive": False, "verified": True, "state": None, "identity": worker}
            except PermissionError:
                return {"alive": True, "verified": False, "state": "UNKNOWN", "identity": worker}
            else:
                return {"alive": True, "verified": False, "state": "UNKNOWN", "identity": worker}
        return {"alive": False, "verified": True, "state": None, "identity": worker}

    def _terminate_recovered_worker(self, task: dict, *, timeout: float = 6.0) -> None:
        worker = self._inspect_worker(task["task_id"], task.get("worker"))
        if not worker["alive"]:
            return
        if not worker["verified"]:
            raise RuntimeError("Old worker is alive but cannot be verified safely")
        pid = worker["identity"].get("pid")
        if type(pid) is not int or pid <= 1:
            raise RuntimeError("Old worker process group identity is invalid")
        try:
            os.killpg(pid, signal.SIGCONT)
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            current = self._inspect_worker(task["task_id"], worker["identity"])
            if not current["alive"]:
                return
            if not current["verified"]:
                raise RuntimeError("Old worker identity changed while stopping it")
            time.sleep(0.05)
        os.killpg(pid, signal.SIGKILL)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            current = self._inspect_worker(task["task_id"], worker["identity"])
            if not current["alive"]:
                return
            time.sleep(0.05)
        raise RuntimeError("Old worker process group did not exit")

    @classmethod
    def _validate_capture_workers(cls, workers: int) -> int:
        if type(workers) is not int or not cls.MIN_CAPTURE_WORKERS <= workers <= cls.MAX_CAPTURE_WORKERS:
            raise ValueError("capture_workers must be an integer from 4 to 8")
        return workers

    @staticmethod
    def _worker_record(task: dict, process: subprocess.Popen, role: str) -> dict:
        pid = getattr(process, "pid", None)
        return {"pid": pid if type(pid) is int else None,
                "start_time": _process_start_time(pid) if type(pid) is int else None,
                "token": task.get("worker_token"), "role": role}

    @staticmethod
    def _worker_environment(task: dict, environment: dict[str, str]) -> dict[str, str]:
        result = dict(environment)
        result.update({"VIPHISH_TASK_ID": task["task_id"],
                       "VIPHISH_COLLECTION_ID": str(task["collection_id"]),
                       "VIPHISH_WORKER_TOKEN": task["worker_token"]})
        return result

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
                  "revision", "log", "checkpointed_at", "resume_reason", "resume_warning",
                  "checkpoint_error", "recovery", "stop_available")
        result = {key: task.get(key) if key == "collection_name" else task.get(key)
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
        statistics = copy.deepcopy(task.get("statistics"))
        if not isinstance(statistics, dict):
            statistics = empty_collection_statistics()
        capture_statistics = statistics.get("capture", {})
        collection_progress = {**(task.get("discovery") or {}),
                               **statistics.get("discovery", {}),
                               "source": config.get("source")}
        if (isinstance(task.get("discovery"), dict)
                and task["discovery"].get("provider") == "blacklist_multi"):
            collection_progress["provider"] = "blacklist_multi"
        progress = {
            "cycle_id": str(collection_id),
            "status": task["status"],
            "collection": collection_progress,
            "statistics": statistics,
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
            "storage": {
                "total": capture_statistics.get("capture_target"),
                "completed": capture_statistics.get("processed"),
                "artifact_counts": capture_statistics.get("artifact_counts", {}),
            },
            "runtime": {"configured": {"capture": configured_capture_workers},
                        "limits": {"capture": capture_worker_limit},
                        "active": {}, "queues": {}},
            "error": task.get("worker_error"),
            "recovery": {"available": bool(task.get("resume_available")),
                         "checkpointed_at": task.get("checkpointed_at"),
                         "reason": task.get("resume_reason"),
                         "warning": task.get("resume_warning"),
                         "worker_state": task.get("worker_state")},
        }
        result.update({
            "id": task_id,
            "run_id": str(collection_id),
            "cycle_id": str(collection_id),
            "kind": task.get("collection_type"),
            "resume_available": bool(task.get("resume_available", task.get("status") == "PAUSED")),
            "config_json": json.dumps(config, ensure_ascii=False),
            "progress": progress,
            "statistics": statistics,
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

    def recovery_available_for_collection(self, collection_id: int) -> bool:
        """Return TaskService's validated Resume decision for a Collection ID."""
        with self.lock:
            return any(
                task.get("collection_id") == collection_id
                and task.get("finished_at") is None
                and (task.get("resume_available") is True or task.get("status") == "PAUSED")
                and (task.get("status") == "PAUSED" or task.get("recovery") is True)
                for task in self.tasks.values()
            )

    def recoverable_collection_ids(self) -> tuple[int, ...]:
        """Return IDs with a currently validated Resume path for History filtering."""
        with self.lock:
            return tuple(sorted({
                task["collection_id"] for task in self.tasks.values()
                if type(task.get("collection_id")) is int
                and task.get("finished_at") is None
                and (task.get("resume_available") is True or task.get("status") == "PAUSED")
                and (task.get("status") == "PAUSED" or task.get("recovery") is True)
            }))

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
        self._assert_no_recovery_blocker()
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
        statistics = empty_collection_statistics()
        statistics["discovery"]["provider"] = (
            discovery.get("providers", ["openphish"])
            if source == "blacklist" else source
        )
        if source in ("urlscan", "vn_collection"):
            statistics["discovery"].update({
                "requests": 0, "urlscan_requests": 0, "requests_succeeded": 0,
                "requests_failed": 0, "requests_unknown": 0,
            })
            statistics["discovery"]["request_budget"] = discovery.get("request_budget")
        task = {
            "task_id": task_id, "collection_id": collection_id,
            "collection_name": collection_name,
            "collection_type": collection_type, "name": name.strip(), "description": description,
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
            "provider_states": {}, "worker_token": uuid.uuid4().hex, "worker": {},
            "statistics": statistics,
        }
        with self.lock:
            self.tasks[task_id] = task
            self.task_id = task_id
            self._prune_tasks()
        payload = {"task_id": task_id, "parent_pid": os.getpid(),
                   "parent_start_time": _process_start_time(os.getpid()),
                   "discovery": discovery}
        if source in ("urlscan", "vn_collection"):
            payload["checkpoint_dir"] = str(
                self.checkpoints.discovery_checkpoint_directory(collection_id)
            )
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
                task["provider_states"] = provider_states
            payload["discovery"] = worker_discovery
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"),
                             allow_nan=False).encode("utf-8")
        environment = dict(os.environ)
        configure_worker_environment(environment, self.urlscan_data_root, source)
        environment = self._worker_environment(task, environment)
        try:
            self._persist_collection_statistics(task)
            self._checkpoint_update(task, register=True, required=True)
        except RuntimeError:
            self._abort_start(task, "Could not persist the initial discovery checkpoint")
            raise
        try:
            process = self._spawn_json_worker(
                "backend.modules.collection.discovery.core_discovery_runner",
                encoded, environment,
            )
        except BaseException as exc:
            self._abort_start(task, f"Could not start discovery worker: {type(exc).__name__}: {exc}")
            raise
        task["process"] = process
        task["worker"] = self._worker_record(task, process, "DISCOVERY")
        with self.lock:
            self.process = process
            task["revision"] += 1
        self._checkpoint_update(task)
        self._start_monitor(task)
        self._append_log(task_id, f"{collection_name} discovery started ({source}).")
        return self.get(task_id)

    def _prune_tasks(self):
        if len(self.tasks) <= self.TASK_LIMIT:
            return
        terminal = [key for key, value in self.tasks.items()
                    if value["status"] not in self.ACTIVE_STATUSES
                    and not (value.get("recovery")
                             and value["status"] in self.RECOVERY_STATUSES)]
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

    def _start_monitor(self, task: dict, *, preserve_checkpoint: bool = False) -> None:
        monitor = threading.Thread(target=self._monitor, args=(task["task_id"], task["process"]),
                                   name=f"viphish-task-{task['task_id'][:8]}", daemon=True)
        task["monitor"] = monitor
        self.monitor = monitor
        try:
            monitor.start()
        except BaseException:
            self._signal_owned(task["process"], signal.SIGINT)
            self._reap_owned(task["process"])
            if preserve_checkpoint:
                for original_url in list(task.get("pending_urls", ())):
                    self.coordinator.release_original_url(task["collection_id"], original_url)
                task.get("pending_urls", set()).clear()
                self.coordinator.suspend(task["collection_id"])
                task["status"] = "RECOVERABLE"
                task["recovery"] = True
                task["resume_available"] = True
                self._checkpoint_update(task)
            else:
                self._abort_start(task, "Could not start the task IPC monitor")
            raise

    def start(self, collection_type: str, name: str, candidates: list[dict], *,
              description: str | None = None,
              capture_workers: int = DEFAULT_CAPTURE_WORKERS) -> dict:
        if collection_type == "F0":
            raise ValueError("F0 is a fixed historical Collection and cannot be collected")
        if self._shutdown:
            raise RuntimeError("TaskService is shutting down")
        self._assert_no_recovery_blocker()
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
                if self.coordinator.reserve_original_url(
                    collection_id, item["original_url"],
                    stored_original_url=item.get("stored_original_url"),
                ):
                    accepted.append(item)
        except BaseException:
            for item in accepted:
                self.coordinator.release_original_url(collection_id, item["original_url"])
            self.coordinator.finish(collection_id)
            raise
        now = _utc_now()
        statistics = empty_collection_statistics()
        task = {
            "task_id": task_id, "collection_id": collection_id,
            "collection_name": collection_name,
            "collection_type": collection_type, "name": name.strip(), "description": description,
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
            "worker_token": uuid.uuid4().hex, "worker": {}, "provider_states": {},
            "worker_selected": len(accepted), "checkpointed_at": None,
            "discovery_candidates": accepted,
            "resume_available": False, "recovery": False,
            "statistics": statistics,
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
            self._persist_collection_statistics(task, finished=True)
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
        environment = self._worker_environment(task, environment)
        checkpoint_candidates = [self._checkpoint_candidate(task, item) for item in accepted]
        try:
            self._persist_collection_statistics(task)
            self._checkpoint_update(task, candidates=checkpoint_candidates,
                                    register=True, required=True)
        except RuntimeError:
            self._abort_start(task, "Could not persist the initial Capture checkpoint")
            raise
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
        task["worker"] = self._worker_record(task, process, "LIVE_CHECK")
        with self.lock:
            self.process = process
            task["status"] = "RUNNING"
            task["revision"] += 1
        self._checkpoint_update(task)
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
            if task.get("preserve_checkpoint"):
                self._flush_candidate_checkpoint(task)
                for original_url in list(task["pending_urls"]):
                    self.coordinator.release_original_url(task["collection_id"], original_url)
                task["pending_urls"].clear()
                self.coordinator.suspend(task["collection_id"])
                with self.lock:
                    task["status"] = "INTERRUPTED"
                    task["finished_at"] = None
                    task["worker_state"] = "STOPPED"
                    task["resume_available"] = True
                    task["recovery"] = True
                    task["stop_available"] = True
                    task["resume_reason"] = "Worker đã dừng; có thể tiếp tục từ checkpoint gần nhất."
                    task["process"] = None
                    task["revision"] += 1
                    if self.process is process or self.task_id == task_id:
                        self.process = None
                        self.task_id = None
                self._checkpoint_update(task)
                self._append_log(task_id, f"Backend shutdown preserved Collection checkpoint (worker exit {exit_code}).")
                return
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
            self._persist_collection_statistics(task)
            self._release_and_finish(task, status)
            with self.lock:
                task["finished_at"] = _utc_now()
                task["status"] = status
                task["phase"] = "DONE"
                task["revision"] += 1
                if self.process is process or self.task_id == task_id:
                    self.process = None
                    self.task_id = None
            self._persist_collection_statistics(task, finished=True)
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
            if self.coordinator.reserve_original_url(
                task["collection_id"], item["original_url"],
                stored_original_url=item.get("stored_original_url"),
            ):
                accepted.append(item)
            else:
                rejected += 1
        task["total"] = len(accepted)
        task["worker_selected"] = len(accepted)
        task["skipped_count"] += rejected
        task["pending_urls"] = {item["original_url"] for item in accepted}
        task["discovered"] = len(candidates)
        statistics = task.get("statistics")
        if isinstance(statistics, dict):
            statistics["discovery"]["selected_urls"] = len(accepted)
        self._persist_collection_statistics(task)
        if not accepted:
            status = "PARTIAL" if self._partial_discovery(task.get("discovery")) else "COMPLETED"
            with self.lock:
                task["status"] = status
                task["phase"] = "DONE"
                task["finished_at"] = _utc_now()
                task["revision"] += 1
                self.process = None
                self.task_id = None
            self._release_and_finish(task, status)
            return None
        checkpoint_candidates = [self._checkpoint_candidate(task, item) for item in accepted]
        with self.lock:
            task["storage_urls"] = {item["original_url"]: item["stored_original_url"] for item in accepted}
            task["phase"] = "LIVE_CHECK"
            task["worker_token"] = uuid.uuid4().hex
            task["worker"] = {}
            self._enqueue_candidate_checkpoint(task, checkpoint_candidates)
        self._flush_candidate_checkpoint(task, required=True)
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
        environment = self._worker_environment(task, environment)
        process = self._spawn_json_worker(
            "backend.modules.collection.playwright.core_runner", encoded, environment
        )
        with self.lock:
            task["process"] = process
            task["phase"] = "LIVE_CHECK"
            task["status"] = "RUNNING"
            task["revision"] += 1
            self.process = process
            task["worker"] = self._worker_record(task, process, "LIVE_CHECK")
        self._checkpoint_update(task)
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
                statistics = task.get("statistics")
                if isinstance(statistics, dict):
                    statistics["live_check"].update({
                        "checked_urls": completed,
                        "live_urls": int(counts.get("LIVE", 0)),
                        "dead_urls": int(counts.get("DEAD", 0)),
                        "timeout_urls": int(counts.get("TIMEOUT", 0)),
                        "unknown_urls": sum(int(counts.get(status, 0)) for status in
                                             ("UNKNOWN", "BLOCKED", "UNSAFE")),
                    })
                task["revision"] += 1
            return
        if kind == "live_check_finished":
            if event.get("task_id") != task_id or task["phase"] != "LIVE_CHECK":
                raise ValueError("Unexpected Live Check completion event")
            selected = event.get("selected")
            completed = event.get("completed")
            capture_selected = event.get("capture_selected")
            live_urls = event.get("live_urls")
            capture_urls = event.get("capture_urls")
            counts = event.get("counts")
            if (type(selected) is not int or type(completed) is not int or
                    type(capture_selected) is not int or selected != task.get("worker_selected", task["total"]) or
                    completed != selected or not 0 <= capture_selected <= selected or
                    not isinstance(live_urls, list) or len(live_urls) != capture_selected or
                    not isinstance(counts, dict) or any(not isinstance(url, str) for url in live_urls) or
                    len(set(live_urls)) != len(live_urls) or not set(live_urls) <= task["pending_urls"]):
                raise ValueError("Invalid Live Check completion payload")
            live_set = set(live_urls)
            if capture_urls is None:
                capture_map = {url: url for url in live_urls}
            else:
                if not isinstance(capture_urls, list) or len(capture_urls) != capture_selected:
                    raise ValueError("Invalid Live Check capture URL mapping")
                capture_map = {}
                for row in capture_urls:
                    if (not isinstance(row, dict) or set(row) != {"original_url", "capture_url"}
                            or not isinstance(row["original_url"], str)
                            or not isinstance(row["capture_url"], str)
                            or row["original_url"] in capture_map):
                        raise ValueError("Invalid Live Check capture URL mapping")
                    validate_target(row["capture_url"])
                    capture_map[row["original_url"]] = row["capture_url"]
                if set(capture_map) != live_set:
                    raise ValueError("Live Check capture URLs do not match its live candidates")
            candidate_by_url = {item.get("original_url"): item
                                for item in task.get("discovery_candidates") or []
                                if isinstance(item, dict)}
            if not live_set <= candidate_by_url.keys():
                raise ValueError("Live Check returned an unknown candidate")
            capture_candidates = []
            for original_url in live_urls:
                candidate = dict(candidate_by_url[original_url])
                candidate["capture_url"] = capture_map[original_url]
                capture_candidates.append(candidate)
            checkpoint_candidates = [self._checkpoint_candidate(task, item)
                                     for item in capture_candidates]
            for original_url in tuple(task["pending_urls"] - live_set):
                self.coordinator.release_original_url(task["collection_id"], original_url)
                task["pending_urls"].discard(original_url)
            with self.lock:
                task["live_check"] = {"selected": selected, "completed": completed,
                                      "counts": dict(counts), "phase": "DONE"}
                statistics = task.get("statistics")
                if isinstance(statistics, dict):
                    statistics["live_check"].update({
                        "checked_urls": completed,
                        "live_urls": int(counts.get("LIVE", 0)),
                        "dead_urls": int(counts.get("DEAD", 0)),
                        "timeout_urls": int(counts.get("TIMEOUT", 0)),
                        "unknown_urls": sum(int(counts.get(status, 0)) for status in
                                             ("UNKNOWN", "BLOCKED", "UNSAFE")),
                        "accepted_urls": capture_selected,
                    })
                    statistics["capture"]["capture_target"] = capture_selected
                task["live_check_skipped_count"] = (task.get("live_check_skipped_count", 0)
                                                      + selected - capture_selected)
                task["skipped_count"] += selected - capture_selected
                task["phase"] = "CAPTURE"
                task["worker_selected"] = capture_selected
                task["discovery_candidates"] = capture_candidates
                task["worker"] = {**(task.get("worker") or {}), "role": "CAPTURE"}
                task["revision"] += 1
                self._enqueue_candidate_checkpoint(task, checkpoint_candidates)
            self._persist_collection_statistics(task)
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
            discovered_candidates = candidates
            candidates, summary = self._filter_incremental_blacklist(candidates, summary, task)
            statistics = task.get("statistics")
            if not isinstance(statistics, dict):
                statistics = empty_collection_statistics()
                task["statistics"] = statistics
            discovery_stats = statistics["discovery"]
            provider = summary.get("provider")
            if summary.get("source") == "blacklist" and isinstance(summary.get("providers"), list):
                discovery_stats["provider"] = [
                    item["provider"] for item in summary["providers"]
                    if isinstance(item, dict) and isinstance(item.get("provider"), str)
                ]
            elif isinstance(provider, (str, list)):
                discovery_stats["provider"] = provider
            request_count = summary.get("requests", summary.get("requests_used"))
            if type(request_count) is int and request_count >= 0:
                discovery_stats["requests"] = request_count
                if summary.get("source") in ("urlscan", "vn_collection"):
                    discovery_stats["urlscan_requests"] = request_count
            discovered_count = summary.get("discovered")
            if type(discovered_count) is int and discovered_count >= 0:
                discovery_stats["total_urls"] = discovered_count
            normalized_urls = {candidate.get("normalized_url")
                               for candidate in discovered_candidates
                               if isinstance(candidate, dict)
                               and isinstance(candidate.get("normalized_url"), str)}
            for key in ("total_urls", "valid_urls", "unique_urls", "duplicate_urls",
                        "rejected_urls", "request_budget", "requests_succeeded",
                        "requests_failed", "requests_unknown"):
                value = summary.get(key)
                if type(value) is int and value >= 0:
                    discovery_stats[key] = value
            if "unique_urls" not in summary:
                discovery_stats["unique_urls"] = len(normalized_urls)
            discovery_stats["selected_urls"] = len(candidates)
            statistics["timestamps"]["source_scan_start"] = summary.get("source_scan_start")
            statistics["timestamps"]["source_scan_end"] = summary.get("source_scan_end")
            with self.lock:
                self._update_blacklist_capacity(task, summary)
            task["discovery_candidates"] = candidates
            task["discovery"] = summary
            task["discovered"] = len(candidates)
            with self.lock:
                task["revision"] += 1
            if summary.get("source") == "blacklist":
                providers = task.get("config", {}).get("providers", ["openphish"])
                task["provider_states"] = {
                    provider: self.blacklist_provider_state_cache[provider]
                    for provider in providers if provider in self.blacklist_provider_state_cache
                }
            self._persist_collection_statistics(task, replace_source_timestamps=True)
            checkpoint_candidates = [self._checkpoint_candidate(task, item) for item in candidates]
            self._enqueue_candidate_checkpoint(task, checkpoint_candidates)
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
        self._flush_candidate_checkpoint(task)
        collection_id = task["collection_id"]
        for original_url in list(task["pending_urls"]):
            self.coordinator.release_original_url(collection_id, original_url)
        task["pending_urls"].clear()
        if self.coordinator.active_collection_id == collection_id:
            try:
                self.coordinator.finish(collection_id)
            except (ValueError, RuntimeError) as exc:
                task["worker_error"] = (str(task.get("worker_error") or "") + f"; finish: {exc}")[:1200]
        try:
            detail = self.coordinator.database.collection_detail(collection_id)
            if detail.get("finished_at") is not None:
                self.checkpoints.finalize(collection_id, status,
                                          database_terminal=True)
                task["checkpointed_at"] = None
                task["resume_available"] = False
                task["recovery"] = False
                task["stop_available"] = False
        except (CheckpointError, OSError, ValueError) as exc:
            self._append_log(task["task_id"],
                             f"Checkpoint cleanup deferred: {type(exc).__name__}: {exc}")

    def _resume_recovered(self, task_id: str) -> dict:
        with self.lock:
            task = self.tasks.get(task_id)
            if task is None or not task.get("recovery"):
                raise KeyError("Recoverable Task not found")
            if not task.get("resume_available"):
                raise RuntimeError(task.get("resume_reason") or "Checkpoint is not safe to resume")
        checkpoint = self.checkpoints.load_collection(task["collection_id"])
        if not checkpoint or not isinstance(checkpoint.get("task"), dict):
            raise RuntimeError("Checkpoint state is missing or invalid")
        saved = checkpoint["task"]
        phase = saved.get("phase")
        if phase not in ("DISCOVERY", "LIVE_CHECK", "CAPTURE"):
            raise RuntimeError("Checkpoint phase is not recoverable")
        detail = self.coordinator.database.collection_detail(task["collection_id"])
        if detail.get("finished_at") is not None:
            self.checkpoints.finalize(task["collection_id"], "COMPLETED", database_terminal=True)
            with self.lock:
                task["status"] = "COMPLETED"
                task["recovery"] = False
                task["resume_available"] = False
                task["stop_available"] = False
            return self.get(task_id)

        saved_worker = dict(saved.get("worker") or {})
        if saved.get("worker_token") and not saved_worker.get("token"):
            saved_worker["token"] = saved["worker_token"]
        task["worker"] = saved_worker
        candidate_values = None
        if phase != "DISCOVERY":
            candidate_values = self.checkpoints.read_candidates(task["collection_id"])
        candidates = ([self._restore_candidate(task, value) for value in candidate_values]
                      if candidate_values is not None else [])
        if task["collection_type"] == "Trusted Safe" and phase == "CAPTURE":
            # Never persist live redirect URLs for the privacy-sensitive Safe plan.
            phase = "LIVE_CHECK"
            for candidate in candidates:
                candidate.pop("capture_url", None)

        self.coordinator.resume(task["collection_id"], require_unfinished=True)
        try:
            self._terminate_recovered_worker(task)
        except BaseException:
            self.coordinator.suspend(task["collection_id"])
            raise
        successful = set(self.coordinator.successful_urls)
        pending = []
        try:
            if phase != "DISCOVERY":
                for candidate in candidates:
                    stored = candidate.get("stored_original_url", candidate["original_url"])
                    if stored in successful:
                        continue
                    if self.coordinator.reserve_original_url(
                        task["collection_id"], candidate["original_url"],
                        stored_original_url=stored,
                    ):
                        pending.append(candidate)
        except BaseException:
            for candidate in pending:
                self.coordinator.release_original_url(
                    task["collection_id"], candidate["original_url"]
                )
            self.coordinator.suspend(task["collection_id"])
            raise

        sample_count = int(detail.get("sample_count") or 0)
        live_skipped = int(saved.get("live_check_skipped_count") or 0)
        with self.lock:
            task.update({
                "status": "DISCOVERING" if phase == "DISCOVERY" else "RUNNING",
                "phase": phase, "finished_at": None,
                "total": 0 if phase == "DISCOVERY" else sample_count + len(pending) + live_skipped,
                "completed": sample_count, "sample_count": sample_count,
                "error_count": int(detail.get("error_count") or 0),
                "live_check_skipped_count": live_skipped,
                "worker_selected": len(pending), "pending_urls": {row["original_url"] for row in pending},
                "storage_urls": {row["original_url"]: row.get("stored_original_url", row["original_url"])
                                 for row in pending},
                "discovery_candidates": pending if phase != "DISCOVERY" else None,
                "process": None, "monitor": None, "stop_mode": None,
                "worker_error": None, "recovery": False, "resume_available": False,
                "stop_available": False, "recovery_error": None, "resume_reason": None,
                "resume_warning": None, "worker_state": None,
                "worker_token": uuid.uuid4().hex, "worker": {},
                "revision": int(saved.get("revision") or task.get("revision", 1)) + 1,
            })
            self.task_id = task_id

        if phase != "DISCOVERY" and not pending:
            status = "PARTIAL" if self._partial_discovery(task.get("discovery")) else "COMPLETED"
            with self.lock:
                task["status"] = status
                task["phase"] = "DONE"
                task["finished_at"] = _utc_now()
                task["revision"] += 1
            self._release_and_finish(task, status)
            return self.get(task_id)

        try:
            self._persist_collection_statistics(task)
            self._checkpoint_update(task, required=True)
        except RuntimeError:
            for original_url in list(task["pending_urls"]):
                self.coordinator.release_original_url(task["collection_id"], original_url)
            task["pending_urls"].clear()
            self.coordinator.suspend(task["collection_id"])
            with self.lock:
                task["status"] = "RECOVERABLE"
                task["recovery"] = True
                task["resume_available"] = True
                task["process"] = None
                task["worker"] = saved_worker
            self._checkpoint_update(task)
            raise
        payload = {"task_id": task_id, "collection_id": task["collection_id"],
                   "parent_pid": os.getpid(), "parent_start_time": _process_start_time(os.getpid())}
        if phase == "DISCOVERY":
            source = task["config"].get("source")
            if source not in ("urlscan", "vn_collection", "blacklist"):
                self.coordinator.suspend(task["collection_id"])
                task["status"] = "RECOVERABLE"
                task["recovery"] = True
                task["resume_reason"] = "Discovery configuration is missing or invalid."
                self._checkpoint_update(task)
                raise RuntimeError(task["resume_reason"])
            discovery = {key: value for key, value in task["config"].items()
                         if key != "capture_workers"}
            if task.get("provider_states"):
                discovery["provider_states"] = task["provider_states"]
            payload["discovery"] = discovery
            if source in ("urlscan", "vn_collection"):
                payload["checkpoint_dir"] = str(
                    self.checkpoints.discovery_checkpoint_directory(task["collection_id"])
                )
            environment = dict(os.environ)
            configure_worker_environment(environment, self.urlscan_data_root, source)
            environment = self._worker_environment(task, environment)
            module = "backend.modules.collection.discovery.core_discovery_runner"
        else:
            payload.update({"collection_type": task["collection_type"],
                            "artifact_root": str(self.artifacts),
                            "capture_workers": task["capture_workers"],
                            "candidates": pending})
            if phase == "CAPTURE":
                payload["phase"] = "CAPTURE"
            environment = dict(os.environ)
            environment.pop("URLSCAN_API_KEY", None)
            environment = self._worker_environment(task, environment)
            module = "backend.modules.collection.playwright.core_runner"
        try:
            encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"),
                                 allow_nan=False).encode("utf-8")
            if len(encoded) > self.MAX_IPC_BYTES:
                raise ValueError("Recovered URL queue exceeds the IPC payload limit")
            process = self._spawn_json_worker(module, encoded, environment)
        except BaseException:
            for original_url in list(task["pending_urls"]):
                self.coordinator.release_original_url(task["collection_id"], original_url)
            task["pending_urls"].clear()
            self.coordinator.suspend(task["collection_id"])
            with self.lock:
                task["status"] = "RECOVERABLE"
                task["recovery"] = True
                task["resume_available"] = True
                task["resume_reason"] = "Worker could not be started; checkpoint is retained."
                task["worker"] = {}
                task["process"] = None
            self._checkpoint_update(task)
            raise
        task["process"] = process
        task["worker"] = self._worker_record(task, process, phase)
        with self.lock:
            self.process = process
            task["revision"] += 1
        self._checkpoint_update(task)
        self._start_monitor(task, preserve_checkpoint=True)
        self._append_log(task_id, f"Resumed existing Collection {task['collection_id']} at {phase}.")
        return self.get(task_id)

    def pause(self, task_id: str) -> dict:
        with self.lock:
            task = self._require_active(task_id, ("DISCOVERING", "RUNNING"))
            process = task["process"]
            task["status"] = "PAUSING"
            task["revision"] += 1
        try:
            self._persist_collection_statistics(task)
            self._checkpoint_update(task, required=True)
        except RuntimeError:
            with self.lock:
                if task.get("process") is process and task.get("status") == "PAUSING":
                    task["status"] = "RUNNING"
                    task["revision"] += 1
            raise
        with self.lock:
            if task.get("process") is not process or process.poll() is not None:
                raise RuntimeError("Task exited while Pause checkpoint was being written")
            self._signal_owned(process, signal.SIGSTOP)
            task["status"] = "PAUSED"
            task["revision"] += 1
        try:
            self._checkpoint_update(task, required=True)
        except RuntimeError:
            self._signal_owned(process, signal.SIGCONT)
            with self.lock:
                task["status"] = "RUNNING"
                task["revision"] += 1
            self._checkpoint_update(task)
            raise
        self._append_log(task_id, "Capture worker process group paused.")
        return self.get(task_id)

    def resume(self, task_id: str) -> dict:
        with self.lock:
            task = self.tasks.get(task_id)
            if task is None:
                raise KeyError("Task not found in this backend session")
            recovered = bool(task.get("recovery"))
        if recovered:
            return self._resume_recovered(task_id)
        with self.lock:
            task = self._require_active(task_id, "PAUSED")
            process = task["process"]
        self._checkpoint_update(task, required=True)
        with self.lock:
            if process.poll() is not None:
                raise RuntimeError("Task worker exited before Resume")
            self._signal_owned(process, signal.SIGCONT)
            task["status"] = "DISCOVERING" if task["phase"] == "DISCOVERY" else "RUNNING"
            task["revision"] += 1
        self._checkpoint_update(task)
        self._append_log(task_id, "Capture worker process group resumed.")
        return self.get(task_id)

    def stop(self, task_id: str) -> dict:
        with self.lock:
            task = self.tasks.get(task_id)
            if task is None:
                raise KeyError("Task not found in this backend session")
            recovered = bool(task.get("recovery"))
        if recovered:
            return self._stop_recovered(task_id)
        return self._stop(task_id, "STOPPED")

    def _stop_recovered(self, task_id: str) -> dict:
        with self.lock:
            task = self.tasks.get(task_id)
            if task is None or not task.get("recovery"):
                raise KeyError("Recoverable Task not found")
            if not task.get("stop_available"):
                raise RuntimeError(task.get("resume_reason") or "Old worker state is not safe to stop")
        self.coordinator.resume(task["collection_id"], require_unfinished=True)
        try:
            self._terminate_recovered_worker(task)
        except BaseException:
            self.coordinator.suspend(task["collection_id"])
            raise
        detail = self.coordinator.database.collection_detail(task["collection_id"])
        if detail.get("finished_at") is not None:
            self.coordinator.suspend(task["collection_id"])
            self.checkpoints.finalize(task["collection_id"], "STOPPED", database_terminal=True)
            with self.lock:
                task["status"] = "STOPPED"
                task["finished_at"] = detail["finished_at"]
                task["phase"] = "DONE"
                task["recovery"] = False
                task["resume_available"] = False
                task["stop_available"] = False
            return self.get(task_id)
        with self.lock:
            task["status"] = "STOPPED"
            task["phase"] = "DONE"
            task["finished_at"] = _utc_now()
            task["recovery"] = False
            task["resume_available"] = False
            task["stop_available"] = False
            task["revision"] += 1
        self._release_and_finish(task, "STOPPED")
        if self.coordinator.database.collection_detail(task["collection_id"]).get("finished_at") is None:
            self.coordinator.suspend(task["collection_id"])
            with self.lock:
                task["status"] = "RECOVERABLE"
                task["phase"] = "UNKNOWN"
                task["recovery"] = True
                task["resume_available"] = False
                task["stop_available"] = True
            raise RuntimeError("SQLite did not confirm Collection stop; checkpoint was retained")
        self._append_log(task_id, "Stopped recovered Collection; committed research data was retained.")
        return self.get(task_id)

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
        if self._shutdown:
            return
        self._shutdown = True
        self._checkpoint_stop.set()
        checkpoint_thread = getattr(self, "_checkpoint_thread", None)
        if checkpoint_thread and checkpoint_thread is not threading.current_thread():
            checkpoint_thread.join()
        with self.lock:
            tasks = [task for task in self.tasks.values()
                     if task["status"] in self.ACTIVE_STATUSES and task.get("process") is not None]
        for task in tasks:
            process = task["process"]
            task["preserve_checkpoint"] = True
            with self.lock:
                task["status"] = "INTERRUPTED"
                task["resume_reason"] = "Backend is shutting down; checkpoint will be retained."
                task["resume_available"] = True
                task["revision"] += 1
            try:
                self._flush_candidate_checkpoint(task, required=True)
                self._checkpoint_update(task, required=True)
            except RuntimeError as exc:
                self._append_log(task["task_id"], f"Shutdown checkpoint delayed: {exc}")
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
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        pass
        for task in tasks:
            try:
                self._terminate_recovered_worker(task, timeout=3.0)
            except RuntimeError as exc:
                with self.lock:
                    task["resume_available"] = False
                    task["stop_available"] = False
                    task["resume_reason"] = "Không xác minh được toàn bộ worker group khi shutdown."
                self._append_log(task["task_id"], f"Worker cleanup deferred: {exc}")
            monitor = task.get("monitor")
            if monitor and monitor is not threading.current_thread():
                monitor.join()
            if monitor is None or monitor.is_alive():
                for original_url in list(task.get("pending_urls", ())):
                    self.coordinator.release_original_url(task["collection_id"], original_url)
                task.get("pending_urls", set()).clear()
                self.coordinator.suspend(task["collection_id"])
                with self.lock:
                    task["status"] = "INTERRUPTED"
                    task["finished_at"] = None
                    task["recovery"] = True
                    task["resume_available"] = True
                    task["process"] = None
                    task["revision"] += 1
                self._checkpoint_update(task)
        with self.lock:
            self.process = None
            self.task_id = None
        self._checkpoint_jobs.join()
        self._checkpoint_jobs_stop.set()
        self._checkpoint_jobs.put(None)
        candidate_thread = getattr(self, "_candidate_checkpoint_thread", None)
        if candidate_thread and candidate_thread is not threading.current_thread():
            candidate_thread.join()
