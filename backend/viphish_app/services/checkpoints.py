"""Atomic, file-backed checkpoints for unfinished ViPhish Collections."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import threading
from datetime import datetime, timezone
from typing import Any, Iterable


SCHEMA_VERSION = 1
MAX_MANIFEST_BYTES = 128 * 1024 * 1024
MAX_MANIFEST_ROWS = 100_000
_COLLECTION_DIR = re.compile(r"collection_([1-9][0-9]*)\Z")
_TASK_ID = re.compile(r"[a-f0-9]{32}\Z")
_MANIFEST = re.compile(r"candidates_([a-f0-9]{64})\.jsonl\Z")
_TERMINAL = {"COMPLETED", "PARTIAL", "STOPPED", "CANCELLED", "FAILED", "ENDED"}


class CheckpointError(RuntimeError):
    """Raised when checkpoint state cannot be safely read or written."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class CollectionCheckpointManager:
    """Persist task snapshots and immutable candidate-manifest generations.

    The in-memory index is loaded once. Every state/metadata replacement is
    atomic, and the index is never made to reference a state file that has not
    already been written successfully.
    """

    def __init__(self, root: str | Path):
        supplied_root = Path(root).expanduser()
        if supplied_root.is_symlink():
            raise CheckpointError("Checkpoint root cannot be a symlink")
        self.root = supplied_root.absolute().resolve()
        self.metadata_path = self.root / "metadata.json"
        self._lock = threading.RLock()
        self._entries: dict[int, dict[str, Any]] = {}
        self.load_error: str | None = None
        self.load()

    @staticmethod
    def _json_bytes(value: Any) -> bytes:
        try:
            return (json.dumps(value, ensure_ascii=False, allow_nan=False,
                               separators=(",", ":")) + "\n").encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise CheckpointError(f"Checkpoint contains non-JSON data: {exc}") from exc

    def _ensure_root(self) -> None:
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.root.is_symlink() or not self.root.is_dir():
            raise CheckpointError("Checkpoint root is not a safe directory")
        try:
            self.root.chmod(0o700)
        except OSError:
            pass

    def _collection_dir(self, collection_id: int) -> Path:
        if type(collection_id) is not int or collection_id <= 0:
            raise CheckpointError("Invalid Collection ID in checkpoint")
        path = self.root / f"collection_{collection_id}"
        if path.is_symlink():
            raise CheckpointError("Checkpoint Collection path cannot be a symlink")
        try:
            path.resolve().relative_to(self.root)
        except ValueError as exc:
            raise CheckpointError("Checkpoint Collection path escapes its root") from exc
        return path

    def discovery_checkpoint_directory(self, collection_id: int) -> Path:
        return self._collection_dir(collection_id) / "discovery"

    def _atomic_replace(self, path: Path, content: bytes) -> None:
        self._ensure_root()
        if path.parent != self.root:
            if path.parent.is_symlink():
                raise CheckpointError("Checkpoint directory cannot be a symlink")
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                path.parent.resolve().relative_to(self.root)
            except ValueError as exc:
                raise CheckpointError("Checkpoint path escapes its root") from exc
            try:
                path.parent.chmod(0o700)
            except OSError:
                pass
        fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        temporary_path = Path(temporary)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary_path, path)
            directory_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            temporary_path.unlink(missing_ok=True)
            raise

    def _write_metadata(self) -> None:
        rows = sorted((dict(value) for value in self._entries.values()),
                      key=lambda item: item["collection_id"])
        metadata = {"schema_version": SCHEMA_VERSION, "updated_at": _utc_now(),
                    "total": len(rows), "collections": rows}
        self._atomic_replace(self.metadata_path, self._json_bytes(metadata))

    def _read_state_file(self, collection_id: int) -> dict[str, Any] | None:
        directory = self._collection_dir(collection_id)
        state_path = directory / "state.json"
        if directory.is_symlink() or state_path.is_symlink() or not state_path.is_file():
            return None
        try:
            if state_path.stat().st_size > 8 * 1024 * 1024:
                return None
        except OSError:
            return None
        try:
            value = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return None
        if (not isinstance(value, dict) or value.get("schema_version") != SCHEMA_VERSION
                or not isinstance(value.get("task"), dict)):
            return None
        task = value["task"]
        if (type(task.get("collection_id")) is not int
                or task.get("collection_id") != collection_id
                or not isinstance(task.get("task_id"), str)
                or not _TASK_ID.fullmatch(task["task_id"])):
            return None
        return value

    def load(self) -> dict[str, Any]:
        """Load the aggregate index once, recovering complete unindexed states."""
        with self._lock:
            self._entries = {}
            self.load_error = None
            metadata_present = self.metadata_path.exists()
            if self.metadata_path.is_symlink():
                raise CheckpointError("Checkpoint metadata cannot be a symlink")
            if metadata_present:
                try:
                    metadata = json.loads(self.metadata_path.read_text(encoding="utf-8"))
                except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                    metadata = {}
                    self.load_error = f"Could not read checkpoint metadata: {type(exc).__name__}"
                if isinstance(metadata, dict) and metadata.get("schema_version") == SCHEMA_VERSION:
                    rows = metadata.get("collections", [])
                    if isinstance(rows, list):
                        for row in rows:
                            if not isinstance(row, dict):
                                continue
                            collection_id = row.get("collection_id")
                            task_id = row.get("task_id")
                            path = row.get("checkpoint_path")
                            if (type(collection_id) is int and collection_id > 0
                                    and isinstance(task_id, str) and _TASK_ID.fullmatch(task_id)
                                    and path == f"collection_{collection_id}"):
                                self._entries[collection_id] = {
                                    "schema_version": SCHEMA_VERSION,
                                    "collection_id": collection_id,
                                    "task_id": task_id,
                                    "status": str(row.get("status") or "INTERRUPTED"),
                                    "checkpoint_path": path,
                                    "updated_at": str(row.get("updated_at") or ""),
                                }
                elif metadata:
                    self.load_error = "Unsupported checkpoint metadata schema"
            recovered_orphans = False
            metadata_changed = False
            if self.root.is_dir() and not self.root.is_symlink():
                for directory in self.root.iterdir():
                    match = _COLLECTION_DIR.fullmatch(directory.name)
                    if not match or directory.is_symlink():
                        continue
                    collection_id = int(match.group(1))
                    if collection_id in self._entries:
                        continue
                    state = self._read_state_file(collection_id)
                    if state is None:
                        continue
                    task = state["task"]
                    self._entries[collection_id] = self._entry(
                        collection_id, task["task_id"], task.get("status", "INTERRUPTED")
                    )
                    recovered_orphans = True
            for collection_id, entry in list(self._entries.items()):
                state = self._read_state_file(collection_id)
                if state is not None:
                    task = state["task"]
                    if task.get("task_id") == entry["task_id"]:
                        status = str(task.get("status") or entry["status"])
                        updated_at = str(state.get("updated_at") or entry["updated_at"])
                        if status != entry["status"] or updated_at != entry["updated_at"]:
                            metadata_changed = True
                        entry["status"] = status
                        entry["updated_at"] = updated_at
            if recovered_orphans or metadata_changed:
                self._write_metadata()
            return {"schema_version": SCHEMA_VERSION,
                    "collections": [dict(value) for value in self._entries.values()],
                    "load_error": getattr(self, "load_error", None)}

    @staticmethod
    def _entry(collection_id: int, task_id: str, status: str) -> dict[str, Any]:
        if type(collection_id) is not int or collection_id <= 0:
            raise CheckpointError("Invalid Collection ID")
        if not isinstance(task_id, str) or not _TASK_ID.fullmatch(task_id):
            raise CheckpointError("Invalid Task ID")
        return {"schema_version": SCHEMA_VERSION, "collection_id": collection_id,
                "task_id": task_id, "status": str(status),
                "checkpoint_path": f"collection_{collection_id}", "updated_at": _utc_now()}

    def _write_state(self, collection_id: int, task: dict[str, Any],
                     manifest: dict[str, Any] | None) -> str:
        updated_at = _utc_now()
        state = {"schema_version": SCHEMA_VERSION, "updated_at": updated_at,
                 "task": task, "manifest": manifest}
        path = self._collection_dir(collection_id) / "state.json"
        self._atomic_replace(path, self._json_bytes(state))
        return updated_at

    def _write_manifest(self, collection_id: int, candidates: Iterable[dict]) -> dict[str, Any]:
        directory = self._collection_dir(collection_id)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.is_symlink():
            raise CheckpointError("Checkpoint Collection path cannot be a symlink")
        digest = hashlib.sha256()
        count = 0
        total_bytes = 0
        fd, temporary = tempfile.mkstemp(prefix=".candidates.", suffix=".tmp", dir=directory)
        temporary_path = Path(temporary)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                for candidate in candidates:
                    if not isinstance(candidate, dict):
                        raise CheckpointError("Candidate manifest row must be an object")
                    line = self._json_bytes(candidate)
                    total_bytes += len(line)
                    if total_bytes > MAX_MANIFEST_BYTES or count >= MAX_MANIFEST_ROWS:
                        raise CheckpointError("Candidate manifest exceeds the supported size")
                    stream.write(line)
                    digest.update(line)
                    count += 1
                stream.flush()
                os.fsync(stream.fileno())
            hexdigest = digest.hexdigest()
            filename = f"candidates_{hexdigest}.jsonl"
            destination = directory / filename
            if destination.is_symlink():
                raise CheckpointError("Candidate manifest cannot be a symlink")
            if destination.exists():
                try:
                    if destination.stat().st_size > MAX_MANIFEST_BYTES:
                        raise CheckpointError("Existing candidate manifest exceeds the supported size")
                    existing_digest = hashlib.sha256(destination.read_bytes()).hexdigest()
                except OSError as exc:
                    raise CheckpointError("Existing candidate manifest cannot be verified") from exc
                if existing_digest != hexdigest:
                    raise CheckpointError("Existing candidate manifest failed its digest check")
                temporary_path.unlink(missing_ok=True)
            else:
                os.replace(temporary_path, destination)
            directory_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
            return {"path": filename, "count": count, "sha256": hexdigest, "complete": True}
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            temporary_path.unlink(missing_ok=True)
            raise

    def register(self, task: dict[str, Any], candidates: Iterable[dict] | None = None) -> dict[str, Any]:
        collection_id, task_id = task.get("collection_id"), task.get("task_id")
        entry = self._entry(collection_id, task_id, task.get("status", "RUNNING"))
        with self._lock:
            current = self._entries.get(collection_id)
            if current is not None and current["task_id"] != task_id:
                raise CheckpointError("Collection ID is already registered to another Task")
            manifest = self._write_manifest(collection_id, candidates) if candidates is not None else None
            entry["updated_at"] = self._write_state(collection_id, task, manifest)
            self._entries[collection_id] = entry
            self._write_metadata()
            return dict(manifest or {})

    def update(self, task: dict[str, Any]) -> None:
        collection_id = task.get("collection_id")
        with self._lock:
            entry = self._entries.get(collection_id)
            if entry is None or entry["task_id"] != task.get("task_id"):
                raise CheckpointError("Task is not registered for checkpointing")
            existing = self._read_state_file(collection_id)
            if existing is None:
                raise CheckpointError("Existing checkpoint state is missing or invalid")
            manifest = existing.get("manifest")
            updated_at = self._write_state(collection_id, task, manifest)
            entry["status"] = str(task.get("status") or entry["status"])
            entry["updated_at"] = updated_at
            self._write_metadata()

    def save_snapshot(self, task: dict[str, Any]) -> None:
        """Named entry point for periodic progress snapshots."""
        self.update(task)

    def save_candidates(self, task: dict[str, Any], candidates: Iterable[dict]) -> dict[str, Any]:
        collection_id = task.get("collection_id")
        with self._lock:
            entry = self._entries.get(collection_id)
            if entry is None or entry["task_id"] != task.get("task_id"):
                raise CheckpointError("Task is not registered for checkpointing")
            manifest = self._write_manifest(collection_id, candidates)
            updated_at = self._write_state(collection_id, task, manifest)
            entry["status"] = str(task.get("status") or entry["status"])
            entry["updated_at"] = updated_at
            self._write_metadata()
            return dict(manifest)

    def load_collection(self, collection_id: int) -> dict[str, Any] | None:
        with self._lock:
            entry = self._entries.get(collection_id)
            if entry is None:
                return None
            state = self._read_state_file(collection_id)
            if state is None or state["task"].get("task_id") != entry["task_id"]:
                return {"task": None, "manifest": None, "error": "Checkpoint state is missing or invalid"}
            return state

    def read_candidates(self, collection_id: int) -> list[dict[str, Any]]:
        state = self.load_collection(collection_id)
        manifest = state.get("manifest") if state else None
        if not isinstance(manifest, dict) or manifest.get("complete") is not True:
            raise CheckpointError("Candidate manifest is incomplete")
        filename = manifest.get("path")
        match = _MANIFEST.fullmatch(filename) if isinstance(filename, str) else None
        if match is None or match.group(1) != manifest.get("sha256"):
            raise CheckpointError("Candidate manifest path or digest is invalid")
        directory = self._collection_dir(collection_id)
        path = directory / filename
        if directory.is_symlink() or path.is_symlink() or not path.is_file():
            raise CheckpointError("Candidate manifest is missing or unsafe")
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise CheckpointError("Candidate manifest cannot be read") from exc
        if size > MAX_MANIFEST_BYTES:
            raise CheckpointError("Candidate manifest exceeds the supported size")
        digest = hashlib.sha256()
        rows: list[dict[str, Any]] = []
        total_bytes = 0
        try:
            with path.open("rb") as stream:
                for line in stream:
                    total_bytes += len(line)
                    if total_bytes > MAX_MANIFEST_BYTES or len(rows) >= MAX_MANIFEST_ROWS:
                        raise CheckpointError("Candidate manifest exceeds the supported size")
                    digest.update(line)
                    value = json.loads(line)
                    if not isinstance(value, dict):
                        raise CheckpointError("Candidate manifest row is invalid")
                    rows.append(value)
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise CheckpointError("Candidate manifest cannot be read") from exc
        if len(rows) != manifest.get("count") or digest.hexdigest() != manifest.get("sha256"):
            raise CheckpointError("Candidate manifest failed its completeness check")
        return rows

    def list_recoverable(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(entry) for entry in sorted(self._entries.values(),
                                                   key=lambda item: item["collection_id"])]

    def reconcile(self, terminal_collection_ids: Iterable[int] = ()) -> list[dict[str, Any]]:
        """Remove entries only when the caller confirms terminal SQLite rows."""
        terminal = set(terminal_collection_ids)
        for collection_id in terminal:
            self.finalize(collection_id, "COMPLETED", database_terminal=True)
        return self.list_recoverable()

    def finalize(self, collection_id: int, status: str, *, database_terminal: bool) -> bool:
        if not database_terminal or status not in _TERMINAL:
            raise CheckpointError("Checkpoint cleanup requires confirmed terminal Collection state")
        with self._lock:
            entry = self._entries.pop(collection_id, None)
            try:
                self._write_metadata()
            except BaseException:
                if entry is not None:
                    self._entries[collection_id] = entry
                raise
            directory = self._collection_dir(collection_id)
            if directory.exists() and not directory.is_symlink():
                shutil.rmtree(directory)
            return entry is not None

    def remove(self, collection_id: int, status: str, *, database_terminal: bool) -> bool:
        """Remove a checkpoint only after the caller confirms SQLite terminal state."""
        return self.finalize(collection_id, status, database_terminal=database_terminal)
