"""IPC capture worker for the official six-table Collection runtime."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import sys
import time

from backend.modules.collection.playwright.collector import PlaywrightCollector
from backend.modules.collection.playwright.runner import run_cycle
from backend.modules.collection.playwright.store import (
    MAX_CAPTURE_METADATA_BYTES, bounded_capture_metadata,
)
from backend.modules.collection.live_check.store import LiveCheckStore


MAX_METADATA_BYTES = MAX_CAPTURE_METADATA_BYTES
STATUSES = ("SUCCESS", "PARTIAL", "FAILED", "TIMEOUT")


def emit(value: dict) -> None:
    sys.stdout.write(json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n")
    sys.stdout.flush()


def bounded_metadata(value: dict) -> dict:
    """Retain the original helper API over the current bounded metadata logic."""
    return bounded_capture_metadata(value, MAX_METADATA_BYTES)


class QuietProgress:
    def __init__(self, state, _interval):
        self.state = state

    def activity(self, _delta):
        pass

    def result(self, _status):
        pass

    def close(self):
        pass


class CoreCaptureStore:
    """RAM-only URL queue; final results travel to the parent over stdout IPC."""

    def __init__(self, task_id: str, collection_id: int, candidates: list[dict], config: dict,
                 *, trusted_safe: bool = False):
        self.task_id = task_id
        self.collection_id = collection_id
        self.config = config
        self.trusted_safe = trusted_safe
        self.rows = []
        self.candidate_by_id = {}
        for index, candidate in enumerate(candidates, start=1):
            # Artifact directory IDs are namespacing tokens, not Sample identities.
            token = collection_id * 1_000_000 + index
            row = {"id": token, "capture_url": candidate.get("capture_url", candidate["original_url"]),
                   "candidate": candidate}
            self.rows.append(row)
            self.candidate_by_id[token] = candidate
        self.state = {
            "version": 1,
            "config": config,
            "selected": len(self.rows),
            "completed": 0,
            "counts": dict.fromkeys(STATUSES, 0),
        }

    def load(self, cycle):
        if cycle != self.task_id:
            raise ValueError("Unknown in-memory capture task")
        return cycle, self.state

    def pending(self, cycle, cursor=0, limit=12):
        if cycle != self.task_id:
            raise ValueError("Unknown in-memory capture task")
        return [row for row in self.rows if row["id"] > cursor][:limit]

    def save_batch(self, cycle, results):
        if cycle != self.task_id:
            raise ValueError("Unknown in-memory capture task")
        for row, result in results:
            bundle = result["bundle"]
            candidate = row["candidate"]
            names = set(bundle.files)
            has_research_artifact = bool({"page.html", "dom.json"} & names)
            if has_research_artifact:
                if self.trusted_safe:
                    from backend.modules.collection.playwright.safe_storage import sanitize_bundle
                    sanitize_bundle(bundle)
                final_url = result.get("final_url")
                errors = result.get("errors") or {}
                if self.trusted_safe:
                    from backend.modules.collection.playwright.safe_storage import redact_text, redact_url
                    final_url = redact_url(final_url) if final_url else None
                    errors = redact_text(json.dumps(errors, ensure_ascii=False, separators=(",", ":")))
                metadata = bounded_metadata({
                    "capture_status": result.get("capture_status"),
                    "final_url": final_url,
                    "navigation_status": result.get("navigation_status"),
                    "navigation_success": result.get("navigation_success"),
                    "error_reason": errors,
                    "elapsed": result.get("elapsed"),
                    "timings_ms": result.get("timings_ms"),
                    "evidence_quality": result.get("evidence_quality", {}),
                    "capture_diagnostics": result.get("capture_diagnostics", {}),
                    "navigation_recovery": result.get("navigation_recovery"),
                    "targeted_high_fidelity": result.get("targeted_high_fidelity"),
                    "discovery": candidate.get("metadata", {}),
                    "review_label_writes": False if self.trusted_safe else None,
                    "stage_mutations": False if self.trusted_safe else None,
                    "stage_d_include_automatic": False if self.trusted_safe else None,
                })
                encoded = json.dumps(metadata, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
                bundle.write("metadata.json", encoded, MAX_METADATA_BYTES)
                paths = bundle.publish(row["id"])
                artifacts = {
                    "html_path": paths.get("page.html"),
                    "dom_path": paths.get("dom.json"),
                    "text_path": paths.get("text.txt"),
                    "screenshot_path": paths.get("screenshot.png"),
                    "metadata_path": paths.get("metadata.json"),
                }
                sample = {
                    "normalized_url": candidate["normalized_url"],
                    "hostname": candidate["hostname"],
                    "registered_domain": candidate.get("registered_domain"),
                    "artifacts": artifacts,
                    "collected_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                }
            else:
                if bundle.files:
                    bundle.discard()
                else:
                    bundle.discard_empty()
                sample = None

            errors = result.get("errors") or {}
            error = None
            if sample is None or errors or result.get("capture_status") != "SUCCESS":
                code = result.get("capture_status") or ("CANCELLED" if result.get("cancelled") else "FAILED")
                error_message = json.dumps(errors, ensure_ascii=False, separators=(",", ":"))[:4000] or None
                if self.trusted_safe and error_message:
                    from backend.modules.collection.playwright.safe_storage import redact_text
                    error_message = redact_text(error_message)[:4000]
                error = {
                    "error_stage": "CAPTURE",
                    "error_code": str(code)[:80],
                    "error_message": error_message,
                    "http_status": result.get("navigation_status") if isinstance(result.get("navigation_status"), int) else None,
                }
            emit({"type": "capture_result", "task_id": self.task_id,
                  "collection_id": self.collection_id, "original_url": candidate["original_url"],
                  "stored_original_url": candidate.get("stored_original_url", candidate["original_url"]),
                  "sample": sample, "error": error,
                  "capture_status": result.get("capture_status"),
                  "elapsed": result.get("elapsed", 0)})
            self.state["completed"] += 1
            status = result.get("capture_status")
            if status in self.state["counts"]:
                self.state["counts"][status] += 1

    def finish(self, cycle, elapsed, interrupted=False):
        if cycle != self.task_id:
            raise ValueError("Unknown in-memory capture task")
        self.state["elapsed"] = elapsed
        self.state["interrupted"] = bool(interrupted)
        emit({"type": "worker_finished", "task_id": self.task_id,
              "collection_id": self.collection_id, "completed": self.state["completed"],
              "selected": self.state["selected"], "counts": self.state["counts"],
              "interrupted": bool(interrupted)})
        return {"completed": self.state["completed"], "selected": self.state["selected"],
                "counts": dict(self.state["counts"]), "elapsed": elapsed}


class CoreLiveProgress:
    """Bounded progress events for the parent TaskService over stdout IPC."""

    def __init__(self, task_id: str, state: dict, _interval: float):
        self.task_id = task_id
        self.selected = state["selected"]
        self.completed = state["completed"]
        self.counts = dict(state["counts"])
        self.phase_name = "STARTING"
        self.last_emit = 0.0

    def _emit(self, force: bool = False):
        now = time.monotonic()
        if force or now - self.last_emit >= 0.5:
            emit({"type": "live_check_progress", "task_id": self.task_id,
                  "phase": self.phase_name, "selected": self.selected,
                  "completed": self.completed, "counts": self.counts})
            self.last_emit = now

    def phase(self, status: str):
        self.phase_name = status
        self._emit(force=True)

    def worker_activity(self, _group: int, _delta: int):
        pass

    def result(self, status: str):
        self.completed += 1
        self.counts[status] += 1
        if self.completed % 16 == 0:
            self._emit()

    def close(self):
        self._emit(force=True)


async def run(payload: dict) -> None:
    artifact_root = Path(payload["artifact_root"]).resolve()
    config = json.loads(Path(__file__).with_name("config.json").read_text(encoding="utf-8"))
    config["collection_run_id"] = str(payload["collection_id"])
    config["check_id"] = "core-" + payload["task_id"]
    config["concurrent_contexts"] = int(payload["capture_workers"])
    config["batch_size"] = max(1, min(12, int(payload["capture_workers"]) * 2))
    trusted_safe = payload.get("collection_type") == "Trusted Safe"
    if trusted_safe:
        config.update(concurrent_contexts=1, batch_size=1, locale="vi-VN",
                      timezone_id="Asia/Ho_Chi_Minh", device_scale_factor=1)
    live_config = json.loads((Path(__file__).parent.parent / "live_check" / "config.json")
                             .read_text(encoding="utf-8"))
    if payload.get("phase") == "CAPTURE":
        candidates = payload["candidates"]
    else:
        live_store = LiveCheckStore(payload["task_id"], payload["candidates"], live_config)
        from backend.modules.collection.live_check.runner import run_cycle as run_live_check
        live_summary = await run_live_check(
            live_store,
            payload["task_id"],
            progress_factory=lambda state, interval: CoreLiveProgress(payload["task_id"], state, interval),
        )
        if live_summary.get("interrupted"):
            return
        live_counts = dict(live_store.state["counts"])
        candidates = [candidate for candidate in payload["candidates"]
                      if candidate.get("capture_url")]
        emit({"type": "live_check_finished", "task_id": payload["task_id"],
              "selected": live_store.state["selected"],
              "completed": live_store.state["completed"], "counts": live_counts,
              "capture_selected": len(candidates),
              "live_urls": [candidate["original_url"] for candidate in candidates],
              "capture_urls": [{"original_url": candidate["original_url"],
                                "capture_url": candidate.get("capture_url", candidate["original_url"])}
                               for candidate in candidates]})
    store = CoreCaptureStore(payload["task_id"], payload["collection_id"], candidates,
                             config, trusted_safe=trusted_safe)
    parent_pid = payload.get("parent_pid")
    parent_start = payload.get("parent_start_time")

    async def watch_parent():
        if not isinstance(parent_pid, int) or parent_pid <= 1 or os.getpgrp() != os.getpid():
            return
        while True:
            await asyncio.sleep(1)
            try:
                with open(f"/proc/{parent_pid}/stat", "r", encoding="ascii") as stream:
                    stat = stream.read()
                close = stat.rfind(")")
                start_time = stat[close + 2:].split()[19]
            except (FileNotFoundError, IndexError, OSError):
                start_time = None
            if start_time is None or (parent_start is not None and start_time != str(parent_start)):
                # The worker owns this process group; terminating it also reaps
                # Chromium descendants after an abrupt backend exit.
                try:
                    os.killpg(os.getpgrp(), signal.SIGTERM)
                except ProcessLookupError:
                    pass
                return

    watcher = asyncio.create_task(watch_parent(), name="viphish-parent-watch")
    try:
        if not candidates:
            store.finish(payload["task_id"], 0.0)
            return
        async with PlaywrightCollector(config, artifact_root) as collector:
            if trusted_safe:
                class PacedCollector:
                    def __init__(self, inner):
                        self.inner = inner
                        self.browser = inner.browser
                        self.last_by_domain = {}

                    async def capture(self, row):
                        candidate = store.candidate_by_id[row["id"]]
                        domain = candidate.get("registered_domain") or candidate["hostname"]
                        previous = self.last_by_domain.get(domain)
                        if previous is not None:
                            delay = 3.0 - (time.monotonic() - previous)
                            if delay > 0:
                                await asyncio.sleep(delay)
                        result = await self.inner.capture(row)
                        self.last_by_domain[domain] = time.monotonic()
                        return result

                await run_cycle(store, payload["task_id"], PacedCollector(collector),
                                progress_factory=QuietProgress)
            else:
                await run_cycle(store, payload["task_id"], collector, progress_factory=QuietProgress)
    finally:
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        asyncio.run(run(payload))
        return 0
    except KeyboardInterrupt:
        return 130
    except BaseException as exc:
        emit({"type": "worker_error", "error": type(exc).__name__, "message": str(exc)[:1000]})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
