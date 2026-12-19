"""Official RAM TaskService, IPC and API integration tests with local fixtures."""

import io
import json
import csv
import queue
import subprocess
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from pathlib import Path
from unittest.mock import patch

from backend.core.database.research_core import CollectionCoordinator, ResearchCoreDatabase
from backend.repositories.research_core import ResearchCoreRepository
from backend.viphish_app.api import handler
from backend.viphish_app.services.tasks import TaskService
from backend.modules.collection.playwright.safe_storage import redact_url


class FakeInput:
    def __init__(self, process):
        self.process = process
        self.value = ""

    def write(self, value):
        self.value += value

    def flush(self):
        pass

    def close(self):
        payload = json.loads(self.value)
        candidate = payload["candidates"][0]
        events = [
            {"type": "live_check_finished", "task_id": payload["task_id"],
             "selected": 1, "completed": 1,
             "counts": {"LIVE": 1, "DEAD": 0, "BLOCKED": 0, "TIMEOUT": 0,
                        "UNKNOWN": 0, "UNSAFE": 0},
             "capture_selected": 1, "live_urls": [candidate["original_url"]]},
            {"type": "capture_result", "task_id": payload["task_id"],
             "collection_id": payload["collection_id"],
             "original_url": candidate["original_url"],
             "stored_original_url": candidate.get("stored_original_url", candidate["original_url"]),
             "sample": {"normalized_url": candidate["normalized_url"],
                        "hostname": candidate["hostname"],
                        "registered_domain": candidate.get("registered_domain"),
                        "artifacts": {"html_path": "page.html"}},
             "error": None, "capture_status": "SUCCESS"},
            {"type": "worker_finished", "task_id": payload["task_id"],
             "collection_id": payload["collection_id"], "completed": 1,
             "selected": 1, "counts": {"SUCCESS": 1}, "interrupted": False},
        ]
        self.process.stdout = io.StringIO("".join(json.dumps(event) + "\n" for event in events))


class FakeDiscoveryInput:
    def __init__(self, process):
        self.process = process
        self.value = ""

    def write(self, value):
        self.value += value

    def flush(self):
        pass

    def close(self):
        payload = json.loads(self.value)
        event = {"type": "discovery_candidates", "task_id": payload["task_id"],
                 "candidates": [{"original_url": "https://www.example.com/discovered",
                                 "normalized_url": "https://www.example.com/discovered",
                                 "hostname": "www.example.com",
                                 "metadata": {"provider": "fixture"}}],
                 "summary": {"source": "blacklist", "selected": 1}}
        self.process.stdout = io.StringIO(json.dumps(event) + "\n")


class FakeProcess:
    pid = 987654321

    def __init__(self):
        self.returncode = None
        self.stdout = io.StringIO()
        self.stdin = FakeInput(self)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.returncode = 0
        return 0


class FakeDiscoveryProcess(FakeProcess):
    def __init__(self):
        self.returncode = None
        self.stdout = io.StringIO()
        self.stdin = FakeDiscoveryInput(self)


class ControlledOutput:
    _END = object()

    def __init__(self):
        self.values = queue.Queue()

    def __iter__(self):
        return self

    def __next__(self):
        value = self.values.get()
        if value is self._END:
            raise StopIteration
        return value

    def finish(self):
        self.values.put(self._END)


class ControlledInput:
    def __init__(self, _process):
        self.payload = ""

    def write(self, value):
        self.payload += value

    def flush(self):
        pass

    def close(self):
        json.loads(self.payload)


class ControlledProcess:
    pid = 987654321

    def __init__(self):
        self.returncode = None
        self.finished = threading.Event()
        self.stdout = ControlledOutput()
        self.stdin = ControlledInput(self)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if not self.finished.wait(timeout):
            raise subprocess.TimeoutExpired("controlled-worker", timeout)
        return self.returncode

    def complete(self, code=0):
        self.returncode = code
        self.stdout.finish()
        self.finished.set()


class OfficialTaskRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-task-runtime-")
        self.root = Path(self.temp.name)
        self.artifacts = self.root / "captures"
        self.artifacts.mkdir()
        (self.artifacts / "page.html").write_text(
            "<html><body>Local integration fixture.</body></html>", encoding="utf-8"
        )
        self.database = ResearchCoreDatabase.create_new(
            self.root / "research.db", self.artifacts, ["URLScan", "Blacklist", "Trusted Safe"]
        )
        self.repository = ResearchCoreRepository(self.database)
        self.coordinator = CollectionCoordinator(self.database, self.root / "active.lock")
        self.tasks = TaskService(self.coordinator, self.artifacts, self.root)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler(
            self.repository, None, self.coordinator, self.tasks
        ))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tasks.shutdown()
        self.repository.close()
        self.temp.cleanup()

    def request(self, path, payload=None, method="GET"):
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {"Origin": self.base} if method != "GET" else {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urlopen(request, timeout=5) as response:
                raw = response.read()
                return response.status, json.loads(raw)
        except HTTPError as response:
            return response.code, json.loads(response.read())

    def test_task_service_rejects_f0_for_discovery_and_capture(self):
        with self.assertRaisesRegex(ValueError, "fixed historical"):
            self.tasks.start("F0", "blocked", [
                {"original_url": "https://www.example.com/"},
            ])
        with self.assertRaisesRegex(ValueError, "fixed historical"):
            self.tasks.start_discovery("F0", "blocked", {
                "source": "urlscan", "start": "2026-12-01T00:00:00Z",
                "end": "2026-12-02T00:00:00Z", "request_budget": 2,
                "max_candidates": 1,
            })
        self.assertEqual(self.repository.collections()["total"], 0)
        self.assertEqual(self.tasks.list()["items"], [])

    def test_start_ipc_capture_sample_and_sse_use_ram_task_state(self):
        fake = FakeProcess()
        with patch("backend.viphish_app.services.tasks.subprocess.Popen", return_value=fake):
            status, created = self.request("/api/tasks/start", {
                "collection_type": "URLScan", "name": "local IPC integration",
                "capture_workers": 6,
                "candidates": [{"original_url": "https://www.example.com/login"}],
            }, "POST")
        self.assertEqual(status, 202)
        self.assertEqual(created["collection_id"], 1)
        self.assertEqual(created["capture_workers"], 6)
        self.assertEqual(json.loads(fake.stdin.value)["capture_workers"], 6)
        deadline = time.monotonic() + 3
        current = self.tasks.get(created["task_id"])
        while current["status"] in ("RUNNING", "PAUSED", "STOPPING", "CANCELLING") and time.monotonic() < deadline:
            time.sleep(.01)
            current = self.tasks.get(created["task_id"])
        self.assertEqual(current["status"], "COMPLETED", current)
        self.assertEqual(current["sample_count"], 1)
        self.assertEqual(self.repository.collection(1)["sample_count"], 1)
        self.assertFalse((self.root / "viphish_app.db").exists())

        listed_status, listed = self.request("/api/tasks?limit=20")
        self.assertEqual(listed_status, 200)
        self.assertEqual(listed["items"][0]["task_id"], created["task_id"])
        event_status, event = self.request(f"/api/tasks/{created['task_id']}")
        self.assertEqual(event_status, 200)
        self.assertEqual(event["status"], "COMPLETED")

    def test_capture_workers_are_validated_per_task_and_default_to_four(self):
        invalid_values = (0, 3, 9, 10, -1, 4.5, "4", "invalid", None, True)
        for value in range(4, 9):
            self.assertEqual(TaskService._validate_capture_workers(value), value)
        body = {
            "collection_type": "URLScan", "name": "invalid worker fixture",
            "candidates": [{"original_url": "https://workers.example.com/invalid"}],
        }
        for value in invalid_values:
            status, _ = self.request("/api/tasks/start", {**body, "capture_workers": value}, "POST")
            self.assertEqual(status, 400, value)
            with self.assertRaisesRegex(ValueError, "integer from 4 to 8"):
                self.tasks.start("URLScan", "invalid worker fixture", body["candidates"],
                                 capture_workers=value)

        discovery = {
            "source": "urlscan", "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z", "request_budget": 2, "max_candidates": 1,
        }
        for value in invalid_values:
            with self.assertRaisesRegex(ValueError, "integer from 4 to 8"):
                self.tasks.start_discovery("URLScan", "invalid discovery workers", discovery,
                                           capture_workers=value)
        self.assertEqual(self.repository.collections()["total"], 0)
        self.assertIsNone(self.coordinator.active_collection_id)

        first, second = FakeProcess(), FakeProcess()
        with patch("backend.viphish_app.services.tasks.subprocess.Popen", side_effect=[first, second]):
            status, eight = self.request("/api/tasks/start", {
                **body, "name": "eight worker fixture", "capture_workers": 8,
                "candidates": [{"original_url": "https://workers.example.com/eight"}],
            }, "POST")
            self.assertEqual(status, 202)
            self.assertEqual(eight["capture_workers"], 8)
            self.assertEqual(json.loads(first.stdin.value)["capture_workers"], 8)
            self.assertNotIn("capture_workers", self.repository.collection(eight["collection_id"]))
            deadline = time.monotonic() + 3
            current = self.tasks.get(eight["task_id"])
            while current["status"] in self.tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
                time.sleep(.01)
                current = self.tasks.get(eight["task_id"])
            self.assertEqual(current["status"], "COMPLETED", current)

            status, defaulted = self.request("/api/tasks/start", {
                "collection_type": "URLScan", "name": "default worker fixture",
                "candidates": [{"original_url": "https://workers.example.com/default"}],
            }, "POST")
            self.assertEqual(status, 202)
            self.assertEqual(defaulted["capture_workers"], 4)
            self.assertEqual(json.loads(second.stdin.value)["capture_workers"], 4)
            deadline = time.monotonic() + 3
            current = self.tasks.get(defaulted["task_id"])
            while current["status"] in self.tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
                time.sleep(.01)
                current = self.tasks.get(defaulted["task_id"])
            self.assertEqual(current["status"], "COMPLETED", current)

        self.assertFalse(hasattr(self.tasks, "default_capture_workers"))
        self.assertEqual(self.request("/api/settings")[0], 404)
        self.assertEqual(self.request("/api/config")[0], 404)
        self.assertEqual(self.request("/api/settings/capture-workers")[0], 404)
        self.assertEqual(self.request("/api/settings/capture-workers", {"workers": 8}, "POST")[0], 404)

    def test_collection_api_passes_per_task_worker_count_through_capture_ipc(self):
        discovery, capture = FakeDiscoveryProcess(), FakeProcess()
        with patch("backend.viphish_app.services.tasks.subprocess.Popen", side_effect=[discovery, capture]):
            status, created = self.request("/api/tasks", {
                "source": "blacklist",
                "capture_workers": 7, "providers": ["openphish"],
                "collection_mode": "incremental", "max_unique_urls": 10,
            }, "POST")
            self.assertEqual(status, 202)
            self.assertEqual(created["capture_workers"], 7)
            self.assertEqual(json.loads(created["config_json"])["capture_workers"], 7)
            deadline = time.monotonic() + 3
            current = self.tasks.get(created["task_id"])
            while current["status"] in self.tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
                time.sleep(.01)
                current = self.tasks.get(created["task_id"])
        self.assertEqual(current["status"], "COMPLETED", current)
        self.assertEqual(json.loads(capture.stdin.value)["capture_workers"], 7)
        self.assertEqual(self.tasks.tasks[created["task_id"]]["capture_workers"], 7)

    def test_task_state_is_not_restored_after_service_restart(self):
        process = FakeProcess()
        with patch("backend.viphish_app.services.tasks.subprocess.Popen", return_value=process):
            task = self.tasks.start(
                "URLScan", "restart fixture",
                [{"original_url": "https://www.example.com/restart-fixture"}],
            )
        deadline = time.monotonic() + 3
        current = self.tasks.get(task["task_id"])
        while current["status"] in self.tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
            time.sleep(.01)
            current = self.tasks.get(task["task_id"])
        self.assertEqual(current["status"], "COMPLETED", current)
        self.assertEqual(self.repository.collection(task["collection_id"])["sample_count"], 1)

        self.tasks.shutdown()
        restarted = TaskService(self.coordinator, self.artifacts, self.root)
        try:
            self.assertEqual(restarted.list()["total"], 0)
            with self.assertRaises(KeyError):
                restarted.get(task["task_id"])
            self.assertEqual(self.repository.collection(task["collection_id"])["sample_count"], 1)
            self.assertIsNone(self.coordinator.active_collection_id)
            self.assertFalse((self.root / "viphish_app.db").exists())
        finally:
            restarted.shutdown()

    def test_start_rejects_local_targets_without_creating_a_collection(self):
        status, _ = self.request("/api/tasks/start", {
            "collection_type": "URLScan", "name": "unsafe fixture",
            "candidates": [{"original_url": "http://127.0.0.1/admin"}],
        }, "POST")
        self.assertEqual(status, 400)
        self.assertEqual(self.repository.collections()["total"], 0)
        self.assertIsNone(self.coordinator.active_collection_id)

    def test_pause_resume_stop_and_cancel_release_the_owned_collection(self):
        for index, (action, terminal) in enumerate((
            ("stop", "STOPPED"), ("cancel", "CANCELLED"),
        ), start=1):
            process = ControlledProcess()
            with patch("backend.viphish_app.services.tasks.subprocess.Popen", return_value=process), \
                 patch.object(TaskService, "_signal_owned") as send_signal:
                task = self.tasks.start(
                    "URLScan", f"control fixture {index}",
                    [{"original_url": f"https://control{index}.example.com/"}],
                    capture_workers=6,
                )
                self.assertEqual(self.tasks.pause(task["task_id"])["status"], "PAUSED")
                resumed = self.tasks.resume(task["task_id"])
                self.assertEqual(resumed["status"], "RUNNING")
                self.assertEqual(resumed["capture_workers"], 6)
                requested = getattr(self.tasks, action)(task["task_id"])
                self.assertEqual(requested["status"], "STOPPING" if action == "stop" else "CANCELLING")
                self.assertEqual(send_signal.call_count, 4)
                process.complete()
                deadline = time.monotonic() + 3
                current = self.tasks.get(task["task_id"])
                while current["status"] in self.tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
                    time.sleep(.01)
                    current = self.tasks.get(task["task_id"])
                self.assertEqual(current["status"], terminal, current)
                self.assertIsNone(self.coordinator.active_collection_id)

    def test_resume_api_rejects_worker_override_and_keeps_original_count(self):
        process = ControlledProcess()
        with patch("backend.viphish_app.services.tasks.subprocess.Popen", return_value=process), \
             patch.object(TaskService, "_signal_owned"):
            task = self.tasks.start(
                "URLScan", "resume worker fixture",
                [{"original_url": "https://resume.example.com/"}], capture_workers=6,
            )
            task_path = f"/api/task/{task['task_id']}"
            self.assertEqual(self.request(task_path + "/pause", {}, "POST")[0], 202)
            status, error = self.request(task_path + "/resume", {"capture_workers": 8}, "POST")
            self.assertEqual(status, 400)
            self.assertIn("Invalid task control request", error["error"])
            status, resumed = self.request(task_path + "/resume", {}, "POST")
            self.assertEqual(status, 202)
            self.assertEqual(resumed["capture_workers"], 6)
            self.assertEqual(json.loads(process.stdin.payload)["capture_workers"], 6)
            process.complete()
            deadline = time.monotonic() + 3
            current = self.tasks.get(task["task_id"])
            while current["status"] in self.tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
                time.sleep(.01)
                current = self.tasks.get(task["task_id"])
            self.assertIn(current["status"], ("COMPLETED", "FAILED"), current)

    def test_worker_crash_during_live_check_does_not_create_capture_errors(self):
        process = ControlledProcess()
        with patch("backend.viphish_app.services.tasks.subprocess.Popen", return_value=process):
            task = self.tasks.start(
                "URLScan", "crash fixture",
                [{"original_url": "https://crash.example.com/"}],
            )
            process.complete(17)
            deadline = time.monotonic() + 3
            current = self.tasks.get(task["task_id"])
            while current["status"] in self.tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
                time.sleep(.01)
                current = self.tasks.get(task["task_id"])

        self.assertEqual(current["status"], "FAILED", current)
        self.assertEqual(current["sample_count"], 0)
        self.assertEqual(current["error_count"], 0)
        errors = self.repository.errors(task["collection_id"], limit=10)
        self.assertEqual(errors["total"], 0)
        self.assertIsNone(self.coordinator.active_collection_id)

    def test_discovery_then_capture_stays_inside_one_collection(self):
        discovery, capture = FakeDiscoveryProcess(), FakeProcess()
        with patch("backend.viphish_app.services.tasks.subprocess.Popen",
                   side_effect=[discovery, capture]):
            task = self.tasks.start_discovery(
                "Blacklist", "provider discovery fixture",
                {"source": "blacklist", "providers": ["openphish"],
                 "mode": "incremental", "max_candidates": 10},
            )
            deadline = time.monotonic() + 3
            current = self.tasks.get(task["task_id"])
            while current["status"] in self.tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
                time.sleep(.01)
                current = self.tasks.get(task["task_id"])
        self.assertEqual(current["status"], "COMPLETED",
                         {**current, "internal_error": self.tasks.tasks[task["task_id"]].get("worker_error")})
        self.assertEqual(current["discovered"], 1)
        self.assertEqual(current["sample_count"], 1)
        self.assertEqual(self.repository.collection(task["collection_id"])["sample_count"], 1)
        self.assertEqual(current["discovery"]["source"], "blacklist")

    def test_discovery_source_requires_its_collection_type(self):
        with self.assertRaisesRegex(ValueError, "must use Collection Type Blacklist"):
            self.tasks.start_discovery(
                "URLScan", "mismatched provider fixture",
                {"source": "blacklist", "providers": ["openphish"],
                 "mode": "incremental", "max_candidates": 10},
            )
        self.assertEqual(self.repository.collections()["total"], 0)
        self.assertIsNone(self.coordinator.active_collection_id)

    def test_blacklist_full_of_day_accepts_openphish_snapshot_provider(self):
        with patch.object(self.coordinator, "start",
                          side_effect=RuntimeError("collection coordinator reached")):
            with self.assertRaisesRegex(RuntimeError, "collection coordinator reached"):
                self.tasks.start_discovery(
                    "Blacklist", "OpenPhish snapshot Full of Day", {
                        "source": "blacklist", "providers": ["openphish"],
                        "mode": "full_of_day", "max_candidates": 100,
                        "window_start": "2026-12-10T00:00:00Z",
                        "window_end": "2026-12-11T00:00:00Z",
                    },
                )

    def test_blacklist_full_of_day_api_freezes_one_utc_window_for_discovery(self):
        fixed_end = datetime(2026, 12, 13, 4, 5, 6, tzinfo=timezone.utc)

        class FixedDateTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_end if tz is timezone.utc else fixed_end.replace(tzinfo=None)

        spawned_payloads = []

        def spawn(module, encoded, _environment):
            spawned_payloads.append(json.loads(encoded))
            process = (FakeDiscoveryProcess() if module.endswith("core_discovery_runner")
                       else FakeProcess())
            process.stdin.write(encoded.decode("utf-8"))
            process.stdin.close()
            return process

        # This is the exact shape submitted by the Blacklist form for the
        # three-provider Full of Day selection; the form supplies no timestamps.
        with patch("backend.viphish_app.services.tasks.datetime", FixedDateTime), \
             patch.object(self.tasks, "_spawn_json_worker", side_effect=spawn):
            status, created = self.request("/api/tasks", {
                "source": "blacklist",
                "providers": ["openphish", "phishunt", "tweetfeed"],
                "collection_mode": "full_of_day",
            }, "POST")
            spawn_deadline = time.monotonic() + 3
            while len(spawned_payloads) < 2 and time.monotonic() < spawn_deadline:
                time.sleep(.01)

        self.assertEqual(status, 202, created)
        expected_end = "2026-12-13T04:05:06Z"
        expected_start = "2026-12-12T04:05:06Z"
        task_config = json.loads(created["config_json"])
        worker_discovery = spawned_payloads[0]["discovery"]
        self.assertEqual((task_config["window_start"], task_config["window_end"]),
                         (expected_start, expected_end))
        self.assertEqual((worker_discovery["window_start"], worker_discovery["window_end"]),
                         (expected_start, expected_end))
        self.assertEqual(len(spawned_payloads), 2)
        self.assertEqual(spawned_payloads[0]["discovery"]["source"], "blacklist")

        deadline = time.monotonic() + 3
        current = self.tasks.get(created["task_id"])
        while current["status"] in self.tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
            time.sleep(.01)
            current = self.tasks.get(created["task_id"])
        self.assertEqual(current["status"], "COMPLETED", current)
        self.assertEqual(self.repository.collection(created["collection_id"])["sample_count"], 1)

    def test_blacklist_full_of_day_normalizes_supplied_window_to_utc(self):
        spawned_payloads = []

        def stop_after_validation(_module, encoded, _environment):
            spawned_payloads.append(json.loads(encoded))
            raise RuntimeError("stop after timestamp validation")

        with patch.object(self.tasks, "_spawn_json_worker", side_effect=stop_after_validation):
            with self.assertRaisesRegex(RuntimeError, "stop after timestamp validation"):
                self.tasks.start_discovery("Blacklist", "offset window", {
                    "source": "blacklist", "providers": ["phishunt"],
                    "mode": "full_of_day", "max_candidates": 100,
                    "window_start": "2026-12-10T07:00:00+07:00",
                    "window_end": "2026-12-11T07:00:00+07:00",
                })
        self.assertEqual(
            (spawned_payloads[0]["discovery"]["window_start"],
             spawned_payloads[0]["discovery"]["window_end"]),
            ("2026-12-10T00:00:00Z", "2026-12-11T00:00:00Z"),
        )

    def test_blacklist_incremental_filters_historical_urls_in_repository(self):
        historical = self.database.create_collection("Blacklist", "historical blacklist")
        self.database.save_capture(
            historical,
            original_url="https://known.example/login#old-campaign",
            normalized_url="https://known.example/login",
            hostname="known.example", registered_domain="known.example",
            artifacts={"html_path": "page.html"},
        )
        candidates = [
            {"original_url": "https://known.example/login#new-campaign",
             "normalized_url": "https://known.example/login",
             "metadata": {"provider": "openphish", "provider_record_id": "known"}},
            {"original_url": "https://new.example/login",
             "normalized_url": "https://new.example/login",
             "metadata": {"provider": "openphish", "provider_record_id": "new"}},
        ]
        summary = {"source": "blacklist", "providers": [{
            "provider": "openphish", "items": 2, "complete": True,
        }]}
        task = {"config": {"source": "blacklist", "mode": "incremental"}}

        selected, result = self.tasks._filter_incremental_blacklist(candidates, summary, task)

        self.assertEqual([item["original_url"] for item in selected],
                         ["https://new.example/login"])
        self.assertEqual(result["history_url_filter"]["skipped_candidates"], 1)
        self.assertEqual(result["providers"][0]["known_urls_skipped"], 1)
        task["config"]["mode"] = "full"
        unfiltered, full_result = self.tasks._filter_incremental_blacklist(candidates, summary, task)
        self.assertEqual(len(unfiltered), 2)
        self.assertIs(full_result, summary)

    def test_blacklist_capacity_cache_is_runtime_memory_only(self):
        task = {"task_id": "capacity-fixture", "collection_id": 7}
        self.tasks._update_blacklist_capacity(task, {
            "source": "blacklist", "mode": "full",
            "providers": [{"provider": "openphish", "complete": True,
                "source_capacity": {"kind": "snapshot", "records_total": 17,
                                   "checked_at": "2026-12-12T00:00:00Z",
                                   "timestamp_per_url": False}}],
        })
        self.assertEqual(self.tasks.list()["blacklist_capacity"]["openphish"]
                         ["source_capacity"]["records_total"], 17)

        provider_state = {"baseline_initialized": True, "snapshot_id": "private-snapshot",
                          "snapshot_urls": ["https://private.example/login"],
                          "last_checked_at": "2026-12-12T00:00:00Z"}
        summary = {"_provider_cache_state": {"openphish": provider_state}}
        self.tasks._update_blacklist_provider_state(summary)
        self.assertNotIn("_provider_cache_state", summary)
        self.assertEqual(self.tasks.blacklist_provider_state_cache["openphish"], provider_state)
        self.assertNotIn("private.example", json.dumps(self.tasks.list()))

        restarted = TaskService(self.coordinator, self.artifacts, self.root, self.repository)
        try:
            self.assertEqual(restarted.list()["blacklist_capacity"], {})
            self.assertEqual(restarted.blacklist_provider_state_cache, {})
        finally:
            restarted.shutdown()

    def test_blacklist_provider_state_is_passed_to_discovery_worker_from_ram(self):
        state = {"watermark": "2026-12-12T00:00:00Z", "month_etag": '"month-1"'}
        self.tasks.blacklist_provider_state_cache["tweetfeed"] = state
        processes = []

        def spawn(module, encoded, _environment):
            process = FakeDiscoveryProcess() if module.endswith("core_discovery_runner") else FakeProcess()
            processes.append((module, json.loads(encoded), process))
            return process

        with patch.object(self.tasks, "_spawn_json_worker", side_effect=spawn):
            created = self.tasks.start_discovery("Blacklist", "RAM provider cursor", {
                "source": "blacklist", "providers": ["tweetfeed"],
                "mode": "incremental", "max_candidates": 10,
            })
        self.assertEqual(processes[0][1]["discovery"]["provider_states"], {"tweetfeed": state})
        self.assertNotIn("provider_states", json.loads(created["config_json"]))
        deadline = time.monotonic() + 3
        current = self.tasks.get(created["task_id"])
        while current["status"] in self.tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
            time.sleep(.01)
            current = self.tasks.get(created["task_id"])
        self.assertEqual(current["status"], "COMPLETED", current)

    def test_trusted_safe_uses_verified_manifest_and_redacted_sample_identity(self):
        root = Path(__file__).resolve().parents[1]
        manifest = root / "reports/safe_collection_plan/safe_master_plan_348.csv"
        with manifest.open("r", encoding="utf-8-sig", newline="") as stream:
            candidate = next(row for row in csv.DictReader(stream)
                             if row["verification_status"] == "VERIFIED_FUNCTION")
        safe_tasks = TaskService(self.coordinator, self.artifacts, root)
        fake = FakeProcess()
        try:
            with patch("backend.viphish_app.services.tasks.subprocess.Popen", return_value=fake):
                task = safe_tasks.start("Trusted Safe", "verified SAFE fixture",
                    [{"original_url": candidate["proposed_url"]}], capture_workers=4)
            self.assertEqual(task["capture_workers"], 4)
            self.assertEqual(task["progress"]["runtime"]["configured"]["capture"], 4)
            self.assertEqual(task["progress"]["runtime"]["limits"]["capture"], 1)
            deadline = time.monotonic() + 3
            current = safe_tasks.get(task["task_id"])
            while current["status"] in safe_tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
                time.sleep(.01)
                current = safe_tasks.get(task["task_id"])
            self.assertEqual(current["status"], "COMPLETED", current)
            saved = self.repository.samples(task["collection_id"], limit=10)
            self.assertEqual(saved["total"], 1)
            self.assertEqual(saved["items"][0]["original_url"], redact_url(candidate["proposed_url"]))
            self.assertIsNone(self.repository.label(saved["items"][0]["sample_id"], "A")["label"])
        finally:
            safe_tasks.shutdown()

    def test_cqf_vrf_evaluate_is_read_only_and_collection_run_applies_label(self):
        collection_id = self.coordinator.start("URLScan", "rules fixture")
        original_url = "https://www.example.com/review"
        self.assertTrue(self.coordinator.reserve_original_url(collection_id, original_url))
        sample_id = self.coordinator.record_capture(
            collection_id, original_url,
            sample={"normalized_url": original_url, "hostname": "www.example.com",
                    "registered_domain": "example.com", "artifacts": {"html_path": "page.html"}},
        )
        self.coordinator.finish(collection_id)
        _, cqf = self.request("/api/review/cqf/evaluate", {"sample_id": sample_id}, "POST")
        self.assertEqual(cqf["sample_id"], sample_id)
        self.assertEqual(cqf["label"], "UNKNOWN")
        self.assertFalse(cqf["application"]["applied"])
        self.assertIsNone(self.repository.label(sample_id, "A")["label"])
        self.request("/api/review/label", {
            "sample_id": sample_id, "stage": "A", "label": "QUALITY",
            "expected_updated_at": None,
        }, "POST")

        status, rejected = self.request("/api/review/vrf/evaluate", {
            "sample_id": sample_id, "apply": True,
        }, "POST")
        self.assertEqual(status, 400)
        self.assertIn("selected Collection", rejected["error"])
        self.assertIsNone(self.repository.label(sample_id, "B")["label"])

        status, started = self.request("/api/review/vrf/run", {
            "collection_id": str(collection_id),
        }, "POST")
        self.assertEqual(status, 202)
        self.assertEqual(started["status"], "RUNNING")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            _, progress = self.request(
                f"/api/review/vrf/progress?collection_id={collection_id}"
            )
            if progress["status"] != "RUNNING":
                break
            time.sleep(0.01)
        self.assertEqual(progress["status"], "DONE")
        self.assertEqual(self.repository.label(sample_id, "B")["label"], "UNDETERMINED")
        self.assertEqual(self.request("/api/review/cqf/rules")[0], 404)
        self.assertEqual(self.request("/api/review/vrf/rules")[0], 404)


if __name__ == "__main__":
    unittest.main()
