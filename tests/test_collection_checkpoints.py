"""Isolated tests for Collection checkpoint durability and recovery."""

import io
import json
from pathlib import Path
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

from backend.core.database.research_core import CollectionCoordinator, ResearchCoreDatabase
from backend.core.collection_statistics import empty_collection_statistics
from backend.viphish_app.services.checkpoints import (
    CheckpointError, CollectionCheckpointManager,
)
from backend.viphish_app.services.tasks import TaskService


class _Input:
    def __init__(self):
        self.value = ""

    def write(self, value):
        self.value += value

    def flush(self):
        pass

    def close(self):
        self.payload = json.loads(self.value)


class _Process:
    pid = 987654321

    def __init__(self, *, returncode=None):
        self.returncode = returncode
        self.stdin = _Input()
        self.stdout = io.StringIO()

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


class CollectionCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-checkpoint-test-")
        self.root = Path(self.temp.name)
        self.artifacts = self.root / "captures"
        self.artifacts.mkdir()
        (self.artifacts / "page.html").write_text("<html>fixture</html>", encoding="utf-8")
        self.database = ResearchCoreDatabase.create_new(
            self.root / "research.db", self.artifacts, ["URLScan"]
        )
        self.coordinator = CollectionCoordinator(self.database, self.root / "active.lock")
        self.service = None

    def tearDown(self):
        if self.service is not None:
            self.service.shutdown()
        if self.coordinator.active_collection_id is not None:
            self.coordinator.suspend(self.coordinator.active_collection_id)
        self.database.close()
        self.temp.cleanup()

    def make_state(self, collection_id, *, phase="CAPTURE", task_id=None):
        return {
            "schema_version": 1,
            "task_id": task_id or uuid.uuid4().hex,
            "collection_id": collection_id,
            "collection_name": f"Collection-{collection_id}",
            "collection_type": "URLScan",
            "name": f"Collection-{collection_id}",
            "description": None,
            "status": "PAUSED",
            "phase": phase,
            "started_at": "2026-12-18T12:00:00Z",
            "finished_at": None,
            "total": 2,
            "completed": 0,
            "sample_count": 0,
            "error_count": 0,
            "skipped_count": 0,
            "discovered": 2,
            "discovery": {"source": "urlscan"},
            "capture_workers": 4,
            "config": {"source": "urlscan", "capture_workers": 4,
                        "request_budget": 2},
            "live_check": {"selected": 2, "completed": 2, "counts": {}, "phase": "DONE"},
            "live_check_skipped_count": 0,
            "counts": {"SUCCESS": 0, "PARTIAL": 0, "FAILED": 0, "TIMEOUT": 0},
            "revision": 1,
            "worker": {},
            "worker_token": uuid.uuid4().hex,
        }

    @staticmethod
    def candidate(path):
        return {"original_url": f"https://www.example.com/{path}", "metadata": {}}

    def register_checkpoint(self, collection_id, *, task_id=None, candidates=None, phase="CAPTURE"):
        manager = CollectionCheckpointManager(self.root / "checkpoints")
        state = self.make_state(collection_id, task_id=task_id, phase=phase)
        manager.register(state, candidates if candidates is not None else [self.candidate("pending")])
        return manager, state

    def start_recovery_service(self, *, checkpoint_interval=30.0):
        self.service = TaskService(
            self.coordinator, self.artifacts, self.root,
            checkpoint_interval=checkpoint_interval,
        )
        return self.service

    def test_recovery_availability_tracks_pause_and_valid_recovery_state(self):
        service = self.start_recovery_service()
        collection_id = self.database.create_collection("URLScan", "recovery metadata")
        task = {"collection_id": collection_id, "status": "PAUSED", "finished_at": None,
                "resume_available": False, "recovery": False}
        service.tasks["paused"] = task
        self.assertTrue(service.recovery_available_for_collection(collection_id))

        task.update(status="RUNNING")
        self.assertFalse(service.recovery_available_for_collection(collection_id))
        task.update(status="RECOVERABLE", recovery=True, resume_available=True)
        self.assertTrue(service.recovery_available_for_collection(collection_id))
        task["finished_at"] = "2026-12-18T12:01:00Z"
        self.assertFalse(service.recovery_available_for_collection(collection_id))

    def test_recovery_prefers_committed_statistics_over_an_older_checkpoint(self):
        collection_id = self.database.create_collection("URLScan", "statistics precedence")
        committed = empty_collection_statistics()
        committed["discovery"]["requests"] = 7
        self.database.update_collection_statistics(collection_id, committed)
        stale = empty_collection_statistics()
        stale["discovery"]["requests"] = 2
        service = self.start_recovery_service()
        recovered = service._recovery_task(
            self.database.collection_detail(collection_id), uuid.uuid4().hex,
            {"phase": "DISCOVERY", "config": {"source": "urlscan"},
             "statistics": stale},
            "2026-12-18T12:00:00Z",
        )
        self.assertEqual(recovered["statistics"]["discovery"]["requests"], 7)

    def test_manager_keeps_old_manifest_if_new_generation_is_incomplete(self):
        collection_id = self.database.create_collection("URLScan", "atomic manifest")
        manager, state = self.register_checkpoint(collection_id)
        original = manager.read_candidates(collection_id)

        with patch.object(manager, "_write_state", side_effect=OSError("simulated crash")):
            with self.assertRaises(OSError):
                manager.save_candidates(state, [self.candidate("replacement")])
        self.assertEqual(manager.read_candidates(collection_id), original)

        changed_state = dict(state, status="RUNNING")
        with patch.object(manager, "_write_metadata", side_effect=OSError("simulated crash")):
            with self.assertRaises(OSError):
                manager.update(changed_state)
        reloaded = CollectionCheckpointManager(self.root / "checkpoints")
        self.assertEqual(reloaded.list_recoverable()[0]["status"], "RUNNING")
        disk_metadata = json.loads(
            (self.root / "checkpoints" / "metadata.json").read_text(encoding="utf-8")
        )
        self.assertEqual(disk_metadata["collections"][0]["status"], "RUNNING")

        entry_dir = self.root / "checkpoints" / f"collection_{collection_id}"
        self.database.finish_collection(collection_id)
        with patch.object(reloaded, "_write_metadata", side_effect=OSError("simulated crash")):
            with self.assertRaises(OSError):
                reloaded.finalize(collection_id, "STOPPED", database_terminal=True)
        self.assertTrue(entry_dir.is_dir())
        self.assertEqual(len(reloaded.list_recoverable()), 1)

        reloaded.finalize(collection_id, "STOPPED", database_terminal=True)
        self.assertFalse(entry_dir.exists())
        self.assertEqual(reloaded.list_recoverable(), [])

    def test_periodic_snapshot_persists_progress_without_worker_events(self):
        self.service = self.start_recovery_service(checkpoint_interval=0.03)
        collection_id = self.database.create_collection("URLScan", "periodic snapshot")
        state = self.make_state(collection_id)
        state["status"] = "RUNNING"
        self.service.checkpoints.register(state, [self.candidate("pending")])
        task = dict(state, process=None, monitor=None, pending_urls=set(), storage_urls={},
                    log="", recovery=False, resume_available=False, stop_available=False,
                    checkpoint_error=None, checkpointed_at=None)
        self.service.tasks[state["task_id"]] = task
        task["discovered"] = 17
        task["revision"] += 1
        deadline = time.monotonic() + 2
        saved = None
        while time.monotonic() < deadline:
            saved = self.service.checkpoints.load_collection(collection_id)["task"]
            if saved["discovered"] == 17:
                break
            time.sleep(0.01)
        self.assertEqual(saved["discovered"], 17)
        self.assertTrue(self.service.checkpoints.list_recoverable()[0]["updated_at"])
        self.coordinator.suspend(collection_id)
        task["status"] = "RECOVERABLE"
        self.service._checkpoint_update(task)

    def test_pause_resume_uses_existing_worker_and_persists_each_transition(self):
        process = _Process()
        self.service = self.start_recovery_service()
        with patch("backend.viphish_app.services.tasks.subprocess.Popen", return_value=process), \
                patch.object(self.service, "_start_monitor"):
            task = self.service.start(
                "URLScan", "pause resume fixture", [self.candidate("pause")]
            )
        with patch.object(TaskService, "_signal_owned") as signal_owned:
            paused = self.service.pause(task["task_id"])
            self.assertEqual(paused["status"], "PAUSED")
            saved = self.service.checkpoints.load_collection(task["collection_id"])["task"]
            self.assertEqual(saved["status"], "PAUSED")
            resumed = self.service.resume(task["task_id"])
            self.assertEqual(resumed["status"], "RUNNING")
            self.assertEqual(signal_owned.call_count, 2)
        process.returncode = 0

    def test_running_checkpoint_is_recoverable_after_simulated_backend_crash(self):
        process = _Process()
        old_service = self.start_recovery_service()
        with patch("backend.viphish_app.services.tasks.subprocess.Popen", return_value=process), \
                patch.object(old_service, "_start_monitor"):
            task = old_service.start(
                "URLScan", "crash recovery fixture", [self.candidate("crash-pending")]
            )
        old_service._checkpoint_update(old_service.tasks[task["task_id"]], required=True)
        self.coordinator.suspend(task["collection_id"])
        process.returncode = 0

        # Simulate abrupt process loss: stop only the test-owned background
        # threads, without invoking TaskService.shutdown's checkpoint/finalize path.
        old_service._checkpoint_stop.set()
        old_service._checkpoint_thread.join()
        old_service._checkpoint_jobs.join()
        old_service._checkpoint_jobs.put(None)
        old_service._candidate_checkpoint_thread.join()
        old_service._shutdown = True

        with patch("backend.viphish_app.services.tasks.subprocess.Popen",
                   side_effect=AssertionError("startup must not launch a worker")):
            self.service = TaskService(self.coordinator, self.artifacts, self.root)
        recovered = self.service.get(task["task_id"])
        self.assertEqual(recovered["status"], "RECOVERABLE")
        self.assertEqual(recovered["completed"], 0)
        self.assertTrue(recovered["resume_available"])
        self.assertIsNone(self.database.collection_detail(task["collection_id"])["finished_at"])

    def test_restart_recovers_without_starting_worker_and_resume_filters_committed_samples(self):
        collection_id = self.coordinator.start("URLScan", "resume fixture")
        successful = self.candidate("successful")
        errored = self.candidate("error-only")
        pending = self.candidate("never-committed")
        orphan_dir = self.artifacts / "orphan-published-capture"
        orphan_dir.mkdir()
        orphan_file = orphan_dir / "page.html"
        orphan_file.write_text("published before Sample commit", encoding="utf-8")
        self.coordinator.reserve_original_url(collection_id, successful["original_url"])
        self.coordinator.record_capture(
            collection_id, successful["original_url"],
            sample={"normalized_url": successful["original_url"],
                    "hostname": "www.example.com", "registered_domain": "example.com",
                    "artifacts": {"html_path": "page.html"}},
        )
        self.coordinator.reserve_original_url(collection_id, errored["original_url"])
        self.coordinator.record_capture(
            collection_id, errored["original_url"],
            error={"error_stage": "CAPTURE", "error_code": "TIMEOUT",
                   "error_message": "fixture timeout"},
        )
        self.coordinator.suspend(collection_id)
        manager, state = self.register_checkpoint(
            collection_id, candidates=[successful, errored, pending]
        )

        service = self.start_recovery_service()
        recovered = service.get(state["task_id"])
        self.assertEqual(recovered["status"], "RECOVERABLE")
        self.assertTrue(recovered["resume_available"])
        self.assertEqual(manager.read_candidates(collection_id), [successful, errored, pending])

        process = _Process(returncode=0)
        payloads = []

        def spawn(_module, encoded, _environment):
            payloads.append(json.loads(encoded))
            return process

        with patch.object(service, "_spawn_json_worker", side_effect=spawn), \
                patch.object(service, "_start_monitor"):
            resumed = service.resume(state["task_id"])
        self.assertEqual(resumed["status"], "RUNNING")
        retried_urls = {row["original_url"] for row in payloads[0]["candidates"]}
        self.assertEqual(retried_urls, {errored["original_url"], pending["original_url"]})
        self.assertNotIn(successful["original_url"], retried_urls)
        self.assertEqual(orphan_file.read_text(encoding="utf-8"),
                         "published before Sample commit")
        service.shutdown()

    def test_discovery_checkpoint_resumes_from_saved_source_configuration(self):
        collection_id = self.database.create_collection("URLScan", "discovery recovery")
        state = self.make_state(collection_id, phase="DISCOVERY")
        state["config"] = {"source": "urlscan", "start": "2026-12-18T00:00:00Z",
                           "end": "2026-12-18T01:00:00Z", "request_budget": 2,
                           "max_candidates": 10, "capture_workers": 4}
        state["worker_token"] = uuid.uuid4().hex
        manager = CollectionCheckpointManager(self.root / "checkpoints")
        manager.register(state)
        self.service = self.start_recovery_service()
        recovered = self.service.get(state["task_id"])
        self.assertTrue(recovered["resume_available"])
        self.assertEqual(recovered["phase"], "DISCOVERY")

        process = _Process(returncode=0)
        spawned = []

        def spawn(module, encoded, _environment):
            spawned.append((module, json.loads(encoded)))
            return process

        with patch.object(self.service, "_spawn_json_worker", side_effect=spawn), \
                patch.object(self.service, "_start_monitor"):
            resumed = self.service.resume(state["task_id"])
        self.assertEqual(resumed["status"], "DISCOVERING")
        self.assertEqual(len(spawned), 1)
        self.assertTrue(spawned[0][0].endswith("core_discovery_runner"))
        self.assertEqual(spawned[0][1]["discovery"]["source"], "urlscan")
        self.assertEqual(spawned[0][1]["discovery"]["request_budget"], 2)
        self.assertIn("checkpoint_dir", spawned[0][1])
        self.service.shutdown()

    def test_stop_after_restart_finishes_only_selected_collection_and_keeps_samples(self):
        first = self.database.create_collection("URLScan", "stop fixture one")
        second = self.database.create_collection("URLScan", "stop fixture two")
        manager = CollectionCheckpointManager(self.root / "checkpoints")
        first_state = self.make_state(first)
        second_state = self.make_state(second)
        manager.register(first_state, [self.candidate("one")])
        manager.register(second_state, [self.candidate("two")])
        service = self.start_recovery_service()
        self.assertEqual(len(service.list()["items"]), 2)
        stopped = service.stop(first_state["task_id"])
        self.assertEqual(stopped["status"], "STOPPED")
        self.assertIsNotNone(self.database.collection_detail(first)["finished_at"])
        self.assertIsNone(self.database.collection_detail(second)["finished_at"])
        remaining = service.checkpoints.list_recoverable()
        self.assertEqual([item["collection_id"] for item in remaining], [second])
        with self.assertRaisesRegex(RuntimeError, "unfinished Collection"):
            self.coordinator.start("URLScan", "must remain blocked")

    def test_missing_checkpoint_is_visible_but_cannot_claim_safe_resume_or_stop(self):
        collection_id = self.database.create_collection("URLScan", "missing checkpoint")
        service = self.start_recovery_service()
        task = service.list()["items"][0]
        self.assertEqual(task["status"], "RECOVERABLE")
        self.assertFalse(task["resume_available"])
        self.assertFalse(task["stop_available"])

    def test_recovery_preserves_authoritative_zero_counts(self):
        collection_id = self.database.create_collection("URLScan", "zero recovery values")
        service = self.start_recovery_service()
        detail = self.database.collection_detail(collection_id)
        task = service._recovery_task(detail, uuid.uuid4().hex, {
            "sample_count": 9, "error_count": 6, "total": 8,
            "worker_selected": 0,
        }, None)
        self.assertEqual(task["sample_count"], 0)
        self.assertEqual(task["error_count"], 0)
        self.assertEqual(task["worker_selected"], 0)

    def test_terminal_sqlite_collection_does_not_keep_recovery_blocker(self):
        collection_id = self.database.create_collection("URLScan", "terminal recovery blocker")
        service = self.start_recovery_service()
        recovery = service.list()["items"][0]
        self.assertTrue(recovery["recovery"])
        self.database.finish_collection(collection_id, finished_at="2026-12-18T12:01:00Z")

        service._assert_no_recovery_blocker()

        self.assertFalse(service.get(recovery["task_id"])["recovery"])
        self.assertEqual(service.get(recovery["task_id"])["status"], "COMPLETED")


if __name__ == "__main__":
    unittest.main()
