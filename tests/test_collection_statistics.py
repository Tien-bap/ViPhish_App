"""Collection statistics are stored in descriptions and exposed read-only in History."""

import json
from http.server import ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.request import urlopen

from backend.core.collection_statistics import (
    decode_collection_description, empty_collection_statistics,
    encode_collection_description, merge_statistics,
)
from backend.core.database.research_core import (
    CollectionCoordinator, ResearchCoreDatabase,
)
from backend.repositories.research_core import ResearchCoreRepository
from backend.viphish_app.api import handler
from backend.viphish_app.services.tasks import TaskService
from backend.viphish_app.services.research_core_views import ResearchCoreViews


class CollectionStatisticsTests(unittest.TestCase):
    def test_statistics_merge_keeps_zero_and_chooses_timestamp_extrema(self):
        current = empty_collection_statistics()
        current = merge_statistics(current, {
            "discovery": {"requests": 0},
            "timestamps": {"source_scan_start": "2026-12-18T10:00:00Z",
                           "source_scan_end": "2026-12-18T11:00:00Z"},
        })
        merged = merge_statistics(current, {
            "discovery": {"requests": None},
            "timestamps": {"source_scan_start": "2026-12-18T09:00:00Z",
                           "source_scan_end": "2026-12-18T12:00:00Z"},
        })
        self.assertEqual(merged["discovery"]["requests"], 0)
        self.assertEqual(merged["timestamps"]["source_scan_start"], "2026-12-18T09:00:00Z")
        self.assertEqual(merged["timestamps"]["source_scan_end"], "2026-12-18T12:00:00Z")

    def test_codec_handles_legacy_and_malformed_descriptions_without_losing_text(self):
        update = {"discovery": {"requests": 0}, "capture": {"samples": 0}}
        encoded, statistics = encode_collection_description("old collection note", update)
        decoded, legacy, valid = decode_collection_description(encoded)

        self.assertTrue(valid)
        self.assertEqual(legacy, "old collection note")
        self.assertEqual(statistics["discovery"]["requests"], 0)
        self.assertEqual(decoded, statistics)
        self.assertIsNone(decode_collection_description(None)[1])
        self.assertEqual(decode_collection_description("")[1], "")
        self.assertEqual(decode_collection_description("{broken json")[1], "{broken json")

        encoded, merged = encode_collection_description(encoded, {
            "discovery": {"requests": None},
            "timestamps": {"capture_start": None},
        })
        self.assertEqual(merged["discovery"]["requests"], 0)
        self.assertIsNone(merged["timestamps"]["capture_start"])
        self.assertEqual(decode_collection_description(encoded)[1], "old collection note")

    def test_discovery_and_capture_events_feed_periodic_statistics(self):
        with tempfile.TemporaryDirectory(prefix="viphish-statistics-events-") as temporary:
            root = Path(temporary)
            artifacts = root / "artifacts"
            artifacts.mkdir()
            (artifacts / "page.html").write_text("<html>fixture</html>", encoding="utf-8")
            database = ResearchCoreDatabase.create_new(root / "core.db", artifacts, ["URLScan"])
            coordinator = CollectionCoordinator(database, root / "active.lock")
            service = TaskService(coordinator, artifacts, root, checkpoint_interval=60)
            collection_id = coordinator.start("URLScan", "event fixture", "old note")
            task_id = "ab" * 16
            now = "2026-12-18T12:00:00Z"
            statistics = empty_collection_statistics()
            statistics["discovery"]["provider"] = "urlscan"
            statistics["timestamps"]["source_scan_start"] = now
            task = {
                "task_id": task_id, "collection_id": collection_id,
                "collection_type": "URLScan", "name": "event fixture",
                "status": "DISCOVERING", "phase": "DISCOVERY", "started_at": now,
                "config": {"source": "urlscan"}, "statistics": statistics,
                "discovery_candidates": None, "discovery": {}, "discovered": 0,
                "total": 2, "worker_selected": 2,
                "provider_states": {}, "revision": 1, "counts": {
                    "SUCCESS": 0, "PARTIAL": 0, "FAILED": 0, "TIMEOUT": 0,
                }, "completed": 0, "sample_count": 0, "error_count": 0,
                "skipped_count": 0, "log": "", "pending_urls": set(), "storage_urls": {},
            }
            service.tasks[task_id] = task
            service.checkpoints.register(service._checkpoint_state(task))
            candidates = [
                {"original_url": "https://stats.example.test/login#one",
                 "normalized_url": "https://stats.example.test/login",
                 "hostname": "stats.example.test", "metadata": {}},
                {"original_url": "https://stats.example.test/login#two",
                 "normalized_url": "https://stats.example.test/login",
                 "hostname": "stats.example.test", "metadata": {}},
            ]
            try:
                service._handle_event(task_id, {
                    "type": "discovery_candidates", "task_id": task_id,
                    "candidates": candidates,
                    "summary": {"source": "urlscan", "requests": 0, "discovered": 3},
                })
                service._flush_candidate_checkpoint(task, required=True)
                self.assertEqual(task["statistics"]["discovery"]["requests"], 0)
                self.assertEqual(task["statistics"]["discovery"]["total_urls"], 3)
                self.assertEqual(task["statistics"]["discovery"]["unique_urls"], 1)

                task["phase"] = "LIVE_CHECK"
                service._handle_event(task_id, {
                    "type": "live_check_progress", "task_id": task_id,
                    "selected": 2, "completed": 1,
                    "counts": {"LIVE": 1, "DEAD": 0, "TIMEOUT": 0,
                               "UNKNOWN": 0, "BLOCKED": 0, "UNSAFE": 0},
                })
                self.assertEqual(task["statistics"]["live_check"]["checked_urls"], 1)
                self.assertEqual(task["statistics"]["live_check"]["live_urls"], 1)
                self.assertEqual(task["statistics"]["live_check"]["dead_urls"], 0)
                self.assertIsNone(task["statistics"]["live_check"]["accepted_urls"])

                original_url = candidates[0]["original_url"]
                self.assertTrue(coordinator.reserve_original_url(collection_id, original_url))
                self.assertTrue(coordinator.reserve_original_url(collection_id, candidates[1]["original_url"]))
                task.update(pending_urls={original_url, candidates[1]["original_url"]},
                            storage_urls={original_url: original_url,
                                          candidates[1]["original_url"]: candidates[1]["original_url"]})
                service._handle_event(task_id, {
                    "type": "live_check_finished", "task_id": task_id,
                    "selected": 2, "completed": 2, "capture_selected": 1,
                    "counts": {"LIVE": 1, "DEAD": 1, "TIMEOUT": 0,
                               "UNKNOWN": 0, "BLOCKED": 0, "UNSAFE": 0},
                    "live_urls": [original_url],
                })
                service._flush_candidate_checkpoint(task, required=True)
                self.assertEqual(task["statistics"]["live_check"]["checked_urls"], 2)
                self.assertEqual(task["statistics"]["live_check"]["dead_urls"], 1)
                self.assertEqual(task["statistics"]["live_check"]["accepted_urls"], 1)
                self.assertEqual(task["statistics"]["capture"]["capture_target"], 1)
                service._handle_event(task_id, {
                    "type": "capture_result", "task_id": task_id,
                    "original_url": original_url,
                    "sample": {"normalized_url": "https://stats.example.test/login",
                               "hostname": "stats.example.test", "registered_domain": "example.test",
                               "artifacts": {"html_path": "page.html"},
                               "collected_at": "2026-12-18T12:00:10Z"},
                    "error": {"error_stage": "CAPTURE", "error_code": "PARTIAL",
                              "error_message": "partial fixture"},
                    "capture_status": "PARTIAL",
                })
                timeout_url = "https://stats.example.test/timeout"
                self.assertTrue(coordinator.reserve_original_url(collection_id, timeout_url))
                task["pending_urls"].add(timeout_url)
                task["storage_urls"][timeout_url] = timeout_url
                service._handle_event(task_id, {
                    "type": "capture_result", "task_id": task_id,
                    "original_url": timeout_url, "sample": None,
                    "error": {"error_stage": "CAPTURE", "error_code": "TIMEOUT",
                              "error_message": "fixture", "http_status": 504},
                    "capture_status": "TIMEOUT",
                })
                service._persist_collection_statistics(task)
                stored = database.connection.execute(
                    "SELECT description FROM collections WHERE id=?", (collection_id,)
                ).fetchone()[0]
                saved, legacy, valid = decode_collection_description(stored)
                self.assertTrue(valid)
                self.assertEqual(legacy, "old note")
                self.assertEqual(saved["capture"]["samples"], 1)
                self.assertEqual(saved["capture"]["sample_errors"], 2)
                self.assertEqual(saved["capture"]["processed"], 2)
                self.assertEqual(saved["capture"]["partial"], 1)
                self.assertEqual(saved["capture"]["failed"], 0)
                self.assertEqual(saved["capture"]["timeout"], 1)
                self.assertEqual(saved["capture"]["unique_sample_urls"], 1)
                self.assertEqual(saved["capture"]["artifact_counts"], {
                    "html": 1, "dom": 0, "text": 0, "screenshot": 0,
                })
                self.assertEqual(saved["capture"]["errors_by_status"], {"504": 1})
                self.assertEqual(saved["capture"]["errors_by_code"], {"PARTIAL": 1, "TIMEOUT": 1})
                self.assertEqual(saved["timestamps"]["capture_start"], "2026-12-18T12:00:10Z")
                self.assertEqual(saved["timestamps"]["source_scan_start"], None)
                self.assertEqual(saved["discovery"]["requests"], 0)
            finally:
                if coordinator.active_collection_id == collection_id:
                    coordinator.finish(collection_id)
                service.shutdown()
                database.close()

    def test_history_uses_sqlite_for_legacy_rows_and_versioned_json_when_present(self):
        with tempfile.TemporaryDirectory(prefix="viphish-statistics-") as temporary:
            root = Path(temporary)
            artifacts = root / "artifacts"
            artifacts.mkdir()
            (artifacts / "page.html").write_text("<html>fixture</html>", encoding="utf-8")
            database = ResearchCoreDatabase.create_new(root / "core.db", artifacts, ["URLScan"])
            collection_id = database.create_collection("URLScan", "history fixture", "old note")
            database.save_capture(
                collection_id,
                original_url="https://stats.example.test/login",
                normalized_url="https://stats.example.test/login",
                hostname="stats.example.test", registered_domain="example.test",
                artifacts={"html_path": "page.html"},
            )
            database.record_error(collection_id, "https://failed.example.test/", {
                "error_stage": "CAPTURE", "error_code": "TIMEOUT", "http_status": 504,
            })
            database.finish_collection(collection_id, finished_at="2026-12-18T12:01:00Z")
            coordinator = CollectionCoordinator(database, root / "active.lock")
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler(
                ResearchCoreRepository(database), coordinator=coordinator,
            ))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            try:
                with urlopen(f"{base}/api/data-center/runs?summary=1", timeout=3) as response:
                    legacy = json.loads(response.read())["items"][0]
                self.assertEqual(legacy["sample_count"], 1)
                self.assertEqual(legacy["error_count"], 1)
                self.assertEqual(legacy["unique_normalized_url_count"], 1)
                self.assertIsNone(legacy["statistics"]["discovery"]["unique_urls"])
                self.assertEqual(legacy["statistics"]["capture"]["samples"], 1)
                self.assertEqual(legacy["statistics"]["capture"]["sample_errors"], 1)
                self.assertEqual(legacy["statistics"]["capture"]["processed"], 2)
                self.assertEqual(legacy["statistics"]["capture"]["unique_sample_urls"], 1)
                self.assertEqual(legacy["statistics"]["capture"]["artifact_counts"], {
                    "html": 1, "dom": 0, "text": 0, "screenshot": 0,
                })
                self.assertEqual(legacy["statistics"]["capture"]["timeout"], 1)
                self.assertEqual(legacy["statistics"]["timestamps"]["source_scan_start"], None)
                self.assertEqual(database.connection.execute(
                    "SELECT description FROM collections WHERE id=?", (collection_id,)
                ).fetchone()[0], "old note")

                database.update_collection_statistics(collection_id, {
                    "discovery": {"provider": "urlscan", "requests": 0,
                                  "total_urls": 3, "unique_urls": 2},
                    "capture": {"samples": 1, "sample_errors": 1,
                                "errors_by_status": {"504": 1},
                                "errors_by_code": {"TIMEOUT": 1}},
                    "timestamps": {"source_scan_start": "2026-12-18T12:00:00Z"},
                })
                with urlopen(f"{base}/api/data-center/run/{collection_id}", timeout=3) as response:
                    old_route = json.loads(response.read())
                with urlopen(f"{base}/api/data-center/runs/{collection_id}", timeout=3) as response:
                    new_route = json.loads(response.read())
                self.assertEqual(new_route, old_route)
                self.assertEqual(new_route["statistics"]["discovery"]["requests"], 0)
                self.assertEqual(new_route["statistics"]["discovery"]["unique_urls"], 2)
                self.assertEqual(decode_collection_description(database.connection.execute(
                    "SELECT description FROM collections WHERE id=?", (collection_id,)
                ).fetchone()[0])[1], "old note")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
                database.close()

    def test_history_includes_only_validly_recoverable_unfinished_collections(self):
        with tempfile.TemporaryDirectory(prefix="viphish-recovery-history-") as temporary:
            root = Path(temporary)
            artifacts = root / "artifacts"
            artifacts.mkdir()
            database = ResearchCoreDatabase.create_new(root / "core.db", artifacts, ["URLScan"])
            recoverable_id = database.create_collection("URLScan", "paused history")
            unfinished_id = database.create_collection("URLScan", "uncheckpointed history")

            class RecoveryFixture:
                def recoverable_collection_ids(self):
                    return (recoverable_id,)

                def recovery_available_for_collection(self, collection_id):
                    return collection_id == recoverable_id

            views = ResearchCoreViews(ResearchCoreRepository(database), task_service=RecoveryFixture())
            try:
                history = views.data_center_runs({"summary": "1"})
                by_id = {item["id"]: item for item in history["items"]}
                self.assertIn(recoverable_id, by_id)
                self.assertNotIn(unfinished_id, by_id)
                self.assertTrue(by_id[recoverable_id]["recovery_available"])
                detail = views.data_center_run(str(recoverable_id))
                self.assertTrue(detail["recovery_available"])
                self.assertIsNone(detail["finished_at"])
            finally:
                database.close()


if __name__ == "__main__":
    unittest.main()
