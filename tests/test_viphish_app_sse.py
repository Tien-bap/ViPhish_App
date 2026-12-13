"""The task SSE endpoint streams RAM task revisions over a local HTTP server."""

import http.client
import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from backend.core.database.research_core import CollectionCoordinator, ResearchCoreDatabase
from backend.repositories.research_core import ResearchCoreRepository
from backend.viphish_app.api import handler
from backend.viphish_app.services.tasks import TaskService


class TaskSseEndpointTests(unittest.TestCase):
    def test_stream_sends_current_snapshot_then_final_change_and_closes(self):
        with tempfile.TemporaryDirectory(prefix="viphish-task-sse-") as directory:
            root = Path(directory)
            artifacts = root / "captures"
            artifacts.mkdir()
            database = ResearchCoreDatabase.create_new(
                root / "research.db", artifacts, ["URLScan"]
            )
            repository = ResearchCoreRepository(database)
            coordinator = CollectionCoordinator(database, root / "collection.lock")
            service = TaskService(coordinator, artifacts, root)
            task_id = "a" * 32
            task = {
                "task_id": task_id, "collection_id": 1, "collection_type": "URLScan",
                "name": "SSE fixture", "status": "RUNNING", "phase": "CAPTURE",
                "started_at": "2026-12-13T00:00:00Z", "finished_at": None,
                "total": 1, "completed": 0, "sample_count": 0, "error_count": 0,
                "skipped_count": 0, "capture_workers": 4, "counts": {"SUCCESS": 0},
                "discovered": 1, "discovery": {}, "config": {"source": "URLScan"},
                "live_check": {"selected": 1, "completed": 1, "counts": {"LIVE": 1}},
                "live_check_skipped_count": 0, "revision": 1, "log": "",
                "process": None, "pending_urls": set(),
            }
            service.tasks[task_id] = task
            server = ThreadingHTTPServer(
                ("127.0.0.1", 0), handler(repository, coordinator=coordinator, task_service=service)
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)

            def read_event(response):
                lines = []
                while True:
                    line = response.readline()
                    if line in (b"", b"\n", b"\r\n"):
                        if lines:
                            return lines
                        if not line:
                            raise AssertionError("SSE ended before a task event")
                        continue
                    lines.append(line.decode("utf-8").rstrip("\r\n"))

            try:
                connection.request("GET", f"/api/task/{task_id}/events")
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader("Content-Type"),
                                 "text/event-stream; charset=utf-8")
                first = read_event(response)
                first_data = json.loads(next(line[6:] for line in first if line.startswith("data: ")))
                self.assertEqual(first_data["status"], "RUNNING")
                self.assertEqual(first_data["progress"]["capture"]["completed"], 0)

                with service.lock:
                    task["completed"] = 1
                    task["sample_count"] = 1
                    task["counts"] = {"SUCCESS": 1}
                    task["status"] = "COMPLETED"
                    task["finished_at"] = "2026-12-13T00:00:01Z"
                    task["revision"] += 1
                final = read_event(response)
                final_data = json.loads(next(line[6:] for line in final if line.startswith("data: ")))
                self.assertNotEqual(next(line[4:] for line in first if line.startswith("id: ")),
                                    next(line[4:] for line in final if line.startswith("id: ")))
                self.assertEqual(final_data["status"], "COMPLETED")
                self.assertEqual(final_data["progress"]["capture"]["completed"], 1)
                self.assertEqual(response.readline(), b"")
                tables = {row[0] for row in database.connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
                self.assertEqual(tables, {"collection_types", "collections", "urls", "samples",
                                          "sample_labels", "sample_errors"})
            finally:
                connection.close()
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
                service.shutdown()
                repository.close()


if __name__ == "__main__":
    unittest.main()
