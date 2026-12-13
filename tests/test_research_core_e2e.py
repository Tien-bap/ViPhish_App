"""End-to-end Collection -> IPC -> Sample/Error -> review -> ML export fixture."""

import io
import json
import tempfile
import threading
import time
import unittest
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from backend.core.database.research_core import CollectionCoordinator, ResearchCoreDatabase
from backend.repositories.research_core import ResearchCoreRepository
from backend.viphish_app.api import handler
from backend.viphish_app.services.research_core_ml_export import ResearchCoreMLDatasetExporter
from backend.viphish_app.services.tasks import TaskService


class FakeCaptureInput:
    def __init__(self, process):
        self.process = process
        self.value = ""

    def write(self, value):
        self.value += value

    def flush(self):
        pass

    def close(self):
        payload = json.loads(self.value)
        candidates = payload["candidates"]
        events = []
        for index, candidate in enumerate(candidates):
            sample = None
            error = None
            if index == 0:
                sample = {
                    "normalized_url": candidate["normalized_url"],
                    "hostname": candidate["hostname"],
                    "registered_domain": "example.com",
                    "artifacts": {
                        "html_path": "page.html", "dom_path": "dom.html",
                        "text_path": "text.txt", "screenshot_path": "screen.png",
                    },
                }
            else:
                error = {
                    "error_stage": "CAPTURE", "error_code": "TIMEOUT",
                    "error_message": "local fixture timeout",
                }
            events.append({
                "type": "capture_result", "task_id": payload["task_id"],
                "collection_id": payload["collection_id"],
                "original_url": candidate["original_url"],
                "stored_original_url": candidate.get("stored_original_url", candidate["original_url"]),
                "sample": sample, "error": error,
                "capture_status": "SUCCESS" if sample else "TIMEOUT",
            })
        events.append({
            "type": "worker_finished", "task_id": payload["task_id"],
            "collection_id": payload["collection_id"], "completed": len(candidates),
            "selected": len(candidates), "counts": {"SUCCESS": 1, "TIMEOUT": len(candidates) - 1},
            "interrupted": False,
        })
        self.process.stdout = io.StringIO("".join(json.dumps(event) + "\n" for event in events))


class FakeCaptureProcess:
    pid = 987654320

    def __init__(self):
        self.returncode = None
        self.stdout = io.StringIO()
        self.stdin = FakeCaptureInput(self)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.returncode = 0
        return self.returncode


class ResearchCoreEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-core-e2e-")
        self.root = Path(self.temp.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        page = "<html><body>Research workflow fixture with enough visible text.</body></html>"
        (self.artifacts / "page.html").write_text(page, encoding="utf-8")
        (self.artifacts / "dom.html").write_text(page, encoding="utf-8")
        (self.artifacts / "text.txt").write_text(
            "Research workflow fixture with enough visible text.", encoding="utf-8"
        )
        (self.artifacts / "screen.png").write_bytes(b"\x89PNG\r\n\x1a\nfixture")
        self.db = ResearchCoreDatabase.create_new(self.root / "core.db", self.artifacts, ["URLScan"])
        self.repository = ResearchCoreRepository(self.db)
        self.coordinator = CollectionCoordinator(self.db, self.root / "active-collection.lock")
        self.tasks = TaskService(self.coordinator, self.artifacts, self.root)
        self.exporter = ResearchCoreMLDatasetExporter(self.repository, self.root / "exports")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0),
            handler(self.repository, self.exporter, self.coordinator, self.tasks))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tasks.shutdown()
        self.exporter.shutdown()
        self.repository.close()
        self.temp.cleanup()

    def request_json(self, path, payload=None, method="GET"):
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {"Origin": self.base} if method != "GET" else {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = Request(self.base + path, data=data, method=method, headers=headers)
        with urlopen(request, timeout=5) as response:
            raw = response.read()
            try:
                return response.status, json.loads(raw)
            except json.JSONDecodeError:
                return response.status, raw

    def test_task_ipc_sample_error_review_and_ml_export(self):
        fake = FakeCaptureProcess()
        started_at = time.monotonic()
        with patch("backend.viphish_app.services.tasks.subprocess.Popen", return_value=fake):
            _, task = self.request_json("/api/tasks/start", {
                "collection_type": "URLScan", "name": "complete IPC workflow",
                "capture_workers": 6,
                "candidates": [
                    {"original_url": "https://www.example.com/workflow-login"},
                    {"original_url": "https://www.example.com/workflow-timeout"},
                ],
            }, "POST")
            deadline = time.monotonic() + 3
            current = self.tasks.get(task["task_id"])
            while current["status"] in self.tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
                time.sleep(.01)
                current = self.tasks.get(task["task_id"])
        self.assertEqual(current["status"], "COMPLETED", current)
        self.assertEqual(current["sample_count"], 1)
        self.assertEqual(current["error_count"], 1)
        self.assertLess(time.monotonic() - started_at, 3)

        collection_id = task["collection_id"]
        _, samples = self.request_json(f"/api/collections/{collection_id}/samples?limit=10")
        _, errors = self.request_json(f"/api/collections/{collection_id}/errors?limit=10")
        self.assertEqual(samples["total"], 1)
        self.assertEqual(errors["total"], 1)
        sample_id = samples["items"][0]["sample_id"]

        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "PHISHING"), ("D", "INCLUDE")):
            _, saved = self.request_json("/api/review/label", {
                "sample_id": sample_id, "stage": stage, "label": label,
                "comment": "E2E reviewed" if stage == "D" else None,
                "expected_updated_at": None,
            }, "POST")
            self.assertEqual(saved["sample_id"], sample_id)

        _, dashboard = self.request_json("/api/dashboard/summary")
        _, stage_d = self.request_json("/api/labeled-data/summary")
        _, ml_summary = self.request_json("/api/ml-training/summary")
        self.assertEqual(dashboard["stages"]["D"]["counts"]["INCLUDE"], 1)
        self.assertEqual(stage_d["ml_review"]["include"], 1)
        self.assertEqual(stage_d["ml_review"]["phishing_include"], 1)
        self.assertEqual(ml_summary["total_include"], 1)
        self.assertEqual(ml_summary["labels"]["PHISHING"], 1)
        self.assertEqual(ml_summary["labels"]["SAFE"], 0)

        _, include = self.request_json("/api/ml-dataset/include?binary=1&limit=10")
        self.assertEqual([row["sample_id"] for row in include["items"]], [sample_id])
        _, started = self.request_json("/api/ml-dataset-export/preflight", {}, "POST")
        self.exporter._thread.join(timeout=5)
        _, checked = self.request_json(
            f"/api/ml-dataset-export/status?operation_id={started['operation_id']}"
        )
        self.assertTrue(checked["report"]["ready"])
        self.assertEqual(checked["report"]["selected_sample_ids"], [sample_id])
        _, started = self.request_json("/api/ml-dataset-export/start", {
            "preflight_operation_id": checked["operation_id"],
        }, "POST")
        self.exporter._thread.join(timeout=5)
        _, finished = self.request_json(
            f"/api/ml-dataset-export/status?operation_id={started['operation_id']}"
        )
        self.assertEqual(finished["status"], "COMPLETED", finished.get("error"))
        archive = self.exporter.download_path(started["operation_id"])
        with zipfile.ZipFile(archive) as zipped:
            manifest = json.loads(zipped.read("data/manifest.json"))
        self.assertEqual([row["sample_id"] for row in manifest["samples"]], [sample_id])
        self.assertEqual(manifest["samples"][0]["label"], "PHISHING")
        self.assertEqual(manifest["samples"][0]["provenance"], [
            {"collection_id": str(collection_id), "sample_id": sample_id}
        ])
        self.assertFalse((self.root / "viphish_app.db").exists())

    def test_direct_collection_capture_routes_are_not_exposed(self):
        request = Request(self.base + "/api/collection-runs", data=b'{"collection_type":"URLScan","name":"bypass"}',
                          method="POST", headers={"Origin": self.base, "Content-Type": "application/json"})
        with self.assertRaises(HTTPError) as error:
            urlopen(request, timeout=5)
        self.assertEqual(error.exception.code, 404)

    def test_ml_export_api_rejects_legacy_selection_quantities(self):
        invalid_requests = (
            ("/api/ml-dataset-export/preflight", {"phishing_count": 1, "safe_count": 0}),
            ("/api/ml-dataset-export/start", {
                "phishing_count": 1, "safe_count": 0,
                "preflight_operation_id": "a" * 32,
            }),
        )
        for path, payload in invalid_requests:
            with self.subTest(path=path):
                request = Request(
                    self.base + path, data=json.dumps(payload).encode("utf-8"), method="POST",
                    headers={"Origin": self.base, "Content-Type": "application/json"},
                )
                with self.assertRaises(HTTPError) as error:
                    urlopen(request, timeout=5)
                self.assertEqual(error.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
