"""Real Playwright worker/IPC integration using only owned loopback fixtures."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from backend.core.database.research_core import CollectionCoordinator, ResearchCoreDatabase
from backend.repositories.research_core import ResearchCoreRepository
from backend.viphish_app.services.tasks import TaskService


PROJECT_ROOT = Path(__file__).resolve().parents[1]
LIVE_CHECK_UA = "ViPhish-HTTP-Live-Check/1.0"


class LocalPipelineIntegrationTests(unittest.TestCase):
    def test_real_loopback_redirect_partial_failure_full_failure_and_ipc(self):
        with tempfile.TemporaryDirectory(prefix="viphish-real-pipeline-") as temporary:
            root = Path(temporary)
            artifacts = root / "captures"
            artifacts.mkdir()
            database = ResearchCoreDatabase.create_new(
                root / "research.db", artifacts, ["URLScan"]
            )
            repository = ResearchCoreRepository(database)
            coordinator = CollectionCoordinator(database, root / "collection.lock")
            tasks = TaskService(coordinator, artifacts, PROJECT_ROOT)
            page_requested = threading.Event()
            page_gate = threading.Event()
            bound_port: list[int] = []
            requests_seen: list[tuple[str, str]] = []
            child_processes: list[subprocess.Popen] = []
            html = ("<!doctype html><html><head><title>ViPhish local fixture</title></head>"
                    "<body><main><h1>Local integration evidence</h1>"
                    "<p>Harmless owned test content.</p></main></body></html>").encode()

            class FixtureHandler(BaseHTTPRequestHandler):
                def log_message(self, *_args):
                    pass

                def _send(self, status, body=b"", headers=None, *, wait_for_capture=False):
                    self.send_response(status)
                    for key, value in (headers or {}).items():
                        self.send_header(key, value)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.flush()
                    if wait_for_capture:
                        page_requested.set()
                        page_gate.wait(25)
                    if body:
                        try:
                            self.wfile.write(body)
                            self.wfile.flush()
                        except (BrokenPipeError, ConnectionResetError):
                            pass

                def do_GET(self):
                    user_agent = self.headers.get("User-Agent", "")
                    requests_seen.append((self.path, user_agent))
                    live_check = user_agent.startswith(LIVE_CHECK_UA)
                    if self.path == "/redirect":
                        return self._send(302, headers={"Location": "/page"})
                    if self.path == "/capture-fail" and not live_check:
                        return self._send(302, headers={
                            "Location": f"http://missing.fixture.example:{bound_port[0]}/unavailable"
                        })
                    if self.path == "/page" and not live_check:
                        return self._send(200, html, {"Content-Type": "text/html; charset=utf-8"},
                                          wait_for_capture=True)
                    return self._send(200, html, {"Content-Type": "text/html; charset=utf-8"})

            server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
            server.daemon_threads = True
            bound_port.append(server.server_port)
            server_thread = threading.Thread(target=server.serve_forever, daemon=True)
            server_thread.start()
            process = None
            try:
                real_popen = subprocess.Popen

                def local_worker_popen(command, *args, **kwargs):
                    command = list(command)
                    if "backend.modules.collection.playwright.core_runner" in command:
                        command[command.index("backend.modules.collection.playwright.core_runner")] = (
                            "tests.real_pipeline_worker"
                        )
                        child = real_popen(command, *args, **kwargs)
                        child_processes.append(child)
                        return child
                    return real_popen(command, *args, **kwargs)

                origin = f"http://fixture.example:{server.server_port}"
                missing = f"http://missing.fixture.example:{server.server_port}"
                candidates = [
                    {"original_url": origin + "/redirect"},
                    {"original_url": origin + "/redirect"},  # exact duplicate in one Collection
                    {"original_url": origin + "/screenshot-failure"},
                    {"original_url": origin + "/capture-fail"},
                    {"original_url": missing + "/offline"},
                ]
                with patch("backend.viphish_app.services.tasks.subprocess.Popen",
                           side_effect=local_worker_popen):
                    task = tasks.start("URLScan", "real local-only integration", candidates,
                                       capture_workers=4)
                collection_id = task["collection_id"]
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline and not page_requested.is_set():
                    current = tasks.get(task["task_id"])
                    if current["status"] not in tasks.ACTIVE_STATUSES:
                        self.fail(f"Real worker exited before browser fixture request: {current}; "
                                  f"requests={requests_seen}")
                    time.sleep(0.05)
                self.assertTrue(page_requested.wait(1), "Playwright did not request the redirect target")

                process = child_processes[-1]
                self.assertEqual(tasks.pause(task["task_id"])["status"], "PAUSED")
                state_path = Path(f"/proc/{process.pid}/stat")
                deadline = time.monotonic() + 1
                paused_state = ""
                while time.monotonic() < deadline:
                    paused_state = state_path.read_text().split(")", 1)[1].split()[0]
                    if paused_state.lower() == "t":
                        break
                    time.sleep(.01)
                self.assertEqual(paused_state.lower(), "t")
                db_path = str(database.path.resolve())
                open_targets = []
                for descriptor in Path(f"/proc/{process.pid}/fd").iterdir():
                    try:
                        target = os.readlink(descriptor)
                    except OSError:
                        continue
                    if target == db_path or target.startswith(db_path + "-"):
                        open_targets.append(target)
                self.assertEqual(open_targets, [], "worker must not open the research database")
                self.assertEqual(tasks.resume(task["task_id"])["status"], "RUNNING")
                page_gate.set()

                deadline = time.monotonic() + 70
                current = tasks.get(task["task_id"])
                while current["status"] in tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
                    time.sleep(0.05)
                    current = tasks.get(task["task_id"])
                self.assertEqual(current["status"], "COMPLETED", current)
                self.assertEqual(current["discovered"], 5)
                self.assertEqual(current["skipped_count"], 2)  # exact duplicate + DNS-dead candidate
                self.assertEqual(current["live_check"]["counts"]["LIVE"], 3)
                self.assertEqual(current["live_check"]["counts"]["DEAD"], 1)
                self.assertEqual(current["sample_count"], 2)
                self.assertEqual(current["error_count"], 2)
                self.assertEqual(current["completed"], 3)
                self.assertEqual(current["counts"]["SUCCESS"], 1)
                self.assertEqual(current["counts"]["PARTIAL"], 1)
                self.assertEqual(current["counts"]["FAILED"], 1)
                self.assertEqual(process.wait(timeout=2), 0)

                samples = repository.samples(collection_id, limit=20, offset=0)["items"]
                sample_urls = {row["original_url"]: row for row in samples}
                self.assertEqual(set(sample_urls), {
                    origin + "/redirect", origin + "/screenshot-failure"
                })
                success = sample_urls[origin + "/redirect"]
                partial = sample_urls[origin + "/screenshot-failure"]
                self.assertTrue(success["sample_id"] > 0)
                self.assertTrue(Path(artifacts / success["html_path"]).is_file())
                self.assertTrue(Path(artifacts / success["dom_path"]).is_file())
                self.assertTrue(Path(artifacts / success["screenshot_path"]).is_file())
                self.assertIn("Local integration evidence",
                              Path(artifacts / success["html_path"]).read_text())
                self.assertTrue(Path(artifacts / partial["html_path"]).is_file())
                self.assertTrue(Path(artifacts / partial["dom_path"]).is_file())
                self.assertIsNone(partial["screenshot_path"])
                self.assertEqual(repository.errors(collection_id, limit=20)["total"], 2)
                persisted_error_urls = {row["original_url"] for row in
                                        repository.errors(collection_id, limit=20)["items"]}
                self.assertEqual(persisted_error_urls, {
                    origin + "/screenshot-failure", origin + "/capture-fail"
                })
                self.assertIsNone(repository.sample_id_for_collection_original(
                    collection_id, origin + "/capture-fail"))
                self.assertIsNone(repository.sample_id_for_collection_original(
                    collection_id, missing + "/offline"))

                # The same exact URL is valid in a separate Collection.
                other_collection = coordinator.start("URLScan", "same URL in another Collection")
                self.assertTrue(coordinator.reserve_original_url(
                    other_collection, origin + "/redirect"
                ))
                self.assertTrue(coordinator.release_original_url(
                    other_collection, origin + "/redirect"
                ))
                coordinator.finish(other_collection)

                tables = {row[0] for row in database.connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
                self.assertEqual(tables, {
                    "collection_types", "collections", "urls", "samples",
                    "sample_labels", "sample_errors",
                })
                checkpoint_root = root / "checkpoints"
                checkpoint_metadata = json.loads(
                    (checkpoint_root / "metadata.json").read_text(encoding="utf-8")
                )
                self.assertEqual(checkpoint_metadata["total"], 0)
                self.assertFalse(any(path.name.startswith("collection_")
                                     for path in checkpoint_root.iterdir()))

                restarted = TaskService(coordinator, artifacts, PROJECT_ROOT)
                try:
                    self.assertEqual(restarted.list()["total"], 0)
                    with self.assertRaises(KeyError):
                        restarted.get(task["task_id"])
                    self.assertEqual(repository.collection(collection_id)["sample_count"], 2)
                finally:
                    restarted.shutdown()
            finally:
                page_gate.set()
                server.shutdown()
                server.server_close()
                server_thread.join(timeout=3)
                tasks.shutdown()
                if process is not None and process.poll() is None:
                    try:
                        os.killpg(process.pid, 15)
                    except ProcessLookupError:
                        pass
                    try:
                        process.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=2)
                repository.close()


if __name__ == "__main__":
    unittest.main()
