"""Smoke the real capture child over stdin/stdout IPC without collecting a URL."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class WorkerProcessIntegrationTests(unittest.TestCase):
    def test_core_runner_process_emits_completion_and_exits_cleanly(self):
        if importlib.util.find_spec("playwright") is None:
            self.skipTest("Playwright is unavailable in this Python environment")
        from playwright.sync_api import sync_playwright

        with sync_playwright() as playwright:
            if not Path(playwright.chromium.executable_path).is_file():
                self.skipTest("Playwright Chromium is not installed")

        with tempfile.TemporaryDirectory(prefix="viphish-worker-ipc-") as temporary:
            artifact_root = Path(temporary) / "captures"
            artifact_root.mkdir()
            task_id = "a" * 32
            payload = {
                "task_id": task_id,
                "collection_id": 987654,
                "collection_type": "URLScan",
                "capture_workers": 4,
                "candidates": [],
                "artifact_root": str(artifact_root),
                "parent_pid": os.getpid(),
                "parent_start_time": None,
            }
            environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
            process = subprocess.Popen(
                [sys.executable, "-B", "-u", "-m",
                 "backend.modules.collection.playwright.core_runner"],
                cwd=PROJECT_ROOT, env=environment, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", start_new_session=True,
            )
            try:
                stdout, stderr = process.communicate(json.dumps(payload) + "\n", timeout=45)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                self.fail("Capture worker did not exit after an empty local fixture")
            self.assertEqual(list(artifact_root.iterdir()), [])

        self.assertEqual(process.returncode, 0, stderr[-1000:])
        events = [json.loads(line) for line in stdout.splitlines() if line.strip()]
        self.assertEqual([event["type"] for event in events], [
            "live_check_progress", "live_check_finished", "worker_finished"
        ])
        self.assertTrue(all(event["task_id"] == task_id for event in events))
        self.assertEqual(events[1]["selected"], 0)
        self.assertEqual(events[1]["completed"], 0)
        self.assertEqual(events[1]["capture_selected"], 0)
        self.assertEqual(events[2]["selected"], 0)
        self.assertEqual(events[2]["completed"], 0)


class CoreRunnerConfigurationTests(unittest.IsolatedAsyncioTestCase):
    async def test_task_worker_count_sets_playwright_context_and_batch_configuration(self):
        from backend.modules.collection.playwright import core_runner

        captured_configs = []

        class FixtureLiveCheckStore:
            def __init__(self, *_args, **_kwargs):
                self.state = {"counts": {}, "selected": 0, "completed": 0}

        class FixtureCaptureStore:
            def __init__(self, _task_id, _collection_id, _candidates, config, **_kwargs):
                captured_configs.append(dict(config))

            def finish(self, *_args):
                pass

        with tempfile.TemporaryDirectory(prefix="viphish-runner-config-") as temporary:
            payload = {
                "task_id": "b" * 32, "collection_id": 12,
                "collection_type": "URLScan", "capture_workers": 6,
                "candidates": [], "artifact_root": temporary,
                "parent_pid": None,
            }
            with patch("backend.modules.collection.live_check.runner.run_cycle",
                       new=AsyncMock(return_value={})), \
                 patch.object(core_runner, "LiveCheckStore", FixtureLiveCheckStore), \
                 patch.object(core_runner, "CoreCaptureStore", FixtureCaptureStore), \
                 patch.object(core_runner, "emit"):
                await core_runner.run(payload)

        self.assertEqual(captured_configs[0]["concurrent_contexts"], 6)
        self.assertEqual(captured_configs[0]["batch_size"], 12)


if __name__ == "__main__":
    unittest.main()
