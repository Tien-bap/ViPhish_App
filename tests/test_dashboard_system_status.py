"""Isolated Dashboard status and URLScan credential configuration tests."""

import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
from http.server import ThreadingHTTPServer
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from backend.core.database.research_core import ResearchCoreDatabase
from backend.modules.collection.urlscan.api_key import (
    configure_worker_environment,
    resolve_api_key,
)
from backend.repositories.research_core import ResearchCoreRepository
from backend.viphish_app.api import handler


class DashboardSystemStatusTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-dashboard-status-")
        self.root = Path(self.temp.name)
        self.data_root = self.root / "data"
        artifacts = self.root / "captures"
        artifacts.mkdir()
        self.database = ResearchCoreDatabase.create_new(
            self.root / "research.db", artifacts, ["URLScan"]
        )
        self.repository = ResearchCoreRepository(self.database)
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), handler(self.repository, data_root=self.data_root)
        )
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.repository.close()
        self.temp.cleanup()

    def request(self, path, payload=None, method="GET"):
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        request = Request(
            self.base + path,
            data=body,
            method=method,
            headers={
                "Origin": self.base,
                "Content-Type": "application/json",
            } if body is not None else {},
        )
        try:
            with urlopen(request, timeout=3) as response:
                return response.status, json.loads(response.read())
        except HTTPError as error:
            try:
                return error.code, json.loads(error.read())
            finally:
                error.close()

    def test_dashboard_summary_includes_status_and_keeps_statistics_errors_explicit(self):
        with patch.dict(os.environ, {"URLSCAN_API_KEY": ""}):
            status, summary = self.request("/api/dashboard/summary")
            self.assertEqual(status, 200)
            self.assertTrue(summary["statistics_available"])
            self.assertTrue(summary["system"]["database"]["ready"])
            self.assertFalse(summary["system"]["urlscan"]["configured"])

            with patch("backend.viphish_app.api.ResearchCoreViews.dashboard_summary",
                       side_effect=sqlite3.OperationalError("isolated query failure")):
                status, summary = self.request("/api/dashboard/summary")
            self.assertEqual(status, 200)
            self.assertFalse(summary["statistics_available"])
            self.assertNotIn("collection", summary)
            self.assertTrue(summary["system"]["database"]["ready"])

            with patch.object(self.database, "ping",
                              side_effect=sqlite3.OperationalError("isolated health failure")):
                status, health = self.request("/api/status")
            self.assertEqual(status, 200)
            self.assertFalse(health["ready"])
            self.assertFalse(health["database"]["ready"])

    def test_save_replace_clear_and_new_worker_key_resolution(self):
        environment = {"URLSCAN_API_KEY": "environment-fixture"}
        with patch.dict(os.environ, environment):
            _, health = self.request("/api/status")
            self.assertEqual(health["urlscan"], {"configured": True, "source": "environment"})

            first = "first-fixture-key"
            status, saved = self.request("/api/settings/urlscan", {"api_key": first}, "POST")
            self.assertEqual(status, 200)
            self.assertEqual(saved["urlscan"], {"configured": True, "source": "file"})
            self.assertNotIn(first, json.dumps(saved))
            secret_path = self.data_root / "secrets" / "urlscan_api_key"
            self.assertEqual(secret_path.read_text(encoding="utf-8"), first)
            self.assertEqual(secret_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual((secret_path.parent.stat().st_mode & 0o777), 0o700)

            first_task_environment = configure_worker_environment(
                dict(environment), self.data_root, "urlscan"
            )
            self.assertEqual(first_task_environment["URLSCAN_API_KEY"], first)

            second = "replacement-fixture-key"
            status, replaced = self.request("/api/settings/urlscan", {"api_key": second}, "POST")
            self.assertEqual(status, 200)
            self.assertEqual(replaced["urlscan"]["source"], "file")
            self.assertNotIn(second, json.dumps(replaced))
            second_task_environment = configure_worker_environment(
                dict(environment), self.data_root, "urlscan"
            )
            self.assertEqual(second_task_environment["URLSCAN_API_KEY"], second)

            status, cleared = self.request("/api/settings/urlscan", {"clear": True}, "POST")
            self.assertEqual(status, 200)
            self.assertEqual(cleared["urlscan"], {"configured": False, "source": None})
            self.assertNotIn(first, json.dumps(cleared))
            self.assertNotIn(second, json.dumps(cleared))
            self.assertEqual(resolve_api_key(self.data_root, environment), (None, "file"))
            new_task_environment = configure_worker_environment(
                dict(environment), self.data_root, "urlscan"
            )
            self.assertNotIn("URLSCAN_API_KEY", new_task_environment)
            self.assertEqual(first_task_environment["URLSCAN_API_KEY"], first)
            self.assertEqual(second_task_environment["URLSCAN_API_KEY"], second)

    def test_key_validation_does_not_echo_credentials_and_rules_list_gets_are_removed(self):
        sentinel = "invalid-fixture-key"
        for payload in (
            {"api_key": "  "},
            {"api_key": "x" * 513},
            {"api_key": sentinel, "unexpected": True},
        ):
            status, body = self.request("/api/settings/urlscan", payload, "POST")
            self.assertEqual(status, 400)
            self.assertNotIn(sentinel, json.dumps(body))
        self.assertFalse((self.data_root / "secrets" / "urlscan_api_key").exists())

        for path in ("/api/cqf/rules", "/api/review/cqf/rules",
                     "/api/vrf/rules", "/api/review/vrf/rules"):
            status, _ = self.request(path)
            self.assertEqual(status, 404, path)

        with patch.dict(os.environ, {"URLSCAN_API_KEY": ""}):
            status, health = self.request("/api/status")
        self.assertEqual(status, 200)
        self.assertNotIn(sentinel, json.dumps(health))


if __name__ == "__main__":
    unittest.main()
