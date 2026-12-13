"""Automatic CQF/VRF collection labeling against isolated six-table fixtures."""

import json
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch

from backend.core.database.research_core import CollectionCoordinator, ResearchCoreDatabase
from backend.repositories.research_core import ResearchCoreRepository
from backend.viphish_app.api import handler


class ReviewAutomaticLabelingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-auto-review-")
        self.root = Path(self.temp.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        (self.artifacts / "page.html").write_text("<html>fixture</html>", encoding="utf-8")
        (self.artifacts / "dom.json").write_text(
            json.dumps({"title": "Fixture", "visible_text": "Fixture account portal"}),
            encoding="utf-8",
        )
        self.db = ResearchCoreDatabase.create_new(
            self.root / "core.db", self.artifacts, ["URLScan"]
        )
        self.repo = ResearchCoreRepository(self.db)
        self.collection_id = self.db.create_collection("URLScan", "Automatic review fixture")
        self.sample_id = self.add_sample(self.collection_id, "first.example.test")
        self.coordinator = CollectionCoordinator(self.db, self.root / "collection.lock")
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), handler(self.repo, coordinator=self.coordinator)
        )
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.db.close()
        self.temp.cleanup()

    def add_sample(self, collection_id, hostname):
        url = f"https://{hostname}/login"
        return self.db.save_capture(
            collection_id, original_url=url, normalized_url=url, hostname=hostname,
            registered_domain="example.test",
            artifacts={"html_path": "page.html", "dom_path": "dom.json"},
        )

    def get_json(self, path):
        with urlopen(self.base + path, timeout=4) as response:
            return response.status, json.loads(response.read())

    def post_json(self, path, value):
        request = Request(
            self.base + path, data=json.dumps(value).encode(), method="POST",
            headers={"Content-Type": "application/json", "Origin": self.base},
        )
        with urlopen(request, timeout=4) as response:
            return response.status, json.loads(response.read())

    def expect_post_error(self, path, value, status):
        request = Request(
            self.base + path, data=json.dumps(value).encode(), method="POST",
            headers={"Content-Type": "application/json", "Origin": self.base},
        )
        with self.assertRaises(HTTPError) as caught:
            urlopen(request, timeout=4)
        self.assertEqual(caught.exception.code, status)
        body = json.loads(caught.exception.read())
        caught.exception.close()
        return body

    def completion(self, stage, completed=True):
        return self.post_json("/api/review/completion", {
            "run_id": str(self.collection_id), "stage": stage, "completed": completed,
        })

    def run_filter(self, name):
        status, started = self.post_json(
            f"/api/review/{name.lower()}/run", {"collection_id": str(self.collection_id)}
        )
        self.assertEqual(status, 202)
        self.assertEqual(started["status"], "RUNNING")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            _, progress = self.get_json(
                f"/api/review/{name.lower()}/progress?collection_id={self.collection_id}"
            )
            if progress["status"] != "RUNNING":
                return progress
            time.sleep(0.01)
        self.fail(f"{name} did not finish in the isolated fixture")

    def test_cqf_reruns_collection_and_replaces_manual_and_unlabeled_values(self):
        manual_id = self.sample_id
        unlabeled_id = self.add_sample(self.collection_id, "unlabeled.example.test")
        unknown_id = self.add_sample(self.collection_id, "unknown.example.test")
        outside_collection = self.db.create_collection("URLScan", "Outside automatic review")
        outside_id = self.add_sample(outside_collection, "outside.example.test")

        self.repo.set_label(manual_id, "A", "QUALITY", "Research note")
        self.repo.set_label(manual_id, "B", "VN_RELEVANT")
        self.repo.set_label(manual_id, "C", "PHISHING")
        self.repo.set_label(manual_id, "D", "INCLUDE")
        self.repo.set_label(unknown_id, "A", "QUALITY", "Keep this note")
        self.repo.set_label(outside_id, "A", "NO_QUALITY")

        first = iter(("NO_QUALITY", "HAS_QUALITY", "UNKNOWN"))
        with patch("backend.repositories.cqf.enabled_rule_ids", return_value=set()), \
                patch("backend.repositories.cqf.classify_dom",
                      side_effect=lambda *_args, **_kwargs: {
                          "label": next(first), "reason": "fixture result",
                      }):
            progress = self.run_filter("CQF")
        self.assertEqual((progress["status"], progress["processed"], progress["total"]),
                         ("DONE", 3, 3))
        self.assertEqual(self.repo.label(manual_id, "A")["label"], "NO_QUALITY")
        self.assertEqual(self.repo.label(manual_id, "A")["comment"], "Research note")
        self.assertEqual(self.repo.label(unlabeled_id, "A")["label"], "QUALITY")
        self.assertEqual(self.repo.label(unknown_id, "A")["label"], "QUALITY")
        self.assertEqual(self.repo.label(unknown_id, "A")["comment"], "Keep this note")
        for stage in ("B", "C", "D"):
            self.assertIsNone(self.repo.label(manual_id, stage)["label"])
        self.assertEqual(self.repo.label(outside_id, "A")["label"], "NO_QUALITY")
        self.assertEqual(self.db.collection_detail(self.collection_id)["review_stage"], 0)

        second = iter(("HAS_QUALITY", "NO_QUALITY", "UNKNOWN"))
        with patch("backend.repositories.cqf.enabled_rule_ids", return_value=set()), \
                patch("backend.repositories.cqf.classify_dom",
                      side_effect=lambda *_args, **_kwargs: {
                          "label": next(second), "reason": "rerun result",
                      }):
            progress = self.run_filter("CQF")
        self.assertEqual((progress["status"], progress["processed"], progress["total"]),
                         ("DONE", 3, 3))
        self.assertEqual(self.repo.label(manual_id, "A")["label"], "QUALITY")
        self.assertEqual(self.repo.label(unlabeled_id, "A")["label"], "NO_QUALITY")
        self.assertEqual(self.repo.label(unknown_id, "A")["label"], "QUALITY")
        self.assertEqual(self.repo.label(unknown_id, "A")["comment"], "Keep this note")
        counts = self.repo.view_label_counts({"run_id": str(self.collection_id)}, "A")
        self.assertEqual(counts["population"], 3)
        self.assertEqual({row["label"]: row["n"] for row in counts["rows"]}, {
            "QUALITY": 2, "NO_QUALITY": 1,
        })
        _, idle = self.get_json(
            f"/api/review/cqf/progress?collection_id={self.collection_id}"
        )
        self.assertEqual(idle["status"], "IDLE")

    def test_vrf_reruns_only_stage_b_eligible_samples_and_invalidates_dependents(self):
        manual_id = self.sample_id
        second_id = self.add_sample(self.collection_id, "second.example.test")
        third_id = self.add_sample(self.collection_id, "third.example.test")
        ineligible_id = self.add_sample(self.collection_id, "ineligible.example.test")
        outside_collection = self.db.create_collection("URLScan", "Outside VRF fixture")
        outside_id = self.add_sample(outside_collection, "outside-vrf.example.test")

        self.repo.set_label(manual_id, "A", "QUALITY")
        self.repo.set_label(manual_id, "B", "VN_RELEVANT", "Research note")
        self.repo.set_label(manual_id, "C", "SAFE")
        self.repo.set_label(manual_id, "D", "INCLUDE")
        self.repo.set_label(second_id, "A", "QUALITY")
        self.repo.set_label(third_id, "A", "QUALITY")
        self.repo.set_label(ineligible_id, "A", "NO_QUALITY")
        self.repo.set_label(outside_id, "A", "QUALITY")
        self.repo.set_label(outside_id, "B", "VN_RELEVANT")

        first = iter(("NOT_VN_RELEVANT", "UNKNOWN", "VN_RELEVANT"))
        with patch("backend.repositories.vrf.enabled_rule_ids", return_value=set()), \
                patch("backend.repositories.vrf.classify",
                      side_effect=lambda *_args, **_kwargs: {
                          "label": next(first), "reason": "fixture result",
                      }):
            progress = self.run_filter("VRF")
        self.assertEqual((progress["status"], progress["processed"], progress["total"]),
                         ("DONE", 3, 3))
        self.assertEqual(self.repo.label(manual_id, "B")["label"], "NOT_VN_RELEVANT")
        self.assertEqual(self.repo.label(manual_id, "B")["comment"], "Research note")
        self.assertEqual(self.repo.label(second_id, "B")["label"], "UNDETERMINED")
        self.assertEqual(self.repo.label(third_id, "B")["label"], "VN_RELEVANT")
        self.assertIsNone(self.repo.label(manual_id, "C")["label"])
        self.assertIsNone(self.repo.label(manual_id, "D")["label"])
        self.assertIsNone(self.repo.label(ineligible_id, "B")["label"])
        self.assertEqual(self.repo.label(outside_id, "B")["label"], "VN_RELEVANT")

        second = iter(("VN_RELEVANT", "NOT_VN_RELEVANT", "UNKNOWN"))
        with patch("backend.repositories.vrf.enabled_rule_ids", return_value=set()), \
                patch("backend.repositories.vrf.classify",
                      side_effect=lambda *_args, **_kwargs: {
                          "label": next(second), "reason": "rerun result",
                      }):
            progress = self.run_filter("VRF")
        self.assertEqual((progress["status"], progress["processed"], progress["total"]),
                         ("DONE", 3, 3))
        self.assertEqual(self.repo.label(manual_id, "B")["label"], "VN_RELEVANT")
        self.assertEqual(self.repo.label(manual_id, "B")["comment"], "Research note")
        self.assertEqual(self.repo.label(second_id, "B")["label"], "NOT_VN_RELEVANT")
        self.assertEqual(self.repo.label(third_id, "B")["label"], "UNDETERMINED")
        self.assertIsNone(self.repo.label(manual_id, "C")["label"])
        self.assertEqual(self.db.collection_detail(self.collection_id)["review_stage"], 0)

    def test_review_stage_api_gate_and_unconfirm_allow_rerun(self):
        self.repo.set_label(self.sample_id, "A", "QUALITY")
        self.repo.set_label(self.sample_id, "B", "VN_RELEVANT")
        self.repo.set_label(self.sample_id, "C", "SAFE")

        self.completion("QUALITY")
        self.assertEqual(self.db.collection_detail(self.collection_id)["review_stage"], 1)
        self.expect_post_error("/api/review/cqf/run", {
            "collection_id": str(self.collection_id),
        }, 409)
        self.assertEqual(self.run_filter("VRF")["status"], "DONE")
        self.repo.set_label(self.sample_id, "B", "VN_RELEVANT")
        self.repo.set_label(self.sample_id, "C", "SAFE")

        self.completion("VIETNAM")
        self.assertEqual(self.db.collection_detail(self.collection_id)["review_stage"], 2)
        for name in ("cqf", "vrf"):
            self.expect_post_error(f"/api/review/{name}/run", {
                "collection_id": str(self.collection_id),
            }, 409)

        self.completion("PHISHING")
        self.assertEqual(self.db.collection_detail(self.collection_id)["review_stage"], 3)
        for name in ("cqf", "vrf"):
            self.expect_post_error(f"/api/review/{name}/run", {
                "collection_id": str(self.collection_id),
            }, 409)

        self.completion("VIETNAM", False)
        self.assertEqual(self.db.collection_detail(self.collection_id)["review_stage"], 1)
        self.assertEqual(self.run_filter("VRF")["status"], "DONE")
        self.expect_post_error("/api/review/cqf/run", {
            "collection_id": str(self.collection_id),
        }, 409)

        self.completion("QUALITY", False)
        self.assertEqual(self.db.collection_detail(self.collection_id)["review_stage"], 0)
        self.assertEqual(self.run_filter("CQF")["status"], "DONE")
        self.assertEqual(self.run_filter("VRF")["status"], "DONE")
        self.expect_post_error("/api/review/cqf/evaluate", {
            "sample_id": self.sample_id, "apply": True,
        }, 400)

    def test_concurrent_run_rejected_and_stage_confirmation_wins_transaction_race(self):
        self.repo.set_label(self.sample_id, "A", "QUALITY")
        entered = threading.Event()
        release = threading.Event()

        def classify(*_args, **_kwargs):
            entered.set()
            if not release.wait(4):
                raise TimeoutError("test did not release the classifier")
            return {"label": "NO_QUALITY", "reason": "race fixture"}

        with patch("backend.repositories.cqf.enabled_rule_ids", return_value=set()), \
                patch("backend.repositories.cqf.classify_dom", side_effect=classify):
            status, started = self.post_json("/api/review/cqf/run", {
                "collection_id": str(self.collection_id),
            })
            self.assertEqual(status, 202)
            self.assertEqual(started["status"], "RUNNING")
            self.assertTrue(entered.wait(3), "CQF classifier did not start")
            self.expect_post_error("/api/review/cqf/run", {
                "collection_id": str(self.collection_id),
            }, 409)
            _, completion = self.completion("QUALITY")
            self.assertEqual(completion["review_stage"], 1)
            release.set()

            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                _, progress = self.get_json(
                    f"/api/review/cqf/progress?collection_id={self.collection_id}"
                )
                if progress["status"] != "RUNNING":
                    break
                time.sleep(0.01)
            self.assertEqual(progress["status"], "FAILED")
            self.assertIn("Stage A", progress["error"])
            self.assertEqual(self.repo.label(self.sample_id, "A")["label"], "QUALITY")

    def test_run_requires_one_real_collection_id_and_rejects_all_scope(self):
        self.expect_post_error("/api/review/cqf/run", {"collection_id": "ALL"}, 400)
        self.expect_post_error("/api/review/vrf/run", {
            "collection_id": str(self.collection_id), "scope": "all",
        }, 400)


if __name__ == "__main__":
    unittest.main()
