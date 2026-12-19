import json
import contextlib
import io
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch

from backend.core.database.research_core import CollectionCoordinator, ResearchCoreDatabase
from backend.repositories.research_core import ResearchCoreRepository
from backend.viphish_app.api import handler


class ResearchCoreAPITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-core-api-")
        self.root = Path(self.temp.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        (self.artifacts / "page.html").write_text("<html>page</html>", encoding="utf-8")
        self.db = ResearchCoreDatabase.create_new(self.root / "core.db", self.artifacts, ["URLScan"])
        self.repo = ResearchCoreRepository(self.db)
        self.collection_id = self.db.create_collection("URLScan", "API test")
        self.sample_id = self.db.save_capture(
            self.collection_id, original_url="https://api.example.test/login",
            normalized_url="https://api.example.test/login", hostname="api.example.test",
            registered_domain="example.test", artifacts={"html_path": "page.html"},
        )
        self.db.finish_collection(self.collection_id, finished_at="2026-11-01T00:01:00.000Z")
        self.coordinator = CollectionCoordinator(self.db, self.root / "collection.lock")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.repo, coordinator=self.coordinator))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.db.close()
        self.temp.cleanup()

    def get_json(self, path):
        with urlopen(self.base + path, timeout=3) as response:
            return json.loads(response.read())

    def post_json(self, path, value):
        request = Request(self.base + path, data=json.dumps(value).encode(), method="POST",
                          headers={"Content-Type": "application/json", "Origin": self.base})
        with urlopen(request, timeout=3) as response:
            return response.status, json.loads(response.read())

    def test_collection_types_and_samples_are_exposed_with_core_ids(self):
        self.assertEqual(self.get_json("/api/collection-types")["items"][0]["name"], "URLScan")
        detail = self.get_json(f"/api/collections/{self.collection_id}/samples")
        self.assertEqual(detail["items"][0]["sample_id"], self.sample_id)
        self.assertEqual(detail["items"][0]["original_url"], "https://api.example.test/login")

    def test_collection_history_api_returns_five_item_page_metadata(self):
        for index in range(1, 11):
            collection_id = self.db.create_collection("URLScan", f"API test {index}")
            with self.db.transaction() as connection:
                connection.execute("UPDATE collections SET started_at=?,finished_at=? WHERE id=?",
                                   (f"2026-11-{index:02d}T00:00:00.000Z",
                                    f"2026-11-{index:02d}T00:01:00.000Z", collection_id))

        first = self.get_json("/api/data-center/runs?summary=1&page=1&page_size=25")
        second = self.get_json("/api/data-center/runs?summary=1&page=2&page_size=25")
        self.assertEqual((first["page"], first["page_size"], first["total_items"],
                          first["total_pages"]), (1, 5, 11, 3))
        self.assertEqual(len(first["items"]), 5)
        self.assertEqual(len(second["items"]), 5)
        self.assertEqual(set(item["id"] for item in first["items"])
                         & set(item["id"] for item in second["items"]), set())
        last = self.get_json("/api/data-center/runs?summary=1&page=999")
        self.assertEqual((last["page"], len(last["items"])), (3, 1))

        with self.assertRaises(HTTPError) as invalid:
            self.get_json("/api/data-center/runs?summary=1&page=0")
        self.assertEqual(invalid.exception.code, 400)
        invalid.exception.close()

    def test_history_api_counts_empty_error_only_and_duplicate_normalized_samples(self):
        def make_collection(name, *, finished=True):
            collection_id = self.db.create_collection("URLScan", name)
            with self.db.transaction() as connection:
                connection.execute("UPDATE collections SET name=?,started_at=?,finished_at=? WHERE id=?",
                                   (name, "2026-11-02T00:00:00.000Z",
                                    "2026-11-02T00:01:00.000Z" if finished else None,
                                    collection_id))
            return collection_id

        empty_id = make_collection("Empty History")
        errors_id = make_collection("Errors Only History")
        duplicate_id = make_collection("Duplicate Normalized History")
        unfinished_id = make_collection("Unfinished History", finished=False)
        self.db.record_error(errors_id, "https://error.example.test/", {
            "error_stage": "NAVIGATION", "error_code": "TIMEOUT", "error_message": "fixture",
        })
        for original in ("https://dup.example.test/login?one=1",
                         "https://dup.example.test/login?two=2"):
            self.db.save_capture(
                duplicate_id, original_url=original,
                normalized_url="https://dup.example.test/login", hostname="dup.example.test",
                registered_domain="example.test", artifacts={"html_path": "page.html"},
            )
        self.db.save_capture(
            unfinished_id, original_url="https://unfinished.example.test/",
            normalized_url="https://unfinished.example.test/", hostname="unfinished.example.test",
            registered_domain="example.test", artifacts={"html_path": "page.html"},
        )

        history = self.get_json("/api/data-center/runs?summary=1&page_size=25")
        by_id = {item["id"]: item for item in history["items"]}
        self.assertNotIn(unfinished_id, by_id)
        self.assertEqual(set(by_id[empty_id]), {
            "id", "collection_id", "name", "source", "collection_type", "status",
            "recovery_available", "started_at", "finished_at",
            "sample_count", "error_count", "unique_normalized_url_count", "statistics",
        })
        self.assertEqual(by_id[empty_id]["collection_id"], empty_id)
        self.assertEqual(by_id[empty_id]["source"], "urlscan")
        self.assertFalse(by_id[empty_id]["recovery_available"])
        self.assertEqual((by_id[empty_id]["sample_count"], by_id[empty_id]["error_count"],
                          by_id[empty_id]["unique_normalized_url_count"]), (0, 0, 0))
        self.assertEqual((by_id[errors_id]["sample_count"], by_id[errors_id]["error_count"],
                          by_id[errors_id]["unique_normalized_url_count"]), (0, 1, 0))
        self.assertEqual((by_id[duplicate_id]["sample_count"], by_id[duplicate_id]["error_count"],
                          by_id[duplicate_id]["unique_normalized_url_count"]), (2, 0, 1))
        self.assertIsNone(by_id[duplicate_id]["status"])

        detail = self.get_json(f"/api/data-center/run/{duplicate_id}")
        self.assertEqual(detail, by_id[duplicate_id])

    def test_dashboard_resource_monitoring_endpoint_is_removed(self):
        with self.assertRaises(HTTPError) as response:
            self.get_json("/api/memory")
        self.assertEqual(response.exception.code, 404)
        response.exception.close()

    def test_removed_noop_legacy_endpoints_return_not_found(self):
        for endpoint in ("/api/labeled-data/ml-review/history", "/api/artifact-resolver/stats"):
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(HTTPError) as response:
                    self.get_json(endpoint)
                self.assertEqual(response.exception.code, 404)
                response.exception.close()

    def test_sample_detail_is_resolved_by_sample_id(self):
        detail = self.get_json(f"/api/samples/{self.sample_id}")
        self.assertEqual(detail["sample_id"], self.sample_id)
        self.assertEqual(detail["collection_id"], self.collection_id)
        self.assertEqual(detail["original_url"], "https://api.example.test/login")
        self.assertEqual(detail["html_path"], "page.html")
        self.assertEqual(detail["related_samples"], [])

    def test_artifact_endpoint_streams_file_without_reading_it_all_at_once(self):
        endpoints = (
            f"/api/artifact/{self.sample_id}/html",
            f"/api/samples/{self.sample_id}/artifacts/html",
        )
        for endpoint in endpoints:
            with self.subTest(endpoint=endpoint):
                with patch.object(Path, "read_bytes",
                                  side_effect=AssertionError("artifact must stream")):
                    with urlopen(self.base + endpoint, timeout=3) as response:
                        self.assertEqual(response.status, 200)
                        self.assertEqual(response.read(), b"<html>page</html>")
                        self.assertEqual(response.headers.get("Content-Length"), "17")
                        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")

    def test_ml_training_samples_are_eligible_paginated_and_filtered_by_collection_id(self):
        self.repo.set_label(self.sample_id, "A", "QUALITY")
        self.repo.set_label(self.sample_id, "B", "VN_RELEVANT")
        self.repo.set_label(self.sample_id, "C", "SAFE")
        self.repo.set_label(self.sample_id, "D", "INCLUDE")
        collection_id = self.db.create_collection("URLScan", "A named collection")
        with self.db.transaction() as connection:
            connection.execute("UPDATE collections SET name=? WHERE id=?",
                               ("A named collection", collection_id))
        second_id = self.db.save_capture(
            collection_id, original_url="https://shared.example.test/login?other=1",
            normalized_url="https://shared.example.test/login", hostname="shared.example.test",
            registered_domain="example.test", artifacts={"html_path": "page.html"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "PHISHING"), ("D", "INCLUDE")):
            self.repo.set_label(second_id, stage, label)
        third_id = self.db.save_capture(
            collection_id, original_url="https://safe.shared.example.test/",
            normalized_url="https://safe.shared.example.test/", hostname="safe.shared.example.test",
            registered_domain="example.test", artifacts={"html_path": "page.html"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "SAFE"), ("D", "INCLUDE")):
            self.repo.set_label(third_id, stage, label)
        ineligible_id = self.db.save_capture(
            collection_id, original_url="https://ineligible.example.test/",
            normalized_url="https://ineligible.example.test/", hostname="ineligible.example.test",
            registered_domain="example.test", artifacts={"html_path": "page.html"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "OTHER")):
            self.repo.set_label(ineligible_id, stage, label)

        listing = self.get_json("/api/ml-training/samples?ml_decision=INCLUDE&ml_training_view=1")
        self.assertEqual(listing["total"], 3)
        self.assertEqual({item["sample_id"] for item in listing["items"]},
                         {self.sample_id, second_id, third_id})
        self.assertEqual(self.get_json("/api/ml-training/summary"), {
            "total_include": 3,
            "labels": {"PHISHING": 1, "SAFE": 2},
        })
        page = self.get_json(
            f"/api/ml-training/samples?collection_id={collection_id}&provider=URLScan&"
            "phishing_label=PHISHING&page_size=1&sort=sample_asc"
        )
        self.assertEqual((page["total"], page["page_size"]), (1, 1))
        item = page["items"][0]
        self.assertEqual(item["sample_id"], second_id)
        self.assertEqual(item["collection_id"], collection_id)
        self.assertEqual(item["collection_name"], "A named collection")
        self.assertEqual(item["phishing_label"], "PHISHING")
        first_page = self.get_json(
            f"/api/ml-training/samples?collection_id={collection_id}&page_size=1&sort=sample_asc"
        )
        second_page = self.get_json(
            f"/api/ml-training/samples?collection_id={collection_id}&page_size=1&page=2&sort=sample_asc"
        )
        self.assertEqual((first_page["total"], first_page["page"], second_page["page"]), (2, 1, 2))
        self.assertEqual(first_page["items"][0]["sample_id"], second_id)
        self.assertEqual(second_page["items"][0]["sample_id"], third_id)
        self.assertNotIn(ineligible_id, {item["sample_id"] for item in listing["items"]})

    def test_ml_training_artifact_filter_and_card_payload_do_not_read_metadata(self):
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "SAFE"), ("D", "INCLUDE")):
            self.repo.set_label(self.sample_id, stage, label)
        with self.db.transaction() as connection:
            connection.execute(
                "UPDATE samples SET screenshot_path=?,metadata_path=? WHERE id=?",
                ("missing/screenshot.png", "missing/metadata.json", self.sample_id),
            )
        with patch.object(self.db, "artifact", side_effect=AssertionError("card list resolved a full artifact")):
            listing = self.get_json("/api/ml-training/samples")
        item = listing["items"][0]
        self.assertTrue(item["has_screenshot"])
        self.assertNotIn("metadata", item)
        self.assertEqual(item["sample_id"], self.sample_id)
        self.assertEqual(item["artifact_status"], "AVAILABLE")
        self.assertEqual(self.get_json("/api/ml-training/samples?artifact_status=AVAILABLE")["total"], 1)
        self.assertEqual(self.get_json("/api/ml-training/samples?artifact_status=MISSING")["total"], 0)

        self.assertEqual(self.get_json("/api/ml-training/samples?artifact_status=AVAILABLE")["total"], 1)
        self.assertEqual(self.get_json("/api/ml-training/samples?artifact_status=MISSING")["total"], 0)

    def test_primary_frontend_is_served_by_application_api(self):
        with urlopen(self.base + "/", timeout=3) as response:
            self.assertIn(b"ViPhish", response.read())

    def test_review_write_uses_sample_id_and_returns_conflict_version(self):
        _, saved = self.post_json("/api/review/label", {
            "sample_id": self.sample_id, "stage": "A", "label": "QUALITY",
            "comment": "reviewed", "expected_updated_at": None,
        })
        self.assertEqual(saved["sample_id"], self.sample_id)
        request = Request(self.base + "/api/review/label", data=json.dumps({
            "sample_id": self.sample_id, "stage": "A", "label": "NO_QUALITY",
            "expected_updated_at": "stale",
        }).encode(), method="POST", headers={"Content-Type": "application/json", "Origin": self.base})
        with self.assertRaises(HTTPError) as caught:
            urlopen(request, timeout=3)
        self.assertEqual(caught.exception.code, 409)
        caught.exception.close()

    def test_review_completion_api_persists_only_sequential_confirmed_stages(self):
        def completion(stage, completed=True):
            return self.post_json("/api/review/completion", {
                "run_id": str(self.collection_id), "stage": stage,
                "completed": completed,
            })

        with self.assertRaises(HTTPError) as caught:
            completion("VIETNAM")
        self.assertEqual(caught.exception.code, 400)
        caught.exception.close()
        with self.assertRaises(HTTPError) as caught:
            completion("QUALITY")
        self.assertEqual(caught.exception.code, 400)
        self.assertIn("0/1 đã gán nhãn", caught.exception.read().decode())
        caught.exception.close()

        self.repo.set_label(self.sample_id, "A", "QUALITY")
        _, stage_a = completion("QUALITY")
        self.assertEqual(stage_a["review_stage"], 1)
        self.assertTrue(stage_a["quality_completed"])
        with self.assertRaises(HTTPError) as caught:
            completion("PHISHING")
        self.assertEqual(caught.exception.code, 400)
        self.assertIn("Stage B", caught.exception.read().decode())
        caught.exception.close()
        with self.assertRaises(HTTPError) as caught:
            completion("VIETNAM")
        self.assertEqual(caught.exception.code, 400)
        caught.exception.close()

        self.repo.set_label(self.sample_id, "B", "VN_RELEVANT")
        _, stage_b = completion("VIETNAM")
        self.assertEqual(stage_b["review_stage"], 2)
        self.repo.set_label(self.sample_id, "C", "SAFE")
        _, stage_c = completion("PHISHING")
        self.assertEqual(stage_c["review_stage"], 3)
        self.assertEqual(self.get_json(
            f"/api/review/completion?run_id={self.collection_id}"
        )["review_stage"], 3)

        _, undone = completion("VIETNAM", False)
        self.assertEqual(undone["review_stage"], 1)
        self.assertTrue(undone["quality_completed"])
        self.assertFalse(undone["vn_completed"])
        self.assertFalse(undone["phishing_completed"])

    def test_empty_label_version_detects_a_concurrent_first_write(self):
        self.repo.set_label(self.sample_id, "A", "QUALITY")
        request = Request(self.base + "/api/review/label", data=json.dumps({
            "sample_id": self.sample_id, "stage": "A", "label": "NO_QUALITY",
            "expected_updated_at": None,
        }).encode(), method="POST", headers={"Content-Type": "application/json", "Origin": self.base})
        with self.assertRaises(HTTPError) as caught:
            urlopen(request, timeout=3)
        self.assertEqual(caught.exception.code, 409)
        self.assertEqual(json.loads(caught.exception.read())["current"]["label"], "QUALITY")
        caught.exception.close()

    def test_label_write_requires_an_explicit_expected_version(self):
        request = Request(self.base + "/api/review/label", data=json.dumps({
            "sample_id": self.sample_id, "stage": "A", "label": "QUALITY",
        }).encode(), method="POST", headers={"Content-Type": "application/json", "Origin": self.base})
        with self.assertRaises(HTTPError) as caught:
            urlopen(request, timeout=3)
        self.assertEqual(caught.exception.code, 400)
        caught.exception.close()

    def test_label_delete_requires_and_checks_the_current_version(self):
        _, saved = self.post_json("/api/review/label", {
            "sample_id": self.sample_id, "stage": "A", "label": "QUALITY",
            "expected_updated_at": None,
        })
        query = urlencode({"sample_id": self.sample_id, "stage": "A"})
        missing = Request(self.base + "/api/review/label?" + query,
                          method="DELETE", headers={"Origin": self.base})
        with self.assertRaises(HTTPError) as caught:
            urlopen(missing, timeout=3)
        self.assertEqual(caught.exception.code, 400)
        caught.exception.close()

        stale = Request(self.base + "/api/review/label?" + urlencode({
            "sample_id": self.sample_id, "stage": "A", "expected_updated_at": "stale",
        }), method="DELETE", headers={"Origin": self.base})
        with self.assertRaises(HTTPError) as caught:
            urlopen(stale, timeout=3)
        self.assertEqual(caught.exception.code, 409)
        caught.exception.close()

        current = Request(self.base + "/api/review/label?" + urlencode({
            "sample_id": self.sample_id, "stage": "A",
            "expected_updated_at": saved["updated_at"],
        }), method="DELETE", headers={"Origin": self.base})
        with urlopen(current, timeout=3) as response:
            self.assertEqual(response.status, 200)
        self.assertIsNone(self.repo.label(self.sample_id, "A")["label"])

    def test_errors_and_stats_are_read_from_core_tables(self):
        self.db.record_error(self.collection_id, "https://failed.example.test/", {
            "error_stage": "NAVIGATION", "error_code": "TIMEOUT",
        })
        self.assertEqual(self.get_json(f"/api/collections/{self.collection_id}/errors")["total"], 1)
        self.assertEqual(self.get_json("/api/stats")["sample_errors"], 1)

    def test_restored_labeled_data_views_include_stage_d_counts(self):
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "PHISHING"), ("D", "INCLUDE")):
            self.repo.set_label(self.sample_id, stage, label)
        summary = self.get_json("/api/labeled-data/summary")
        self.assertEqual(summary["ml_review"]["include"], 1)
        self.assertEqual(summary["ml_review"]["phishing_include"], 1)
        listing = self.get_json("/api/labeled-data/samples?ml_training_view=1&ml_decision=INCLUDE")
        self.assertEqual(listing["total"], 1)
        self.assertEqual(listing["items"][0]["sample_id"], self.sample_id)

    def test_sample_grid_apis_default_to_30_and_clamp_stale_pages(self):
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "SAFE"), ("D", "INCLUDE")):
            self.repo.set_label(self.sample_id, stage, label)
        expected = [self.sample_id]
        for index in range(30):
            sample_id = self.db.save_capture(
                self.collection_id,
                original_url=f"https://pagination-{index}.example.test/",
                normalized_url=f"https://pagination-{index}.example.test/",
                hostname=f"pagination-{index}.example.test",
                registered_domain="example.test", artifacts={"html_path": "page.html"},
            )
            for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                 ("C", "PHISHING" if index % 2 else "SAFE"),
                                 ("D", "INCLUDE")):
                self.repo.set_label(sample_id, stage, label)
            expected.append(sample_id)

        endpoints = ("/api/labeled-data/samples", "/api/ml-training/samples")
        for endpoint in endpoints:
            first = self.get_json(endpoint)
            second = self.get_json(endpoint + "?page=2")
            stale = self.get_json(endpoint + "?page=999")
            empty = self.get_json(
                f"{endpoint}?collection_id=999999&page=8"
            )

            self.assertEqual((first["total"], first["page"], first["page_size"],
                              len(first["items"])), (31, 1, 30, 30))
            self.assertEqual((second["page"], len(second["items"])), (2, 1))
            self.assertEqual((stale["page"], len(stale["items"])), (2, 1))
            self.assertEqual((empty["total"], empty["page"], empty["page_size"],
                              len(empty["items"])), (0, 1, 30, 0))
            actual = [item["sample_id"] for page in (first, second)
                      for item in page["items"]]
            self.assertEqual(len(actual), len(set(actual)))
            self.assertEqual(set(actual), set(expected))

    def test_stage_d_eligibility_filters_labels_and_training_by_sample(self):
        eligible_id = self.db.save_capture(
            self.collection_id, original_url="https://api.example.test/eligible",
            normalized_url="https://api.example.test/eligible", hostname="api.example.test",
            registered_domain="example.test", artifacts={"html_path": "page.html"},
        )
        ineligible_id = self.db.save_capture(
            self.collection_id, original_url="https://api.example.test/other",
            normalized_url="https://api.example.test/other", hostname="api.example.test",
            registered_domain="example.test", artifacts={"html_path": "page.html"},
        )
        incomplete_id = self.db.save_capture(
            self.collection_id, original_url="https://api.example.test/incomplete",
            normalized_url="https://api.example.test/incomplete", hostname="api.example.test",
            registered_domain="example.test", artifacts={"html_path": "page.html"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"), ("C", "SAFE")):
            self.repo.set_label(eligible_id, stage, label)
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"), ("C", "OTHER"),
                             ("D", "PENDING")):
            self.repo.set_label(ineligible_id, stage, label)
        self.repo.set_label(incomplete_id, "A", "QUALITY")

        labeled = self.get_json("/api/labeled-data/samples?page_size=10")
        self.assertEqual({item["sample_id"] for item in labeled["items"]},
                         {eligible_id, ineligible_id})
        state_by_id = {item["sample_id"]: item for item in labeled["items"]}
        self.assertEqual(state_by_id[eligible_id]["ml_review"]["decision"], "PENDING")
        self.assertIsNone(state_by_id[ineligible_id]["ml_review"])
        self.assertEqual(state_by_id[ineligible_id]["ml_decision"], "PENDING")
        self.assertEqual(self.get_json(
            "/api/labeled-data/samples?ml_decision=PENDING"
        )["total"], 1)
        self.assertIsNone(self.get_json(
            f"/api/data-center/sample/captures/{incomplete_id}?scope=run&run_id={self.collection_id}"
        )["ml_review"])

        summary = self.get_json("/api/labeled-data/summary")["ml_review"]
        self.assertEqual((summary["total_eligible"], summary["pending"]), (1, 1))
        with self.assertRaises(HTTPError) as caught:
            self.post_json("/api/labeled-data/ml-review", {
                "sample_id": ineligible_id, "decision": "INCLUDE", "note": "",
                "expected_version": 0, "expected_fingerprint": "",
            })
        self.assertEqual(caught.exception.code, 400)
        caught.exception.close()
        self.assertEqual(self.repo.label(ineligible_id, "D")["label"], "PENDING")

        pending = state_by_id[eligible_id]["ml_review"]
        _, included = self.post_json("/api/labeled-data/ml-review", {
            "sample_id": eligible_id, "decision": "INCLUDE", "note": "fixture note",
            "expected_version": pending["version"] or 0,
            "expected_fingerprint": pending["evidence_fingerprint"],
        })
        self.assertEqual(included["ml_review"]["decision"], "INCLUDE")
        self.assertEqual(included["ml_review"]["note"], "fixture note")
        training = self.get_json(
            "/api/labeled-data/samples?ml_decision=INCLUDE&ml_training_view=1"
        )
        self.assertEqual([item["sample_id"] for item in training["items"]], [eligible_id])
        self.assertEqual(self.get_json("/api/ml-training/summary")["total_include"], 1)

        current = included["ml_review"]
        sample_before_remove = self.db.sample(eligible_id)
        labels_before_remove = {stage: self.repo.label(eligible_id, stage)["label"]
                                for stage in ("A", "B", "C")}
        collection_stage_before_remove = self.db.collection_detail(self.collection_id)["review_stage"]
        _, removed = self.post_json("/api/ml-training/remove", {
            "sample_id": eligible_id, "expected_version": current["version"],
            "expected_fingerprint": current["evidence_fingerprint"],
        })
        self.assertEqual(removed["ml_review"]["decision"], "PENDING")
        self.assertEqual(self.repo.label(eligible_id, "D")["comment"], "fixture note")
        self.assertEqual({stage: self.repo.label(eligible_id, stage)["label"]
                          for stage in ("A", "B", "C")}, labels_before_remove)
        sample_after_remove = self.db.sample(eligible_id)
        self.assertEqual(sample_after_remove["sample_id"], sample_before_remove["sample_id"])
        self.assertEqual(sample_after_remove["html_path"], sample_before_remove["html_path"])
        self.assertTrue((self.artifacts / "page.html").is_file())
        self.assertEqual(self.db.collection_detail(self.collection_id)["review_stage"],
                         collection_stage_before_remove)
        self.assertEqual(self.get_json("/api/ml-training/summary")["total_include"], 0)
        self.assertEqual(self.get_json(
            "/api/labeled-data/samples?ml_decision=INCLUDE&ml_training_view=1"
        )["total"], 0)
        pending_page = self.get_json("/api/labeled-data/samples?ml_decision=PENDING")
        self.assertIn(eligible_id, {item["sample_id"] for item in pending_page["items"]})

    def test_ml_training_stage_d_status_filter_distinguishes_no_row_and_combines_filters(self):
        def add_training_sample(slug, stage_c, stage_d=None):
            sample_id = self.db.save_capture(
                self.collection_id, original_url=f"https://{slug}.example.test/login",
                normalized_url=f"https://{slug}.example.test/login",
                hostname=f"{slug}.example.test", registered_domain="example.test",
                artifacts={"html_path": "page.html"},
            )
            for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                 ("C", stage_c)):
                self.repo.set_label(sample_id, stage, label)
            if stage_d:
                self.repo.set_label(sample_id, "D", stage_d)
            return sample_id

        sample_ids = {
            "INCLUDE": add_training_sample("stage-d-include", "PHISHING", "INCLUDE"),
            "EXCLUDE": add_training_sample("stage-d-exclude", "SAFE", "EXCLUDE"),
            "PENDING": add_training_sample("stage-d-pending", "PHISHING", "PENDING"),
            "NO_ROW": add_training_sample("stage-d-no-row", "SAFE"),
        }
        note_only_id = add_training_sample("stage-d-note-only", "PHISHING")
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO sample_labels(sample_id,stage,label,comment,updated_at) "
                "VALUES(?,'D',NULL,'fixture note only','2026-12-19T00:00:00Z')",
                (note_only_id,),
            )
        ineligible_id = add_training_sample("stage-d-ineligible", "GAMBLING", "INCLUDE")

        default = self.get_json("/api/ml-training/samples")
        self.assertEqual(default["total"], 1)
        self.assertEqual([item["sample_id"] for item in default["items"]],
                         [sample_ids["INCLUDE"]])
        self.assertEqual(default["items"][0]["stage_d_status"], "INCLUDE")
        self.assertEqual(self.get_json("/api/ml-training/summary"), {
            "total_include": 1, "labels": {"PHISHING": 1, "SAFE": 0},
        })

        all_sample_ids = set(sample_ids.values()) | {note_only_id}
        expected = {
            "INCLUDE": {sample_ids["INCLUDE"]},
            "EXCLUDE": {sample_ids["EXCLUDE"]},
            "PENDING": {sample_ids["PENDING"]},
            "NO_ROW": {sample_ids["NO_ROW"], note_only_id},
            "ALL": all_sample_ids,
        }
        returned_all = []
        for status, expected_ids in expected.items():
            listing = self.get_json(
                f"/api/ml-training/samples?stage_d_status={status}&sort=sample_asc"
            )
            actual_ids = [item["sample_id"] for item in listing["items"]]
            self.assertEqual(listing["total"], len(expected_ids), status)
            self.assertEqual(set(actual_ids), expected_ids, status)
            self.assertEqual(len(actual_ids), len(set(actual_ids)), status)
            if status == "ALL":
                returned_all = actual_ids
            else:
                self.assertEqual(listing["items"][0]["stage_d_status"], status)
                self.assertEqual(listing["items"][0]["ml_review"]["decision"], status)
        self.assertEqual(len(returned_all), len(set(returned_all)))
        self.assertNotIn(ineligible_id, returned_all)

        combined = self.get_json(
            f"/api/ml-training/samples?stage_d_status=NO_ROW&phishing_label=SAFE&"
            f"collection_id={self.collection_id}&provider=URLScan&search=stage-d-no-row"
        )
        self.assertEqual(combined["total"], 1)
        self.assertEqual(combined["items"][0]["sample_id"], sample_ids["NO_ROW"])
        self.assertEqual(combined["items"][0]["stage_d_status"], "NO_ROW")

        paged = [self.get_json(
            f"/api/ml-training/samples?stage_d_status=ALL&page={page}&page_size=2&sort=sample_asc"
        ) for page in (1, 2, 3)]
        self.assertEqual([response["page"] for response in paged], [1, 2, 3])
        self.assertEqual([response["total"] for response in paged], [5, 5, 5])
        page_ids = [item["sample_id"] for response in paged for item in response["items"]]
        self.assertEqual(set(page_ids), all_sample_ids)
        self.assertEqual(len(page_ids), len(set(page_ids)))

        detail = self.get_json(
            f"/api/labeled-data/sample?run_id={self.collection_id}&sample_id={sample_ids['NO_ROW']}"
        )
        self.assertEqual(detail["capture"]["capture_id"], sample_ids["NO_ROW"])
        with self.assertRaises(HTTPError) as invalid:
            self.get_json("/api/ml-training/samples?stage_d_status=UNKNOWN")
        self.assertEqual(invalid.exception.code, 400)
        invalid.exception.close()

    def test_stage_d_statistics_are_collection_wide_and_share_list_eligibility(self):
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "PHISHING"), ("D", "INCLUDE")):
            self.repo.set_label(self.sample_id, stage, label)
        eligible = {"INCLUDE": [self.sample_id], "EXCLUDE": [], "PENDING": [],
                    "UNLABELED": []}
        for decision in ("EXCLUDE", "PENDING", None, "NULL_LABEL"):
            sample_id = self.db.save_capture(
                self.collection_id,
                original_url=f"https://api.example.test/stage-d-{decision or 'unlabeled'}",
                normalized_url=f"https://api.example.test/stage-d-{decision or 'unlabeled'}",
                hostname="api.example.test", registered_domain="example.test",
                artifacts={"html_path": "page.html"},
            )
            for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                 ("C", "SAFE")):
                self.repo.set_label(sample_id, stage, label)
            if decision == "NULL_LABEL":
                with self.db.transaction() as connection:
                    connection.execute(
                        "INSERT INTO sample_labels(sample_id,stage,label,comment,updated_at) "
                        "VALUES(?,'D',NULL,'label-null fixture','2026-12-13T00:00:00Z')",
                        (sample_id,),
                    )
                eligible["UNLABELED"].append(sample_id)
            elif decision:
                self.repo.set_label(sample_id, "D", decision)
                eligible[decision].append(sample_id)
            else:
                eligible["UNLABELED"].append(sample_id)

        ineligible_ids = []
        for index, phishing_label in enumerate(("GAMBLING", "OTHER")):
            sample_id = self.db.save_capture(
                self.collection_id,
                original_url=f"https://api.example.test/stage-d-ineligible-{index}",
                normalized_url=f"https://api.example.test/stage-d-ineligible-{index}",
                hostname="api.example.test", registered_domain="example.test",
                artifacts={"html_path": "page.html"},
            )
            for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                 ("C", phishing_label), ("D", "EXCLUDE")):
                self.repo.set_label(sample_id, stage, label)
            ineligible_ids.append(sample_id)

        pages = [self.get_json(
            f"/api/data-center/samples?scope=run&kind=captures&review_stage=ML&"
            f"run_id={self.collection_id}&page={page}&page_size=2"
        ) for page in (1, 2, 3)]
        expected_counts = {"INCLUDE": 1, "EXCLUDE": 1, "PENDING": 1, "UNLABELED": 2}
        self.assertEqual([page["total"] for page in pages], [5, 5, 5])
        self.assertEqual([page["label_counts"] for page in pages], [
            {"population": 5, "counts": expected_counts}
        ] * 3)
        returned_ids = {item["url_id"] for page in pages for item in page["items"]}
        self.assertEqual(returned_ids, set().union(*eligible.values()))
        self.assertEqual(sum(expected_counts.values()), pages[0]["total"])
        self.assertTrue(all(self.repo.label(sample_id, "D")["label"] == "EXCLUDE"
                            for sample_id in ineligible_ids))

        empty_collection = self.db.create_collection("URLScan", "No Stage D eligible rows")
        empty_id = self.db.save_capture(
            empty_collection, original_url="https://empty.example.test/",
            normalized_url="https://empty.example.test/", hostname="empty.example.test",
            registered_domain="example.test", artifacts={"html_path": "page.html"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "GAMBLING"), ("D", "PENDING")):
            self.repo.set_label(empty_id, stage, label)
        empty = self.get_json(
            f"/api/data-center/samples?scope=run&kind=captures&review_stage=ML&"
            f"run_id={empty_collection}"
        )
        self.assertEqual((empty["total"], empty["items"]), (0, []))
        self.assertEqual(empty["label_counts"], {
            "population": 0,
            "counts": {"INCLUDE": 0, "EXCLUDE": 0, "PENDING": 0, "UNLABELED": 0},
        })

        all_collection_id = self.db.create_collection("URLScan", "Second Stage D collection")
        all_ids = []
        for suffix, phishing_label, decision in (
            ("include", "PHISHING", "INCLUDE"),
            ("pending", "SAFE", "PENDING"),
            ("unlabeled", "PHISHING", None),
        ):
            sample_id = self.db.save_capture(
                all_collection_id,
                original_url=f"https://api.example.test/all-{suffix}",
                normalized_url=f"https://api.example.test/all-{suffix}",
                hostname="api.example.test", registered_domain="example.test",
                artifacts={"html_path": "page.html"},
            )
            for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                 ("C", phishing_label)):
                self.repo.set_label(sample_id, stage, label)
            if decision:
                self.repo.set_label(sample_id, "D", decision)
            all_ids.append(sample_id)
        ineligible_all_id = self.db.save_capture(
            all_collection_id,
            original_url="https://api.example.test/all-ineligible",
            normalized_url="https://api.example.test/all-ineligible",
            hostname="api.example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "OTHER"), ("D", "INCLUDE")):
            self.repo.set_label(ineligible_all_id, stage, label)

        collection_count = self.db.connection.execute(
            "SELECT count(*) FROM collections"
        ).fetchone()[0]
        collection_type_count = self.db.connection.execute(
            "SELECT count(*) FROM collection_types"
        ).fetchone()[0]
        all_pages = [self.get_json(
            f"/api/data-center/samples?scope=all&kind=captures&review_stage=ML&"
            f"page={page}&page_size=3"
        ) for page in (1, 2, 3)]
        expected_all_counts = {
            "INCLUDE": 2, "EXCLUDE": 1, "PENDING": 2, "UNLABELED": 3,
        }
        self.assertEqual([page["total"] for page in all_pages], [8, 8, 8])
        self.assertEqual([page["label_counts"] for page in all_pages], [
            {"population": 8, "counts": expected_all_counts}
        ] * 3)
        all_returned_ids = [item["sample_id"] for page in all_pages for item in page["items"]]
        expected_all_ids = sorted(set().union(*eligible.values(), all_ids))
        self.assertEqual(all_returned_ids, expected_all_ids)
        self.assertEqual(len(all_returned_ids), len(set(all_returned_ids)))
        self.assertEqual({item["run_id"] for page in all_pages for item in page["items"]},
                         {str(self.collection_id), str(all_collection_id)})
        self.assertNotIn(ineligible_all_id, all_returned_ids)
        self.assertEqual(sum(expected_all_counts.values()), all_pages[0]["total"])
        self.assertEqual(self.db.connection.execute(
            "SELECT count(*) FROM collections"
        ).fetchone()[0], collection_count)
        self.assertEqual(self.db.connection.execute(
            "SELECT count(*) FROM collection_types"
        ).fetchone()[0], collection_type_count)

    def test_stage_d_label_filters_cover_all_and_collections_without_changing_stats(self):
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO collection_types(name) VALUES('F0')")
        f0_collection_id = self.db.create_collection(
            "F0", "F0 label filter fixture", allow_initial_f0_import=True,
        )

        def add_eligible_sample(collection_id, slug, decision=None, *, null_decision=False,
                                phishing="PHISHING"):
            sample_id = self.db.save_capture(
                collection_id,
                original_url=f"https://stage-d-filter.example.test/{slug}",
                normalized_url=f"https://stage-d-filter.example.test/{slug}",
                hostname="stage-d-filter.example.test", registered_domain="example.test",
                artifacts={"html_path": "page.html"},
            )
            for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                 ("C", phishing)):
                self.repo.set_label(sample_id, stage, label)
            if decision:
                self.repo.set_label(sample_id, "D", decision)
            elif null_decision:
                with self.db.transaction() as connection:
                    connection.execute(
                        "INSERT INTO sample_labels(sample_id,stage,label,comment,updated_at) "
                        "VALUES(?,'D',NULL,'explicit NULL fixture','2026-12-13T00:00:00Z')",
                        (sample_id,),
                    )
            return sample_id

        base_include_id = add_eligible_sample(
            self.collection_id, "base-include", "INCLUDE",
        )
        current_ids = {
            "INCLUDE": base_include_id,
            "EXCLUDE": add_eligible_sample(self.collection_id, "base-exclude", "EXCLUDE"),
            "PENDING": add_eligible_sample(self.collection_id, "base-pending", "PENDING"),
            "UNLABELED": [
                add_eligible_sample(self.collection_id, "base-no-label"),
                add_eligible_sample(self.collection_id, "base-null-label", null_decision=True),
            ],
        }
        f0_ids = {
            "INCLUDE": add_eligible_sample(f0_collection_id, "f0-include", "INCLUDE"),
            "EXCLUDE": add_eligible_sample(f0_collection_id, "f0-exclude", "EXCLUDE"),
            "PENDING": add_eligible_sample(f0_collection_id, "f0-pending", "PENDING"),
            "UNLABELED": [
                add_eligible_sample(f0_collection_id, "f0-no-label"),
                add_eligible_sample(f0_collection_id, "f0-null-label", null_decision=True),
            ],
        }
        ineligible_id = add_eligible_sample(
            f0_collection_id, "f0-ineligible", "INCLUDE", phishing="GAMBLING",
        )

        expected_all = {
            "ALL": {current_ids["INCLUDE"], current_ids["EXCLUDE"], current_ids["PENDING"],
                    *current_ids["UNLABELED"], f0_ids["INCLUDE"], f0_ids["EXCLUDE"],
                    f0_ids["PENDING"], *f0_ids["UNLABELED"]},
            "INCLUDE": {current_ids["INCLUDE"], f0_ids["INCLUDE"]},
            "EXCLUDE": {current_ids["EXCLUDE"], f0_ids["EXCLUDE"]},
            "PENDING": {current_ids["PENDING"], f0_ids["PENDING"]},
            "UNLABELED": {*current_ids["UNLABELED"], *f0_ids["UNLABELED"]},
        }
        full_counts = {
            "population": 10,
            "counts": {"INCLUDE": 2, "EXCLUDE": 2, "PENDING": 2, "UNLABELED": 4},
        }
        for label_filter, expected_ids in expected_all.items():
            query = urlencode({
                "scope": "all", "kind": "captures", "review_stage": "ML",
                "label_filter": label_filter, "sort": "sample_asc",
            })
            page = self.get_json("/api/data-center/samples?" + query)
            self.assertEqual(page["total"], len(expected_ids), label_filter)
            self.assertEqual(page["label_counts"], full_counts, label_filter)
            returned = [item["sample_id"] for item in page["items"]]
            self.assertEqual(set(returned), expected_ids, label_filter)
            self.assertEqual(len(returned), len(set(returned)), label_filter)
        self.assertNotIn(ineligible_id, expected_all["ALL"])

        # Filtered paging is applied in SQL and keeps the unfiltered counters.
        include_pages = [self.get_json(
            "/api/data-center/samples?" + urlencode({
                "scope": "all", "kind": "captures", "review_stage": "ML",
                "label_filter": "INCLUDE", "page": page, "page_size": 1,
                "sort": "sample_asc",
            })
        ) for page in (1, 2)]
        self.assertEqual([page["total"] for page in include_pages], [2, 2])
        include_ids = [page["items"][0]["sample_id"] for page in include_pages]
        self.assertEqual(set(include_ids), expected_all["INCLUDE"])
        self.assertEqual(len(include_ids), len(set(include_ids)))
        self.assertTrue(all(page["label_counts"] == full_counts for page in include_pages))

        f0_counts = {
            "population": 5,
            "counts": {"INCLUDE": 1, "EXCLUDE": 1, "PENDING": 1, "UNLABELED": 2},
        }
        for label_filter, expected_ids in f0_ids.items():
            query = urlencode({
                "scope": "run", "run_id": f0_collection_id, "kind": "captures",
                "review_stage": "ML", "label_filter": label_filter,
            })
            page = self.get_json("/api/data-center/samples?" + query)
            expected = set(expected_ids) if isinstance(expected_ids, list) else {expected_ids}
            self.assertEqual(page["total"], len(expected), label_filter)
            self.assertEqual(page["label_counts"], f0_counts, label_filter)
            self.assertEqual({item["sample_id"] for item in page["items"]}, expected)

        with self.assertRaises(HTTPError) as caught:
            self.get_json(
                "/api/data-center/samples?scope=all&kind=captures&review_stage=ML&"
                "label_filter=PHISHING"
            )
        self.assertEqual(caught.exception.code, 400)
        caught.exception.close()

    def test_stage_d_all_scope_returns_an_empty_aggregate_when_nothing_is_eligible(self):
        empty = self.get_json(
            "/api/data-center/samples?scope=all&kind=captures&review_stage=ML"
        )
        self.assertEqual(empty["items"], [])
        self.assertEqual(empty["total"], 0)
        self.assertEqual(empty["label_counts"], {
            "population": 0,
            "counts": {"INCLUDE": 0, "EXCLUDE": 0, "PENDING": 0, "UNLABELED": 0},
        })
        with self.assertRaises(HTTPError) as caught:
            self.get_json(
                "/api/data-center/samples?kind=captures&review_stage=ML&run_id=ALL"
            )
        self.assertEqual(caught.exception.code, 400)
        caught.exception.close()

    def test_review_note_can_exist_without_inventing_a_label(self):
        _, saved = self.post_json("/api/review/note", {
            "run_id": self.collection_id, "sample_id": self.sample_id,
            "stage": "A", "note": "note-only fixture", "expected_version": 0,
        })
        self.assertIsNone(saved["label"])
        self.assertEqual(saved["note"], "note-only fixture")
        self.assertEqual(self.repo.label(self.sample_id, "A")["comment"], "note-only fixture")

    def test_dashboard_research_statistics_use_only_the_six_core_tables(self):
        self.db.record_error(self.collection_id, "https://api.example.test/error", {
            "error_stage": "CAPTURE", "error_code": "FIXTURE_ERROR",
        })
        summary = self.get_json("/api/dashboard/summary")
        self.assertEqual(set(summary), {
            "collection", "sample", "sample_error", "stages", "system",
            "statistics_available",
        })
        self.assertTrue(summary["statistics_available"])
        self.assertTrue(summary["system"]["database"]["ready"])
        self.assertIn("configured", summary["system"]["urlscan"])
        self.assertEqual(summary["collection"], {
            "total": 1, "with_samples": 1, "without_samples": 0,
            "status_available": False,
        })
        self.assertEqual(summary["sample"], {
            "total": 1, "unique_normalized_urls": 1,
        })
        self.assertEqual(summary["sample_error"]["total"], 1)
        self.assertEqual(summary["stages"]["A"], {"eligible": 1, "counts": {
            "QUALITY": 0, "NO_QUALITY": 0, "unassigned": 1,
        }})
        self.assertEqual(summary["stages"]["B"]["eligible"], 0)
        self.assertEqual(summary["stages"]["C"]["eligible"], 0)
        self.assertEqual(summary["stages"]["D"]["eligible"], 0)

        for path in ("/api/overview", "/api/dashboard/samples",
                     f"/api/dashboard/sample?run_id={self.collection_id}&sample_id={self.sample_id}"):
            with self.subTest(path=path), self.assertRaises(HTTPError) as response:
                self.get_json(path)
            self.assertEqual(response.exception.code, 404)
            response.exception.close()

    def test_ml_include_endpoint_keeps_pagination_on_database_side(self):
        second = self.db.save_capture(
            self.collection_id, original_url="https://api.example.test/second",
            normalized_url="https://api.example.test/second", hostname="api.example.test",
            registered_domain="example.test", artifacts={"html_path": "page.html"},
        )
        for sample_id in (self.sample_id, second):
            self.repo.set_label(sample_id, "A", "QUALITY")
            self.repo.set_label(sample_id, "B", "VN_RELEVANT")
            self.repo.set_label(sample_id, "C", "SAFE")
            self.repo.set_label(sample_id, "D", "INCLUDE")
        page = self.get_json("/api/ml-dataset/include?binary=1&limit=1&offset=1")
        self.assertEqual(page["total"], 2)
        self.assertEqual(page["limit"], 1)
        self.assertEqual(page["offset"], 1)
        self.assertEqual([item["sample_id"] for item in page["items"]], [second])

    def test_launcher_has_no_separate_core_preview_mode(self):
        from backend.viphish_app.main import main
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), patch.object(sys, "argv", ["viphish", "--core-only"]):
            with self.assertRaises(SystemExit) as caught:
                main()
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("unrecognized arguments: --core-only", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
