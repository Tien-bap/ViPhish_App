import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.core.database.research_core import ResearchCoreDatabase
from backend.repositories.research_core import LabelConflict, ResearchCoreRepository
from backend.viphish_app.services.research_core_views import ResearchCoreViews


class ResearchCoreRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-core-repository-")
        self.root = Path(self.temp.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        (self.artifacts / "page.html").write_text("<html>ok</html>", encoding="utf-8")
        (self.artifacts / "page.dom").write_text("<html>ok</html>", encoding="utf-8")
        self.db = ResearchCoreDatabase.create_new(
            self.root / "core.db", self.artifacts, ["URLScan", "Blacklist", "F0"]
        )
        self.repo = ResearchCoreRepository(self.db)
        self.collection = self.db.create_collection("URLScan", "unit collection")

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def add_sample(self, original_url, normalized_url="https://example.test/"):
        return self.db.save_capture(
            self.collection, original_url=original_url, normalized_url=normalized_url,
            hostname="example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html", "dom_path": "page.dom"},
        )

    def test_list_and_filter_samples_with_sample_owned_labels(self):
        first = self.add_sample("https://example.test/a")
        second = self.add_sample("https://example.test/b")
        self.repo.set_label(first, "QUALITY", "QUALITY")
        self.repo.set_label(first, "VIETNAM", "VN_RELEVANT")
        self.repo.set_label(first, "PHISHING", "SAFE")
        page = self.repo.samples(self.collection, stage="C", label="SAFE")
        self.assertEqual([row["sample_id"] for row in page["items"]], [first])
        self.assertEqual(self.repo.sample(second)["labels"], {})

    def test_sample_page_loads_labels_in_one_bounded_query(self):
        sample_ids = [self.add_sample(f"https://example.test/{index}") for index in range(4)]
        for sample_id in sample_ids:
            self.repo.set_label(sample_id, "A", "QUALITY")
        statements = []
        self.db.connection.set_trace_callback(statements.append)
        try:
            page = self.repo.samples(self.collection, limit=3)
        finally:
            self.db.connection.set_trace_callback(None)
        label_reads = [sql for sql in statements if
                       "SELECT sample_id,stage,label,comment,updated_at FROM sample_labels" in sql]
        self.assertEqual(len(label_reads), 1)
        self.assertEqual([row["labels"]["A"]["label"] for row in page["items"]],
                         ["QUALITY"] * 3)

    def test_stage_d_decision_is_bound_to_exact_sample_id(self):
        first = self.add_sample("https://example.test/a")
        second = self.add_sample("https://example.test/b")
        for sample_id, decision in ((first, "INCLUDE"), (second, "EXCLUDE")):
            self.repo.set_label(sample_id, "A", "QUALITY")
            self.repo.set_label(sample_id, "B", "VN_RELEVANT")
            self.repo.set_label(sample_id, "C", "PHISHING")
            self.repo.set_label(sample_id, "D", decision)
        self.assertEqual([row["sample_id"] for row in self.repo.ml_include_rows()], [first])

    def test_ml_include_api_query_is_filtered_and_paginated_in_sql(self):
        sample_ids = [self.add_sample(f"https://example.test/dataset-{index}")
                      for index in range(3)]
        for sample_id, category in zip(sample_ids, ("PHISHING", "SAFE", "GAMBLING"), strict=True):
            self.repo.set_label(sample_id, "A", "QUALITY")
            self.repo.set_label(sample_id, "B", "VN_RELEVANT")
            self.repo.set_label(sample_id, "C", category)
            self.repo.set_label(sample_id, "D", "INCLUDE")
        page = self.repo.ml_include_page(limit=1, offset=1, phishing_safe_only=True)
        self.assertEqual(page["total"], 2)
        self.assertEqual(page["limit"], 1)
        self.assertEqual(page["offset"], 1)
        self.assertEqual([row["sample_id"] for row in page["items"]], [sample_ids[1]])

    def test_optimistic_label_write_detects_concurrent_change(self):
        sample_id = self.add_sample("https://example.test/a")
        current = self.repo.set_label(sample_id, "A", "QUALITY")
        changed = self.repo.set_label(sample_id, "A", "NO_QUALITY",
                                      expected_updated_at=current["updated_at"])
        with self.assertRaises(LabelConflict):
            self.repo.set_label(sample_id, "A", "QUALITY",
                                expected_updated_at=current["updated_at"])
        self.assertEqual(self.repo.label(sample_id, "A")["updated_at"], changed["updated_at"])

    def test_error_rows_remain_independent_from_samples(self):
        for code in ("TIMEOUT", "HTTP_ERROR"):
            self.db.record_error(self.collection, "https://example.test/fail", {
                "error_stage": "NAVIGATION", "error_code": code,
            })
        errors = self.repo.errors(self.collection)
        self.assertEqual(errors["total"], 2)
        self.assertEqual(self.db.collection_detail(self.collection)["sample_count"], 0)

    def test_dashboard_research_counts_use_review_eligibility_and_separate_unlabeled(self):
        urls = [
            "https://shared.test/phish", "https://shared.test/safe",
            "https://research.test/gambling", "https://research.test/other",
            "https://research.test/explicit-unlabeled", "https://research.test/no-stage-c",
            "https://research.test/pending", "https://research.test/no-stage-d",
            "https://research.test/no-stage-b", "https://research.test/no-quality",
            "https://research.test/no-stage-a",
        ]
        samples = [self.add_sample(url, "https://shared.test/" if index < 2 else url)
                   for index, url in enumerate(urls)]
        fixtures = (
            (samples[0], "QUALITY", "VN_RELEVANT", "PHISHING", "INCLUDE"),
            (samples[1], "QUALITY", "VN_RELEVANT", "SAFE", "EXCLUDE"),
            (samples[2], "QUALITY", "VN_RELEVANT", "GAMBLING", None),
            (samples[3], "QUALITY", "VN_RELEVANT", "OTHER", None),
            (samples[4], "QUALITY", "VN_RELEVANT", "UNLABELED", None),
            (samples[5], "QUALITY", "VN_RELEVANT", None, None),
            (samples[6], "QUALITY", "VN_RELEVANT", "SAFE", "PENDING"),
            (samples[7], "QUALITY", "VN_RELEVANT", "PHISHING", None),
            (samples[8], "QUALITY", None, None, None),
            (samples[9], "NO_QUALITY", None, None, None),
            (samples[10], None, None, None, None),
        )
        for sample_id, quality, vietnam, phishing, decision in fixtures:
            for stage, label in (("A", quality), ("B", vietnam),
                                 ("C", phishing), ("D", decision)):
                if label:
                    self.repo.set_label(sample_id, stage, label)

        empty_collection = self.db.create_collection("Blacklist", "error-only collection")
        for code in ("TIMEOUT", "HTTP_ERROR"):
            self.db.record_error(empty_collection, "https://error-only.test/", {
                "error_stage": "CAPTURE", "error_code": code,
            })

        views = ResearchCoreViews(self.repo)
        summary = views.dashboard_summary()
        self.assertEqual(summary["collection"], {
            "total": 2, "with_samples": 1, "without_samples": 1,
            "status_available": False,
        })
        self.assertEqual(summary["sample"], {
            "total": 11, "unique_normalized_urls": 10,
        })
        self.assertEqual(summary["sample_error"]["total"], 2)

        stages = summary["stages"]
        self.assertEqual(stages["A"], {"eligible": 11, "counts": {
            "QUALITY": 9, "NO_QUALITY": 1, "unassigned": 1,
        }})
        self.assertEqual(stages["B"], {"eligible": 9, "counts": {
            "VN_RELEVANT": 8, "NOT_VN_RELEVANT": 0,
            "UNDETERMINED": 0, "unassigned": 1,
        }})
        self.assertEqual(stages["C"], {"eligible": 8, "counts": {
            "PHISHING": 2, "SAFE": 2, "GAMBLING": 1, "OTHER": 1,
            "UNLABELED": 1, "unassigned": 1,
        }})
        self.assertEqual(stages["D"], {"eligible": 4, "counts": {
            "INCLUDE": 1, "EXCLUDE": 1, "PENDING": 1, "unassigned": 1,
        }})
        for stage in "ABCD":
            self.assertEqual(sum(stages[stage]["counts"].values()), stages[stage]["eligible"])

        for stage, scope in (("A", "0"), ("B", "1"), ("C", "2"), ("D", "ML")):
            page = views.data_center_samples({
                "scope": "all", "kind": "captures", "review_stage": scope,
                "page_size": "100",
            })
            self.assertEqual(page["label_counts"]["population"], stages[stage]["eligible"])
        stage_c_all = views.data_center_samples({
            "scope": "all", "kind": "captures", "review_stage": "2", "page_size": "100",
        })
        self.assertEqual(stage_c_all["label_counts"]["counts"]["UNLABELED_LABEL"], 1)
        self.assertEqual(stage_c_all["label_counts"]["counts"]["UNASSIGNED"], 1)
        explicit_unlabeled = views.data_center_samples({
            "scope": "all", "kind": "captures", "review_stage": "2",
            "label_filter": "UNLABELED_LABEL", "page_size": "100",
        })
        missing_stage_c = views.data_center_samples({
            "scope": "all", "kind": "captures", "review_stage": "2",
            "label_filter": "UNLABELED", "page_size": "100",
        })
        self.assertEqual([item["sample_id"] for item in explicit_unlabeled["items"]], [samples[4]])
        self.assertEqual([item["sample_id"] for item in missing_stage_c["items"]], [samples[5]])

        refreshed_sample = self.db.save_capture(
            empty_collection, original_url="https://new.test/after-refresh",
            normalized_url="https://new.test/after-refresh", hostname="new.test",
            registered_domain="new.test",
            artifacts={"html_path": "page.html", "dom_path": "page.dom"},
        )
        self.repo.set_label(refreshed_sample, "A", "QUALITY")
        refreshed = views.dashboard_summary()
        self.assertEqual(refreshed["collection"], {
            "total": 2, "with_samples": 2, "without_samples": 0,
            "status_available": False,
        })
        self.assertEqual(refreshed["sample"], {
            "total": 12, "unique_normalized_urls": 11,
        })
        self.assertEqual(refreshed["stages"]["A"], {
            "eligible": 12,
            "counts": {"QUALITY": 10, "NO_QUALITY": 1, "unassigned": 1},
        })
        self.assertEqual(refreshed["stages"]["B"]["eligible"], 10)

    def test_labeled_review_and_ml_queries_keep_sample_identity_and_conflict_semantics(self):
        first = self.add_sample("https://shared.test/phish", "https://shared.test/")
        second = self.add_sample("https://shared.test/safe", "https://shared.test/")
        pending = self.add_sample("https://pending.test/")
        for sample_id, category, decision in (
            (first, "PHISHING", "INCLUDE"), (second, "SAFE", "EXCLUDE"),
            (pending, "OTHER", "PENDING"),
        ):
            for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT")):
                self.repo.set_label(sample_id, stage, label)
            if category:
                self.repo.set_label(sample_id, "C", category)
            self.repo.set_label(sample_id, "D", decision)

        views = ResearchCoreViews(self.repo)
        labeled = views.labeled_samples({"conflict": "YES", "page_size": 10})
        self.assertEqual({item["sample_id"] for item in labeled["items"]}, {first, second})
        self.assertTrue(all(item["label_conflict"] for item in labeled["items"]))
        self.assertTrue(all(item["duplicate_count"] == 2 for item in labeled["items"]))
        self.assertEqual(views.review_label_counts(str(self.collection), "PHISHING")["population"], 3)
        self.assertEqual(views.ml_training_summary()["labels"]["PHISHING"], 1)
        ml = views.ml_review_summary()
        self.assertEqual((ml["total_eligible"], ml["include"], ml["exclude"], ml["pending"]),
                         (2, 1, 1, 0))
        all_labeled = views.labeled_samples({"page_size": 10})
        other = next(item for item in all_labeled["items"] if item["sample_id"] == pending)
        self.assertEqual(other["ml_decision"], "PENDING")
        self.assertIsNone(other["ml_review"])
        self.assertEqual(views.labeled_samples({"ml_decision": "PENDING"})["total"], 0)

        detail = views.labeled_sample(str(self.collection), str(first))
        self.assertEqual(detail["sample_id"], first)
        self.assertEqual(detail["duplicate_count"], 2)
        self.assertEqual(len(detail["records"]), 2)

    def test_data_center_collection_and_error_queries_use_repository(self):
        self.add_sample("https://example.test/captured")
        self.db.record_error(self.collection, "https://example.test/failed", {
            "error_stage": "NAVIGATION", "error_code": "TIMEOUT",
            "error_message": "fixture timeout",
        })
        views = ResearchCoreViews(self.repo)
        runs = views.data_center_runs({"collection_source": "urlscan", "review_picker": "1"})
        self.assertEqual(runs["total"], 1)
        errors = views.data_center_samples({"kind": "errors", "run_id": str(self.collection)})
        self.assertEqual(errors["total"], 1)
        self.assertEqual(errors["items"][0]["error_code"], "TIMEOUT")
        self.assertIsNone(errors["items"][0]["sample_id"])

    def test_collection_history_is_filtered_sorted_and_paginated_in_sql(self):
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO collection_types(name) VALUES('VN Collection')")
            connection.execute("INSERT INTO collection_types(name) VALUES('Trusted Safe')")
            type_ids = {row["name"]: row["id"] for row in connection.execute(
                "SELECT id,name FROM collection_types"
            )}
            kinds = ({1: "F0", 2: "F0"} |
                     {index: "F0" for index in range(3, 26)} |
                     {index: "URLScan" for index in range(26, 36)} |
                     {index: "Blacklist" for index in range(36, 41)} |
                     {index: "VN Collection" for index in range(41, 47)} |
                     {47: "Trusted Safe"})
            for collection_id in range(1, 48):
                if collection_id == 1:
                    created_at = "2026-01-01T00:00:00.000Z"
                    connection.execute(
                        "UPDATE collections SET collection_type_id=?,name='Collection-1' WHERE id=1",
                        (type_ids[kinds[collection_id]],),
                    )
                else:
                    created_at = "2026-01-01T00:00:00.000Z"
                    connection.execute(
                        """INSERT INTO collections(id,collection_type_id,name,started_at,created_at)
                           VALUES(?,?,?,?,?)""",
                        (collection_id, type_ids[kinds[collection_id]],
                         f"Collection-{collection_id}", created_at, created_at),
                    )
            newest = "2026-03-01T00:00:00.000Z"
            tied = "2026-02-28T00:00:00.000Z"
            connection.execute("UPDATE collections SET started_at=? WHERE id IN (1,2)", (newest,))
            connection.execute("UPDATE collections SET started_at=? WHERE id IN (3,4)", (tied,))
            for collection_id in range(5, 48):
                started = (datetime(2026, 2, 20, tzinfo=timezone.utc)
                           - timedelta(days=collection_id - 5)).isoformat().replace("+00:00", "Z")
                connection.execute("UPDATE collections SET started_at=? WHERE id=?",
                                   (started, collection_id))
            connection.execute("UPDATE collections SET finished_at='2026-03-02T00:00:00.000Z'")

        views = ResearchCoreViews(self.repo)
        cases = (("all", 47, 10), ("urlscan", 10, 2), ("blacklist", 5, 1),
                 ("vn_collection", 6, 2), ("trusted_safe", 1, 1), ("f0", 25, 5),
                 ("unknown", 0, 1))
        for source, expected_total, expected_pages in cases:
            result = views.data_center_runs({"summary": "1", "page_size": "25",
                                             "collection_source": source})
            self.assertEqual(result["total_items"], expected_total, source)
            self.assertEqual(result["total_pages"], expected_pages, source)
            self.assertEqual(result["page_size"], 5, source)
            self.assertLessEqual(len(result["items"]), 5, source)

        first = views.data_center_runs({"summary": "1", "page": "1"})
        second = views.data_center_runs({"summary": "1", "page": "2"})
        self.assertEqual([row["id"] for row in first["items"]], [2, 1, 4, 3, 5])
        self.assertEqual([row["id"] for row in second["items"]], [6, 7, 8, 9, 10])
        last = views.data_center_runs({"summary": "1", "page": "999"})
        self.assertEqual((last["page"], len(last["items"])), (10, 2))
        self.assertEqual(len({row["id"] for row in first["items"] + second["items"]}), 10)
        traversed_ids = []
        for page_number in range(1, 11):
            traversed_ids.extend(row["id"] for row in views.data_center_runs(
                {"summary": "1", "page": str(page_number)}
            )["items"])
        self.assertEqual(len(traversed_ids), 47)
        self.assertEqual(len(set(traversed_ids)), 47)

        statements = []
        self.db.connection.set_trace_callback(statements.append)
        try:
            views.data_center_runs({"summary": "1", "page": "1", "collection_source": "urlscan"})
        finally:
            self.db.connection.set_trace_callback(None)
        page_reads = [statement for statement in statements
                      if "SELECT c.id,c.name,c.description,c.collection_type_id" in statement]
        self.assertEqual(len(page_reads), 1)
        self.assertIn("ORDER BY c.started_at DESC,c.id DESC LIMIT 5 OFFSET 0", page_reads[0])
        self.assertIn("c.finished_at IS NOT NULL", page_reads[0])
        self.assertIn("count(DISTINCT u.normalized_url)", page_reads[0])

    def test_collection_history_rejects_invalid_page_and_page_size(self):
        views = ResearchCoreViews(self.repo)
        with self.assertRaises(ValueError):
            views.data_center_runs({"summary": "1", "page": "0"})
        with self.assertRaises(ValueError):
            views.data_center_runs({"summary": "1", "page_size": "0"})

    def test_stage_d_page_and_collection_counts_share_bounded_eligibility_query(self):
        decisions = (None, "INCLUDE", "EXCLUDE", "PENDING")
        expected = {"INCLUDE": 6, "EXCLUDE": 6, "PENDING": 5, "UNLABELED": 6}
        for index in range(23):
            sample_id = self.add_sample(f"https://stage-d.example.test/{index}")
            for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                 ("C", "PHISHING" if index % 2 else "SAFE")):
                self.repo.set_label(sample_id, stage, label)
            decision = decisions[index % len(decisions)]
            if decision:
                self.repo.set_label(sample_id, "D", decision)

        statements = []
        self.db.connection.set_trace_callback(statements.append)
        try:
            first, first_total, first_counts = self.repo.view_data_center_stage_d_rows(
                {"run_id": str(self.collection)}, limit=10, offset=0,
            )
        finally:
            self.db.connection.set_trace_callback(None)
        self.assertEqual(len(first), 10)
        self.assertEqual(first_total, 23)
        self.assertEqual(first_counts, {"population": 23, "counts": expected})
        sample_queries = [sql for sql in statements if
                          "FROM samples s" in sql and "sample_labels d_label" in sql]
        self.assertEqual(len(sample_queries), 3)

        second, second_total, second_counts = self.repo.view_data_center_stage_d_rows(
            {"run_id": str(self.collection)}, limit=10, offset=10,
        )
        third, third_total, third_counts = self.repo.view_data_center_stage_d_rows(
            {"run_id": str(self.collection)}, limit=10, offset=20,
        )
        self.assertEqual((len(second), len(third)), (10, 3))
        self.assertEqual((second_total, third_total), (23, 23))
        self.assertEqual(second_counts, first_counts)
        self.assertEqual(third_counts, first_counts)
        self.assertEqual(sum(first_counts["counts"].values()), first_counts["population"])

    def test_stage_d_label_filter_is_sql_paginated_and_keeps_full_eligibility_stats(self):
        ids = []
        for index, decision in enumerate(("INCLUDE", "EXCLUDE", "PENDING", None, None)):
            sample_id = self.add_sample(
                f"https://stage-d-filter.example.test/{index}",
                normalized_url=f"https://stage-d-filter.example.test/{index}",
            )
            for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                 ("C", "PHISHING")):
                self.repo.set_label(sample_id, stage, label)
            if decision:
                self.repo.set_label(sample_id, "D", decision)
            elif index == 4:
                with self.db.transaction() as connection:
                    connection.execute(
                        "INSERT INTO sample_labels(sample_id,stage,label,comment,updated_at) "
                        "VALUES(?,'D',NULL,'explicit NULL fixture','2026-12-13T00:00:00Z')",
                        (sample_id,),
                    )
            ids.append(sample_id)

        ineligible_id = self.add_sample(
            "https://stage-d-filter.example.test/ineligible",
            normalized_url="https://stage-d-filter.example.test/ineligible",
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "GAMBLING"), ("D", "INCLUDE")):
            self.repo.set_label(ineligible_id, stage, label)

        expected_counts = {
            "INCLUDE": 1, "EXCLUDE": 1, "PENDING": 1, "UNLABELED": 2,
        }
        unlabeled_first, unlabeled_total, counts = self.repo.view_data_center_stage_d_rows(
            {"label_filter": "UNLABELED"}, limit=1, offset=0, sort="sample_asc",
        )
        unlabeled_second, second_total, second_counts = self.repo.view_data_center_stage_d_rows(
            {"label_filter": "UNLABELED"}, limit=1, offset=1, sort="sample_asc",
        )
        self.assertEqual(unlabeled_total, 2)
        self.assertEqual(second_total, 2)
        self.assertEqual([row["sample_id"] for row in (*unlabeled_first, *unlabeled_second)],
                         [ids[3], ids[4]])
        self.assertEqual(counts, {"population": 5, "counts": expected_counts})
        self.assertEqual(second_counts, counts)

        for decision in ("INCLUDE", "EXCLUDE", "PENDING"):
            rows, filtered_total, full_counts = self.repo.view_data_center_stage_d_rows(
                {"label_filter": decision}, limit=20, offset=0,
            )
            self.assertEqual(filtered_total, 1)
            self.assertEqual([row["sample_id"] for row in rows], [ids[("INCLUDE", "EXCLUDE", "PENDING").index(decision)]])
            self.assertEqual(full_counts, counts)
        all_rows, all_total, all_counts = self.repo.view_data_center_stage_d_rows(
            {"label_filter": "ALL"}, limit=20, offset=0,
        )
        self.assertEqual(all_total, 5)
        self.assertEqual({row["sample_id"] for row in all_rows}, set(ids))
        self.assertEqual(all_counts, counts)
        with self.assertRaisesRegex(ValueError, "Invalid review label"):
            self.repo.view_data_center_stage_d_rows(
                {"label_filter": "PHISHING"}, limit=20, offset=0,
            )

    def test_stage_d_all_scope_spans_collections_with_stable_sample_id_pages(self):
        first_id = self.add_sample("https://all-stage-d.example.test/one")
        self.repo.set_label(first_id, "A", "QUALITY")
        self.repo.set_label(first_id, "B", "VN_RELEVANT")
        self.repo.set_label(first_id, "C", "PHISHING")
        self.repo.set_label(first_id, "D", "INCLUDE")

        f0_collection = self.db.create_collection(
            "F0", "F0 included by Stage D ALL", allow_initial_f0_import=True,
        )
        second_id = self.db.save_capture(
            f0_collection, original_url="https://all-stage-d.example.test/two",
            normalized_url="https://all-stage-d.example.test/two",
            hostname="all-stage-d.example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html"},
        )
        self.repo.set_label(second_id, "A", "QUALITY")
        self.repo.set_label(second_id, "B", "VN_RELEVANT")
        self.repo.set_label(second_id, "C", "SAFE")

        ineligible_id = self.db.save_capture(
            f0_collection, original_url="https://all-stage-d.example.test/gambling",
            normalized_url="https://all-stage-d.example.test/gambling",
            hostname="all-stage-d.example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "GAMBLING"), ("D", "EXCLUDE")):
            self.repo.set_label(ineligible_id, stage, label)

        first, first_total, counts = self.repo.view_data_center_stage_d_rows(
            {}, limit=1, offset=0, sort="sample_asc",
        )
        second, second_total, later_counts = self.repo.view_data_center_stage_d_rows(
            {}, limit=1, offset=1, sort="sample_asc",
        )
        self.assertEqual((first_total, second_total), (2, 2))
        self.assertEqual([row["sample_id"] for row in (*first, *second)],
                         [first_id, second_id])
        self.assertEqual(counts, {
            "population": 2,
            "counts": {"INCLUDE": 1, "EXCLUDE": 0, "PENDING": 0, "UNLABELED": 1},
        })
        self.assertEqual(later_counts, counts)
        self.assertNotIn(ineligible_id, [row["sample_id"] for row in (*first, *second)])

    def test_blacklist_history_filter_reads_samples_and_errors_from_six_tables(self):
        self.add_sample("https://urlscan-only.example/path",
                        normalized_url="https://urlscan-only.example/path")
        collection_id = self.db.create_collection("Blacklist", "prior blacklist")
        self.db.save_capture(
            collection_id,
            original_url="https://known.example/login#campaign",
            normalized_url="https://known.example/login",
            hostname="known.example", registered_domain="known.example",
            artifacts={"html_path": "page.html", "dom_path": "page.dom"},
        )
        self.db.record_error(collection_id, "https://failed.example/path#tracking", {
            "error_stage": "NAVIGATION", "error_code": "TIMEOUT",
            "error_message": "fixture timeout",
        })

        history = self.repo.blacklist_historical_urls()

        self.assertEqual(history, {
            "https://known.example/login",
            "https://failed.example/path",
        })


if __name__ == "__main__":
    unittest.main()
