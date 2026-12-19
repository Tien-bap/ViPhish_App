import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from backend.core.database.research_core import (
    CORE_TABLES,
    CollectionCoordinator,
    CoreDatabaseError,
    DuplicateOriginalURL,
    ResearchCoreDatabase,
)


TYPES = ["URLScan", "VN Collection", "Blacklist", "Trusted Safe", "F0"]
NOW = "2026-12-11T00:00:00Z"


class ResearchCoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-research-core-")
        self.root = Path(self.temp.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        for name in ("page.html", "dom.json", "text.txt", "screenshot.png", "metadata.json"):
            (self.artifacts / name).write_text("valid artifact", encoding="utf-8")
        self.db = ResearchCoreDatabase.create_new(self.root / "research.db", self.artifacts, TYPES)
        self.collection1 = self.db.create_collection("URLScan", "run 1", started_at=NOW)
        self.collection2 = self.db.create_collection("URLScan", "run 2", started_at=NOW)

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def capture(self, collection_id, original="https://example.test/login", normalized="https://example.test/login",
                artifacts=None, **extra):
        return self.db.save_capture(
            collection_id,
            original_url=original,
            normalized_url=normalized,
            hostname="example.test",
            registered_domain="example.test",
            artifacts=artifacts or {"html_path": "page.html"},
            collected_at=NOW,
            **extra,
        )

    def finish_seed_collections(self):
        # Keep unrelated fixture rows terminal when a test exercises new-run gating.
        for collection_id in (self.collection1, self.collection2):
            if self.db.collection_detail(collection_id)["finished_at"] is None:
                self.db.finish_collection(collection_id, finished_at=NOW)

    def test_one_type_can_have_many_collections(self):
        result = self.db.list_collections()
        self.assertEqual(result["total"], 2)
        self.assertEqual({row["collection_type"] for row in result["items"]}, {"URLScan"})

    def test_non_f0_collection_type_can_have_multiple_collections(self):
        self.finish_seed_collections()
        coordinator = CollectionCoordinator(self.db, self.root / "run.lock")
        one = coordinator.start("URLScan", "first")
        coordinator.finish(one)
        two = coordinator.start("URLScan", "second")
        coordinator.finish(two)
        self.assertNotEqual(one, two)

    def test_f0_is_one_fixed_collection_with_no_resume_or_append(self):
        self.finish_seed_collections()
        coordinator = CollectionCoordinator(self.db, self.root / "f0.lock")
        with self.assertRaisesRegex(ValueError, "fixed historical"):
            coordinator.start("F0", "blocked")
        collection_id = coordinator.start("F0", "initial import", allow_initial_f0_import=True)
        sample_id = self.capture(collection_id)
        coordinator.finish(collection_id)
        with self.assertRaisesRegex(ValueError, "already has its fixed"):
            coordinator.start("F0", "second collection", allow_initial_f0_import=True)
        with self.assertRaisesRegex(ValueError, "cannot be resumed"):
            coordinator.resume(collection_id)
        with self.assertRaisesRegex(ValueError, "cannot receive new Samples or Errors"):
            self.db.record_error(collection_id, "https://example.test/fail", {
                "error_stage": "IMPORT", "error_code": "LATE_APPEND",
            })
        with self.assertRaisesRegex(ValueError, "cannot receive new Samples or Errors"):
            self.capture(collection_id, original="https://example.test/late")
        self.db.set_label(sample_id, "A", "QUALITY")
        self.assertEqual(self.db.labels_for_sample(sample_id)["A"]["label"], "QUALITY")

    def test_empty_collection_is_valid(self):
        detail = self.db.collection_detail(self.collection1)
        self.assertEqual((detail["sample_count"], detail["error_count"]), (0, 0))

    def test_new_collection_review_stage_defaults_to_zero_and_is_constrained(self):
        detail = self.db.collection_detail(self.collection1)
        self.assertEqual(detail["review_stage"], 0)
        self.assertEqual(self.db.connection.execute(
            "SELECT count(*) FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0], 6)
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.transaction() as connection:
                connection.execute("UPDATE collections SET review_stage=4 WHERE id=?",
                                   (self.collection1,))

    def test_existing_six_table_database_migrates_only_the_review_stage_column(self):
        path = self.root / "old-core.db"
        old_schema = (Path(__file__).parents[1] / "backend/core/database/research_core.sql").read_text()
        marker = "    review_stage INTEGER NOT NULL DEFAULT 0 CHECK (review_stage BETWEEN 0 AND 3),\n"
        self.assertEqual(old_schema.count(marker), 1)
        old_schema = old_schema.replace(marker, "")
        connection = sqlite3.connect(path)
        connection.executescript(old_schema)
        original_columns = [row[1] for row in connection.execute(
            "PRAGMA table_info(collections)")]
        connection.execute("INSERT INTO collection_types(name) VALUES('URLScan')")
        connection.execute("""INSERT INTO collections(id,collection_type_id,name,started_at,created_at)
            VALUES(88,1,'existing','2026-12-01T00:00:00Z','2026-12-01T00:00:00Z')""")
        connection.commit()
        connection.close()

        migrated = ResearchCoreDatabase(path, self.artifacts)
        try:
            columns = [row["name"] for row in migrated.connection.execute(
                "PRAGMA table_info(collections)")]
            self.assertEqual(columns, original_columns + ["review_stage"])
            self.assertEqual(migrated.collection_detail(88)["review_stage"], 0)
            self.assertEqual(migrated.connection.execute(
                "SELECT count(*) FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%'").fetchone()[0], 6)
            with self.assertRaises(sqlite3.IntegrityError):
                with migrated.transaction() as tx:
                    tx.execute("UPDATE collections SET review_stage=-1 WHERE id=88")
            self.assertEqual(migrated.connection.execute(
                "PRAGMA foreign_key_check").fetchall(), [])
        finally:
            migrated.close()

    def test_review_stages_require_sequential_confirmation_and_nonempty_complete_cohorts(self):
        with self.assertRaisesRegex(ValueError, "không có Sample đủ điều kiện"):
            self.db.set_review_completion(self.collection1, "QUALITY", True)
        first = self.capture(self.collection1, original="https://example.test/first",
                             normalized="https://example.test/first")
        second = self.capture(self.collection1, original="https://example.test/second",
                              normalized="https://example.test/second")
        with self.assertRaisesRegex(ValueError, "Hoàn thành Stage A"):
            self.db.set_review_completion(self.collection1, "VIETNAM", True)
        self.db.set_label(first, "A", "QUALITY")
        with self.assertRaisesRegex(ValueError, "1/2 đã gán nhãn"):
            self.db.set_review_completion(self.collection1, "QUALITY", True)
        self.db.set_label(second, "A", "NO_QUALITY")
        stage = self.db.set_review_completion(self.collection1, "QUALITY", True)
        self.assertEqual(stage["review_stage"], 1)

        with self.assertRaisesRegex(ValueError, "0/1 đã gán nhãn"):
            self.db.set_review_completion(self.collection1, "VIETNAM", True)
        self.db.set_label(first, "B", "VN_RELEVANT")
        self.assertEqual(self.db.set_review_completion(
            self.collection1, "VIETNAM", True)["review_stage"], 2)
        with self.assertRaisesRegex(ValueError, "0/1 đã gán nhãn"):
            self.db.set_review_completion(self.collection1, "PHISHING", True)
        self.db.set_label(first, "C", "PHISHING")
        result = self.db.set_review_completion(self.collection1, "PHISHING", True)
        self.assertEqual(result["review_stage"], 3)
        self.assertEqual((result["quality_completed"], result["vn_completed"],
                          result["phishing_completed"]), (True, True, True))

    def test_label_changes_and_new_samples_downgrade_invalid_review_completion(self):
        sample_id = self.capture(self.collection1)
        self.db.set_label(sample_id, "A", "QUALITY")
        self.db.set_label(sample_id, "B", "VN_RELEVANT")
        self.db.set_label(sample_id, "C", "SAFE")
        for name in ("QUALITY", "VIETNAM", "PHISHING"):
            self.db.set_review_completion(self.collection1, name, True)
        self.assertEqual(self.db.review_completion_status(self.collection1)["review_stage"], 3)

        self.db.set_label(sample_id, "A", "NO_QUALITY")
        # A remains complete; the now-empty B cohort invalidates B and C.
        self.assertEqual(self.db.review_completion_status(self.collection1)["review_stage"], 1)
        self.db.clear_label(sample_id, "A")
        self.assertEqual(self.db.review_completion_status(self.collection1)["review_stage"], 0)

        self.db.set_label(sample_id, "A", "QUALITY")
        self.db.set_label(sample_id, "B", "VN_RELEVANT")
        self.db.set_label(sample_id, "C", "SAFE")
        for name in ("QUALITY", "VIETNAM", "PHISHING"):
            self.db.set_review_completion(self.collection1, name, True)
        self.capture(self.collection1, original="https://example.test/new",
                     normalized="https://example.test/new")
        self.assertEqual(self.db.review_completion_status(self.collection1)["review_stage"], 0)

    def test_review_stage_survives_restart(self):
        sample_id = self.capture(self.collection1)
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "PHISHING")):
            self.db.set_label(sample_id, stage, label)
        for stage in ("QUALITY", "VIETNAM", "PHISHING"):
            self.db.set_review_completion(self.collection1, stage, True)
        path = self.db.path
        self.db.close()
        self.db = ResearchCoreDatabase(path, self.artifacts)
        self.assertEqual(self.db.review_completion_status(self.collection1)["review_stage"], 3)

    def test_completion_confirmation_and_label_removal_are_serialized(self):
        sample_id = self.capture(self.collection1)
        self.db.set_label(sample_id, "A", "QUALITY")
        writer = ResearchCoreDatabase(self.db.path, self.artifacts)
        reviewer = ResearchCoreDatabase(self.db.path, self.artifacts)
        barrier = threading.Barrier(2)
        failures = []

        def confirm():
            barrier.wait()
            try:
                reviewer.set_review_completion(self.collection1, "QUALITY", True)
            except ValueError as error:
                failures.append(str(error))

        def remove_label():
            barrier.wait()
            writer.clear_label(sample_id, "A")

        first = threading.Thread(target=confirm)
        second = threading.Thread(target=remove_label)
        first.start()
        second.start()
        first.join(timeout=5)
        second.join(timeout=5)
        writer.close()
        reviewer.close()
        self.assertFalse(first.is_alive() or second.is_alive())
        self.assertEqual(self.db.review_completion_status(self.collection1)["review_stage"], 0)

    def test_collection_start_and_finish_timestamps(self):
        self.db.finish_collection(self.collection1, finished_at="2026-12-11T01:00:00Z")
        detail = self.db.collection_detail(self.collection1)
        self.assertEqual(detail["started_at"], NOW)
        self.assertEqual(detail["finished_at"], "2026-12-11T01:00:00Z")

    def test_only_one_collection_can_run_across_coordinators(self):
        self.finish_seed_collections()
        first = CollectionCoordinator(self.db, self.root / "process.lock")
        second = CollectionCoordinator(self.db, self.root / "process.lock")
        first.start("URLScan", "active")
        with self.assertRaises(RuntimeError):
            second.start("Blacklist", "blocked")
        first.finish(first.active_collection_id)
        second.start("Blacklist", "now allowed")
        second.finish(second.active_collection_id)

    def test_collection_counts_are_computed_from_rows(self):
        self.capture(self.collection1)
        self.db.record_error(self.collection1, "https://failed.test/", {
            "error_stage": "NAVIGATION", "error_code": "TIMEOUT",
        })
        detail = self.db.collection_detail(self.collection1)
        self.assertEqual((detail["sample_count"], detail["error_count"]), (1, 1))

    def test_sample_ids_are_independent(self):
        one = self.capture(self.collection1)
        two = self.capture(self.collection2)
        self.assertNotEqual(one, two)

    def test_two_collections_can_capture_same_original_url(self):
        self.capture(self.collection1)
        self.capture(self.collection2)
        self.assertEqual(self.db.list_samples(self.collection1)["total"], 1)
        self.assertEqual(self.db.list_samples(self.collection2)["total"], 1)

    def test_same_normalized_url_never_merges_samples(self):
        one = self.capture(self.collection1, original="https://example.test/login?x=1")
        two = self.capture(self.collection2, original="https://example.test/login?x=2")
        self.assertNotEqual(one, two)
        self.assertEqual(len(self.db.samples_sharing_normalized_url(one)), 1)

    def test_html_only_is_a_valid_sample(self):
        sample_id = self.capture(self.collection1, artifacts={"html_path": "page.html"})
        self.assertEqual(self.db.sample(sample_id)["html_path"], "page.html")

    def test_dom_only_is_a_valid_sample(self):
        sample_id = self.capture(self.collection1, artifacts={"dom_path": "dom.json"})
        self.assertEqual(self.db.sample(sample_id)["dom_path"], "dom.json")

    def test_screenshot_only_cannot_create_sample(self):
        with self.assertRaises(ValueError):
            self.capture(self.collection1, artifacts={"screenshot_path": "screenshot.png"})
        self.db.record_error(self.collection1, "https://example.test/login", {
            "error_stage": "HTML", "error_code": "NO_DOM_OR_HTML",
        })
        self.assertEqual(self.db.list_samples(self.collection1)["total"], 0)

    def test_original_url_duplicate_is_rejected_after_success(self):
        self.capture(self.collection1)
        with self.assertRaises(DuplicateOriginalURL):
            self.capture(self.collection1)

    def test_different_original_urls_with_same_normalized_url_are_allowed(self):
        self.capture(self.collection1, original="https://example.test/a")
        self.capture(self.collection1, original="https://example.test/b")
        self.assertEqual(self.db.list_samples(self.collection1)["total"], 2)

    def test_sample_error_does_not_mark_url_successful(self):
        self.finish_seed_collections()
        coordinator = CollectionCoordinator(self.db, self.root / "run.lock")
        collection_id = coordinator.start("URLScan", "retry")
        self.assertTrue(coordinator.reserve_original_url(collection_id, "https://retry.test/"))
        coordinator.record_capture(collection_id, "https://retry.test/", error={
            "error_stage": "NAVIGATION", "error_code": "TIMEOUT",
        })
        self.assertTrue(coordinator.reserve_original_url(collection_id, "https://retry.test/"))
        coordinator.finish(collection_id) if not coordinator.in_progress_urls else None
        # Release the second simulated attempt as a terminal error before finish.
        coordinator.record_capture(collection_id, "https://retry.test/", error={
            "error_stage": "CAPTURE", "error_code": "FAILED",
        })
        coordinator.finish(collection_id)

    def test_successful_sample_is_added_to_runtime_dedup_set(self):
        self.finish_seed_collections()
        coordinator = CollectionCoordinator(self.db, self.root / "run.lock")
        collection_id = coordinator.start("URLScan", "success dedup")
        original = "https://dedup.test/"
        self.assertTrue(coordinator.reserve_original_url(collection_id, original))
        coordinator.record_capture(collection_id, original, sample={
            "normalized_url": "https://dedup.test/", "hostname": "dedup.test",
            "registered_domain": "dedup.test", "artifacts": {"html_path": "page.html"},
        })
        self.assertIn(original, coordinator.successful_urls)
        self.assertFalse(coordinator.reserve_original_url(collection_id, original))
        coordinator.finish(collection_id)

    def test_in_progress_url_reservation_is_thread_safe(self):
        self.finish_seed_collections()
        coordinator = CollectionCoordinator(self.db, self.root / "run.lock")
        collection_id = coordinator.start("URLScan", "race")
        barrier = threading.Barrier(3)
        results = []

        def reserve():
            barrier.wait()
            results.append(coordinator.reserve_original_url(collection_id, "https://race.test/"))

        threads = [threading.Thread(target=reserve) for _ in range(2)]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(results), [False, True])
        coordinator.record_capture(collection_id, "https://race.test/", error={
            "error_stage": "NAVIGATION", "error_code": "FAILED",
        })
        coordinator.finish(collection_id)

    def test_other_collection_can_retry_same_original_url(self):
        self.capture(self.collection1)
        self.capture(self.collection2)
        self.assertEqual(self.db.list_samples(self.collection2)["total"], 1)

    def test_labels_are_owned_by_sample(self):
        one = self.capture(self.collection1)
        two = self.capture(self.collection2)
        self.db.set_label(one, "A", "QUALITY")
        self.assertEqual(self.db.labels_for_sample(two), {})

    def test_stage_dependencies_are_enforced(self):
        sample_id = self.capture(self.collection1)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.set_label(sample_id, "B", "VN_RELEVANT")
        self.db.set_label(sample_id, "A", "QUALITY")
        self.db.set_label(sample_id, "B", "VN_RELEVANT")
        self.db.set_label(sample_id, "C", "SAFE")
        self.db.set_label(sample_id, "D", "INCLUDE")
        self.assertEqual(set(self.db.labels_for_sample(sample_id)), {"A", "B", "C", "D"})

    def test_labels_do_not_sync_between_samples_sharing_normalized_url(self):
        one = self.capture(self.collection1, original="https://example.test/a")
        two = self.capture(self.collection2, original="https://example.test/b")
        self.db.set_label(one, "A", "QUALITY")
        self.assertEqual(self.db.labels_for_sample(two), {})

    def test_stage_d_export_uses_exact_sample_id(self):
        one = self.capture(self.collection1, original="https://example.test/a")
        two = self.capture(self.collection2, original="https://example.test/b")
        for sample_id, label in ((one, "INCLUDE"), (two, "EXCLUDE")):
            self.db.set_label(sample_id, "A", "QUALITY")
            self.db.set_label(sample_id, "B", "VN_RELEVANT")
            self.db.set_label(sample_id, "C", "PHISHING")
            self.db.set_label(sample_id, "D", label)
        rows = self.db.stage_d_export_rows()
        self.assertEqual([row["sample_id"] for row in rows], [one])

    def test_independent_errors_for_same_url_are_preserved(self):
        for code in ("TIMEOUT", "NAVIGATION_FAILED"):
            self.db.record_error(self.collection1, "https://retry.test/", {
                "error_stage": "NAVIGATION", "error_code": code,
            })
        errors = self.db.list_errors(self.collection1)
        self.assertEqual(errors["total"], 2)

    def test_sample_and_error_can_commit_for_one_partial_capture(self):
        sample_id = self.capture(self.collection1, error={
            "error_stage": "SCREENSHOT", "error_code": "SCREENSHOT_FAILED",
        })
        self.assertIsNotNone(sample_id)
        self.assertEqual(self.db.collection_detail(self.collection1)["sample_count"], 1)
        self.assertEqual(self.db.collection_detail(self.collection1)["error_count"], 1)

    def test_retry_events_are_not_expanded_into_errors(self):
        # The core schema has no retry or debug-event table. Only explicit final
        # error calls create Sample Error rows.
        self.assertEqual(CORE_TABLES, {
            "collection_types", "collections", "urls", "samples", "sample_labels", "sample_errors"
        })
        self.assertEqual(self.db.list_errors(self.collection1)["total"], 0)

    def test_artifact_paths_are_preserved_and_resolve(self):
        sample_id = self.capture(self.collection1, artifacts={
            "html_path": "page.html", "dom_path": "dom.json", "text_path": "text.txt",
            "screenshot_path": "screenshot.png", "metadata_path": "metadata.json",
        })
        sample = self.db.sample(sample_id)
        self.assertEqual(sample["html_path"], "page.html")
        for kind in ("html", "dom", "text", "screenshot", "metadata"):
            self.assertTrue(self.db.artifact(sample_id, kind).is_file())

    def test_missing_text_path_becomes_null(self):
        sample_id = self.capture(self.collection1, artifacts={
            "html_path": "page.html", "text_path": "not-present.txt",
        })
        self.assertIsNone(self.db.sample(sample_id)["text_path"])

    def test_ambiguous_stage_labels_are_not_created_automatically(self):
        sample_id = self.capture(self.collection1)
        self.assertEqual(self.db.labels_for_sample(sample_id), {})

    def test_ml_stage_d_label_survives_sample_read(self):
        sample_id = self.capture(self.collection1)
        self.db.set_label(sample_id, "A", "QUALITY")
        self.db.set_label(sample_id, "B", "VN_RELEVANT")
        self.db.set_label(sample_id, "C", "SAFE")
        self.db.set_label(sample_id, "D", "INCLUDE")
        self.assertEqual(self.db.sample(sample_id)["labels"]["D"]["label"], "INCLUDE")

    def test_foreign_keys_and_integrity_check(self):
        self.capture(self.collection1)
        self.assertEqual(self.db.connection.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertEqual(self.db.connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_core_reader_rejects_legacy_database(self):
        legacy_path = self.root / "legacy.db"
        connection = sqlite3.connect(legacy_path)
        connection.execute("CREATE TABLE collection_runs(run_id TEXT)")
        connection.commit()
        connection.close()
        with self.assertRaises(CoreDatabaseError):
            ResearchCoreDatabase(legacy_path, self.artifacts)

    def test_core_reader_requires_collection_original_url_uniqueness(self):
        path = self.root / "missing-sample-dedup-index.db"
        created = ResearchCoreDatabase.create_new(path, self.artifacts, TYPES)
        created.close()
        connection = sqlite3.connect(path)
        connection.execute("DROP INDEX idx_samples_collection_original_url")
        connection.commit()
        connection.close()
        with self.assertRaisesRegex(CoreDatabaseError, r"unique \(collection_id, original_url\)"):
            ResearchCoreDatabase(path, self.artifacts)

    def test_core_reader_does_not_create_a_missing_target(self):
        missing = self.root / "mistyped-core-path.db"
        with self.assertRaises(FileNotFoundError):
            ResearchCoreDatabase(missing, self.artifacts)
        self.assertFalse(missing.exists())

    def test_official_database_initializer_creates_and_validates_six_table_schema(self):
        from backend.core.database.main import initialize_or_validate

        path = self.root / "viphish.db"
        self.assertEqual(initialize_or_validate(path, self.artifacts), "initialized")
        with ResearchCoreDatabase(path, self.artifacts) as database:
            tables = {row[0] for row in database.connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )}
            self.assertEqual(tables, CORE_TABLES)
        self.assertEqual(initialize_or_validate(path, self.artifacts), "validated")
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        self.assertEqual(connection.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
        connection.close()

    def test_official_database_initializer_refuses_legacy_schema_without_modifying_it(self):
        from backend.core.database.main import initialize_or_validate

        path = self.root / "legacy-viphish.db"
        connection = sqlite3.connect(path)
        connection.execute("CREATE TABLE collection_runs(run_id TEXT)")
        connection.commit()
        connection.close()
        with self.assertRaises(CoreDatabaseError):
            initialize_or_validate(path, self.artifacts)
        connection = sqlite3.connect(path)
        tables = {row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )}
        connection.close()
        self.assertEqual(tables, {"collection_runs"})

    def test_label_comment_only_edit_keeps_downstream(self):
        sample_id = self.capture(self.collection1)
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "SAFE"), ("D", "INCLUDE")):
            self.db.set_label(sample_id, stage, label)
        self.db.set_label(sample_id, "A", "QUALITY", comment="updated comment")
        self.assertEqual(set(self.db.labels_for_sample(sample_id)), {"A", "B", "C", "D"})

    def test_changing_stage_a_invalidates_downstream(self):
        sample_id = self.capture(self.collection1)
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "SAFE"), ("D", "INCLUDE")):
            self.db.set_label(sample_id, stage, label)
        self.db.set_label(sample_id, "A", "NO_QUALITY")
        self.assertEqual(set(self.db.labels_for_sample(sample_id)), {"A"})

    def test_changing_stage_b_invalidates_c_and_d(self):
        sample_id = self.capture(self.collection1)
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "SAFE"), ("D", "INCLUDE")):
            self.db.set_label(sample_id, stage, label)
        self.db.set_label(sample_id, "B", "NOT_VN_RELEVANT")
        self.assertEqual(set(self.db.labels_for_sample(sample_id)), {"A", "B"})

    def test_changing_stage_c_invalidates_d(self):
        sample_id = self.capture(self.collection1)
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "SAFE"), ("D", "INCLUDE")):
            self.db.set_label(sample_id, stage, label)
        self.db.set_label(sample_id, "C", "OTHER")
        self.assertEqual(set(self.db.labels_for_sample(sample_id)), {"A", "B", "C"})

    def test_unfinished_collection_blocks_new_collection_until_resolved(self):
        self.finish_seed_collections()
        pending = self.db.create_collection("URLScan", "unclosed row", started_at=NOW)
        coordinator = CollectionCoordinator(self.db, self.root / "runtime.lock")
        with self.assertRaisesRegex(RuntimeError, "unfinished Collection"):
            coordinator.start("URLScan", "blocked run")
        self.assertIsNone(coordinator.active_collection_id)
        self.db.finish_collection(pending, finished_at=NOW)
        active = coordinator.start("URLScan", "new run")
        self.assertNotEqual(active, pending)
        coordinator.finish(active)


if __name__ == "__main__":
    unittest.main()
