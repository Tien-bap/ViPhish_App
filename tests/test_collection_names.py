from concurrent.futures import ThreadPoolExecutor
import tempfile
import threading
import unittest
from pathlib import Path

from backend.core.database.research_core import ResearchCoreDatabase
from backend.repositories.research_core import LEGACY_F0_RUN_ID, ResearchCoreRepository
from backend.viphish_app.services.research_core_views import ResearchCoreViews


class CollectionNameTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-collection-names-")
        self.root = Path(self.temp.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        (self.artifacts / "page.html").write_text("<html>ok</html>", encoding="utf-8")
        (self.artifacts / "page.dom").write_text("{}", encoding="utf-8")
        self.database_path = self.root / "research.db"
        self.db = ResearchCoreDatabase.create_new(
            self.database_path, self.artifacts, ["URLScan", "Blacklist", "VN Collection", "F0"]
        )

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def create(self, db=None, collection_type="URLScan"):
        return (db or self.db).create_collection(collection_type, "ignored caller label")

    def test_names_start_at_one_and_f0_keeps_its_fixed_name(self):
        f0_id = self.db.create_collection(
            "F0", "f0-tinnhiemmang-F0-v1", allow_initial_f0_import=True
        )
        ordinary_id = self.create()
        self.assertEqual(self.db.collection_detail(f0_id)["name"], "F0")
        self.assertEqual(self.db.collection_detail(ordinary_id)["name"], "Collection-1")
        self.assertEqual(ResearchCoreRepository(self.db).find_collection_by_type("F0"), f0_id)

    def test_numeric_max_and_digit_boundaries_ignore_collection_id(self):
        ids = [self.create() for _ in range(9)]
        self.assertEqual(self.db.collection_detail(ids[-1])["name"], "Collection-9")
        tenth = self.create()
        self.assertEqual(self.db.collection_detail(tenth)["name"], "Collection-10")

        with self.db.transaction() as connection:
            connection.execute("UPDATE collections SET name='Collection-99' WHERE id=?", (tenth,))
        hundredth = self.create()
        self.assertEqual(self.db.collection_detail(hundredth)["name"], "Collection-100")

        with self.db.transaction() as connection:
            type_id = connection.execute(
                "SELECT id FROM collection_types WHERE name='URLScan'"
            ).fetchone()[0]
            connection.execute(
                """INSERT INTO collections(id,collection_type_id,name,started_at,created_at)
                   VALUES(900,?,'Collection-9','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')""",
                (type_id,),
            )
        next_id = self.create()
        self.assertEqual(self.db.collection_detail(next_id)["name"], "Collection-101")

    def test_collection_name_survives_reopen_and_search_uses_name(self):
        collection_id = self.create()
        sample_id = self.db.save_capture(
            collection_id, original_url="https://example.test/", normalized_url="https://example.test/",
            hostname="example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html", "dom_path": "page.dom"},
        )
        self.db.close()
        self.db = ResearchCoreDatabase(self.database_path, self.artifacts)
        repository = ResearchCoreRepository(self.db)
        views = ResearchCoreViews(repository)
        detail = repository.collection(collection_id)
        self.assertEqual(detail["name"], "Collection-1")
        self.assertGreater(sample_id, 0)
        results = views.data_center_samples({"kind": "captures", "scope": "all", "search": "Collection-1"})
        self.assertEqual([item["collection_name"] for item in results["items"]], ["Collection-1"])
        run_results = views.data_center_runs({"search": "Collection-1"})
        self.assertEqual([item["collection_name"] for item in run_results["items"]], ["Collection-1"])
        options = views.labeled_summary()["collection_options"]
        self.assertIn({"value": str(collection_id), "label": "Collection-1"}, options)
        self.assertEqual(views.labeled_summary()["run_options"][0]["collection_name"], "Collection-1")

    def test_collection_id_stays_authoritative_when_names_cross_collection_numbers(self):
        ids = [self.create() for _ in range(47)]
        id_46, id_47 = ids[45], ids[46]
        self.assertEqual((id_46, id_47), (46, 47))
        with self.db.transaction() as connection:
            connection.execute("UPDATE collections SET name='cross-swap-temp' WHERE id=?", (id_46,))
            connection.execute("UPDATE collections SET name='Collection-46' WHERE id=?", (id_47,))
            connection.execute("UPDATE collections SET name='Collection-47' WHERE id=?", (id_46,))

        repo = ResearchCoreRepository(self.db)
        views = ResearchCoreViews(repo)

        def capture(collection_id, suffix):
            url = f"https://identity-{suffix}.example.test/"
            return self.db.save_capture(
                collection_id, original_url=url, normalized_url=url,
                hostname=f"identity-{suffix}.example.test",
                registered_domain="example.test",
                artifacts={"html_path": "page.html", "dom_path": "page.dom"},
            )

        target_samples = [capture(id_47, "target-a"), capture(id_47, "target-b")]
        decoy_sample = capture(id_46, "decoy")
        for sample_id in target_samples:
            repo.set_label(sample_id, "A", "QUALITY")
        repo.set_label(target_samples[0], "B", "VN_RELEVANT")
        repo.set_label(target_samples[0], "C", "PHISHING")
        repo.set_label(target_samples[0], "D", "INCLUDE")
        self.db.record_error(id_47, "https://identity-target-error-a.example.test/", {
            "error_stage": "CAPTURE", "error_code": "TARGET_A",
        })
        self.db.record_error(id_47, "https://identity-target-error-b.example.test/", {
            "error_stage": "CAPTURE", "error_code": "TARGET_B",
        })
        self.db.record_error(id_46, "https://identity-decoy-error.example.test/", {
            "error_stage": "CAPTURE", "error_code": "DECOY",
        })

        found_by_name = views.data_center_samples({"kind": "captures", "scope": "all", "search": "Collection-46"})["items"]
        self.assertEqual({row["collection_id"] for row in found_by_name}, {id_47})
        self.assertEqual(len(found_by_name), 2)
        self.assertEqual([row["id"] for row in views.data_center_runs(
            {"search": "Collection-46"})["items"]], [id_47])
        self.assertEqual(views.sample_detail(str(id_47), str(target_samples[0]))[
            "collection_id"], id_47)
        self.assertEqual(views.labeled_sample(str(id_47), str(target_samples[0]))[
            "collection_id"], id_47)
        with self.assertRaisesRegex(ValueError, "Sample not found"):
            views.sample_detail(str(id_46), str(target_samples[0]))
        with self.assertRaisesRegex(ValueError, "Invalid Collection ID"):
            views.sample_detail("Collection-46", str(target_samples[0]))
        self.assertEqual(repo.samples(id_47, limit=10)["total"], 2)
        self.assertEqual(repo.samples(id_46, limit=10)["total"], 1)
        self.assertEqual({row["collection_id"] for row in repo.view_data_center_errors(
            {"run_id": str(id_47)}, limit=10, offset=0)["items"]}, {id_47})
        self.assertEqual(repo.view_data_center_errors(
            {"run_id": str(id_47), "search": "Collection-46"},
            limit=10, offset=0)["total"], 2)
        self.assertEqual(repo.view_data_center_errors(
            {"run_id": str(id_46)}, limit=10, offset=0)["total"], 1)
        self.assertEqual(repo.label(target_samples[0], "C")["label"], "PHISHING")
        self.assertEqual(repo.label(decoy_sample, "C")["label"], None)
        ml_rows = repo.ml_include_rows()
        self.assertEqual([(row["sample_id"], row["collection_id"]) for row in ml_rows],
                         [(target_samples[0], id_47)])
        self.assertEqual(self.db.artifact(target_samples[0], "html").read_text(), "<html>ok</html>")

        with self.db.transaction() as connection:
            connection.execute("UPDATE collections SET name='Renamed after lookup' WHERE id=?", (id_47,))
        self.assertEqual(repo.samples(id_47, limit=10)["total"], 2)
        self.assertEqual(repo.collection(id_47)["name"], "Renamed after lookup")

    def test_legacy_f0_run_identifier_resolves_to_the_f0_primary_key(self):
        f0_id = self.db.create_collection(
            "F0", "F0", allow_initial_f0_import=True
        )
        self.db._initial_f0_import_collection_id = f0_id
        try:
            self.db.record_error(f0_id, "https://f0-error.example.test/", {
                "error_stage": "IMPORT", "error_code": "F0_FIXTURE",
            })
        finally:
            self.db._initial_f0_import_collection_id = None
        where, params = ResearchCoreRepository(self.db)._view_base_filter(
            {"run_id": LEGACY_F0_RUN_ID}, include_search=False
        )
        self.assertIn("c.id=?", where)
        self.assertNotIn("c.collection_type_id IN", where)
        self.assertEqual(params, [f0_id])
        errors = ResearchCoreRepository(self.db).view_data_center_errors(
            {"run_id": LEGACY_F0_RUN_ID}, limit=10, offset=0
        )
        self.assertEqual(errors["total"], 1)
        self.assertEqual(errors["items"][0]["collection_id"], f0_id)

    def test_historical_normalization_uses_start_time_then_id_across_types_and_keeps_empty_rows(self):
        type_ids = {row["name"]: row["id"] for row in self.db.connection.execute(
            "SELECT id,name FROM collection_types"
        )}
        histories = [
            (20, "URLScan", "old-20", "2026-01-02T00:00:00Z"),
            (8, "F0", "f0-tinnhiemmang-F0-v1", "2026-01-01T00:00:00Z"),
            (3, "Blacklist", "old-3", "2026-01-01T00:00:00Z"),
            (15, "VN Collection", "old-15", "2026-01-02T00:00:00Z"),
            (10, "URLScan", "old-10", "2026-01-02T00:00:00Z"),
            (11, "Blacklist", "old-11", "2026-01-02T07:00:00+07:00"),
        ]
        with self.db.transaction() as connection:
            connection.executemany(
                """INSERT INTO collections(id,collection_type_id,name,started_at,created_at)
                   VALUES(?,?,?,?,?)""",
                [(row_id, type_ids[collection_type], old_name, started_at, started_at)
                 for row_id, collection_type, old_name, started_at in histories],
            )
        before = [tuple(row) for row in self.db.connection.execute(
            "SELECT id,collection_type_id,started_at,created_at FROM collections ORDER BY id"
        )]

        mapping = self.db.normalize_collection_names()

        self.assertEqual([(row["id"], row["new_name"]) for row in mapping], [
            (3, "Collection-1"), (8, "F0"), (10, "Collection-2"),
            (11, "Collection-3"), (15, "Collection-4"), (20, "Collection-5"),
        ])
        self.assertEqual([tuple(row) for row in self.db.connection.execute(
            "SELECT id,collection_type_id,started_at,created_at FROM collections ORDER BY id"
        )], before)
        self.assertEqual(self.db.connection.execute(
            "SELECT count(*) FROM collections c LEFT JOIN samples s ON s.collection_id=c.id "
            "WHERE s.id IS NULL"
        ).fetchone()[0], len(histories))
        self.assertEqual(self.db.connection.execute(
            "SELECT count(*) FROM (SELECT name FROM collections GROUP BY name HAVING count(*)>1)"
        ).fetchone()[0], 0)
        self.assertEqual(self.db.connection.execute(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0], 6)

    def test_concurrent_writers_allocate_distinct_names(self):
        connections = [ResearchCoreDatabase(self.database_path, self.artifacts) for _ in range(8)]
        gate = threading.Barrier(len(connections))

        def create_concurrently(db):
            gate.wait(timeout=10)
            return self.create(db)

        try:
            with ThreadPoolExecutor(max_workers=len(connections)) as pool:
                ids = list(pool.map(create_concurrently, connections))
        finally:
            for db in connections:
                db.close()
        names = [self.db.collection_detail(collection_id)["name"] for collection_id in ids]
        self.assertEqual(len(set(names)), len(connections))
        self.assertEqual(sorted(names, key=lambda name: int(name.split("-")[1])),
                         [f"Collection-{number}" for number in range(1, len(connections) + 1)])
        self.assertEqual(self.db.connection.execute(
            "SELECT count(*) FROM collections WHERE name='F0'"
        ).fetchone()[0], 0)

    def test_collection_sequence_uses_name_field_inside_the_insert_transaction(self):
        statements = []
        self.db.connection.set_trace_callback(statements.append)
        try:
            collection_id = self.create()
        finally:
            self.db.connection.set_trace_callback(None)
        sql = "\n".join(statements)
        self.assertIn("BEGIN IMMEDIATE", sql)
        self.assertIn("SELECT name FROM collections", sql)
        self.assertIn("INSERT INTO collections", sql)
        self.assertIn("COMMIT", sql)
        self.assertEqual(self.db.collection_detail(collection_id)["name"], "Collection-1")
        self.assertEqual(self.db.connection.execute("PRAGMA foreign_key_check").fetchall(), [])


if __name__ == "__main__":
    unittest.main()
