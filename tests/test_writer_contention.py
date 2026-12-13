"""Concurrent label and capture writes against the six-table research database."""

import tempfile
import threading
import unittest
from pathlib import Path

from backend.core.database.research_core import ResearchCoreDatabase
from backend.repositories.research_core import ResearchCoreRepository


class ResearchCoreWriterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-core-writers-")
        self.root = Path(self.temp.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        (self.artifacts / "page.html").write_text("<html>fixture</html>", encoding="utf-8")
        self.database_path = self.root / "research.db"
        self.database = ResearchCoreDatabase.create_new(
            self.database_path, self.artifacts, ["URLScan", "F0"]
        )
        self.repository = ResearchCoreRepository(self.database)
        self.collection_id = self.database.create_collection("URLScan", "writer fixture")
        self.initial_sample_id = self.database.save_capture(
            self.collection_id, original_url="https://writer.test/first",
            normalized_url="https://writer.test/first", hostname="writer.test",
            registered_domain="writer.test", artifacts={"html_path": "page.html"},
        )

    def tearDown(self):
        self.repository.close()
        self.temp.cleanup()

    def test_failed_transaction_rolls_back_without_changing_existing_label(self):
        self.repository.set_label(self.initial_sample_id, "A", "QUALITY")
        with self.assertRaisesRegex(RuntimeError, "fixture rollback"):
            with self.database.transaction() as connection:
                connection.execute(
                    "INSERT INTO sample_errors(collection_id,original_url,error_stage,error_code,created_at) "
                    "VALUES(?,?,?,?,?)",
                    (self.collection_id, "https://writer.test/fail", "TEST", "ROLLBACK", "now"),
                )
                raise RuntimeError("fixture rollback")

        self.assertEqual(self.repository.label(self.initial_sample_id, "A")["label"], "QUALITY")
        self.assertEqual(self.repository.errors(self.collection_id)["total"], 0)

    def test_capture_commits_survive_concurrent_manual_label_writes(self):
        second_database = ResearchCoreDatabase(self.database_path, self.artifacts)
        second_repository = ResearchCoreRepository(second_database)
        started = threading.Event()
        failures = []

        def edit_label():
            try:
                started.set()
                for index in range(30):
                    second_repository.set_label(
                        self.initial_sample_id, "A", "QUALITY" if index % 2 == 0 else "NO_QUALITY"
                    )
            except BaseException as error:
                failures.append(error)

        writer = threading.Thread(target=edit_label, name="core-label-writer")
        writer.start()
        self.assertTrue(started.wait(2))
        capture_ids = []
        try:
            for index in range(15):
                url = f"https://writer.test/capture-{index}"
                capture_ids.append(self.database.save_capture(
                    self.collection_id, original_url=url, normalized_url=url,
                    hostname="writer.test", registered_domain="writer.test",
                    artifacts={"html_path": "page.html"},
                ))
        finally:
            writer.join(timeout=10)
            second_repository.close()

        self.assertFalse(writer.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(len(capture_ids), 15)
        self.assertEqual(self.database.collection_detail(self.collection_id)["sample_count"], 16)
        self.assertEqual(self.database.connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertEqual(self.database.connection.execute("PRAGMA foreign_key_check").fetchall(), [])


if __name__ == "__main__":
    unittest.main()
