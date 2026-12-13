"""Offline F0 import tests against isolated six-table Research Core fixtures."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlparse

from backend.core.database.research_core import ResearchCoreDatabase
from backend.importers.f0 import LEGACY_RUN_ID, import_f0
from backend.repositories.research_core import ResearchCoreRepository


class OfflineURLProcessor:
    def process_batch(self, values):
        rows = []
        for value in values:
            parsed = urlparse(value)
            hostname = (parsed.hostname or "").lower()
            normalized = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path or '/'}"
            rows.append({"error_reason": None, "normalized_url": normalized,
                         "hostname": hostname, "registered_domain": hostname})
        return rows


class F0CoreImporterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-f0-core-")
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.dataset = self.source / "datasets" / "F0"
        self.samples = self.dataset / "samples"
        self.annotation_dir = self.source / "annotations" / "F0"
        self.samples.mkdir(parents=True)
        self.annotation_dir.mkdir(parents=True)
        self.database_path = self.root / "research.db"
        self.artifacts = self.root / "captures"
        self.artifacts.mkdir()
        with ResearchCoreDatabase.create_new(self.database_path, self.artifacts, ["F0"]):
            pass
        self.processor = OfflineURLProcessor()

    def tearDown(self):
        self.temp.cleanup()

    def _source_sample(self, sample_id, url, safety, category, status="keep", *, include_dom=True):
        sample_dir = self.samples / sample_id
        sample_dir.mkdir()
        screenshot = b"\x89PNG\r\n\x1a\n" + sample_id.encode()
        dom = f"<html><body><main>{sample_id} visible source content</main></body></html>".encode()
        report = json.dumps({"sample_id": sample_id, "summary": f"report {sample_id}"}).encode()
        if include_dom:
            (sample_dir / "dom.txt").write_bytes(dom)
        (sample_dir / "screenshot.png").write_bytes(screenshot)
        (sample_dir / "report.json").write_bytes(report)
        row = {"sample_id": sample_id, "captured_url": url,
               "capture_timestamp": "2026-10-05T14:33:25.966353+00:00",
               "capture_source": "fixture", "capture_status": "complete", "final_url": url,
               "http_status": 200, "screenshot_sha256": hashlib.sha256(screenshot).hexdigest(),
               "dom_sha256": hashlib.sha256(dom).hexdigest(),
               "report_sha256": hashlib.sha256(report).hexdigest()}
        annotation = {"sample_id": sample_id, "review_status": status,
                      "safety_label": safety, "category_id": category,
                      "reviewed_at": "2026-10-06T00:00:00Z", "review_note": f"note {sample_id}"}
        return row, annotation

    def _write_source(self):
        records = [
            self._source_sample("phish-one", "https://same.test/path", "malicious", "impersonation_phishing"),
            self._source_sample("phish-two", "https://same.test/path", "malicious", "impersonation_phishing"),
            self._source_sample("safe-one", "https://safe.test/", "benign", None),
            self._source_sample("unknown-one", "https://unknown.test/", "unknown", None),
            self._source_sample("gamble-one", "https://gamble.test/", "malicious", "gambling"),
            self._source_sample("other-kind", "https://other-kind.test/", "malicious", "other_malicious"),
            self._source_sample("conflict-phish", "https://conflict.test/", "malicious", "impersonation_phishing"),
            self._source_sample("conflict-safe", "https://conflict.test/", "benign", None),
            self._source_sample("rejected", "https://rejected.test/", "malicious", "gambling", "reject"),
            self._source_sample("unreviewed", "https://unreviewed.test/", "benign", None, "uncertain"),
            self._source_sample("missing-dom", "https://missing.test/", "benign", None, include_dom=False),
        ]
        (self.dataset / "manifest.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row, _ in records), encoding="utf-8")
        (self.annotation_dir / "v1.jsonl").write_text(
            "".join(json.dumps(annotation) + "\n" for _, annotation in records), encoding="utf-8")

    def test_initial_import_is_offline_and_later_import_refuses_without_mutation(self):
        self._write_source()
        first = import_f0(self.source, self.database_path, self.artifacts, processor=self.processor)
        self.assertIsInstance(first["collection_id"], int)
        self.assertEqual(first["samples"], 7)
        self.assertEqual(first["duplicate_url_groups"], 1)
        self.assertEqual(first["duplicate_original_records"], 1)
        self.assertEqual(first["imported_samples"], 5)
        self.assertEqual(first["already_present_samples"], 1)
        self.assertEqual(first["sample_errors"], 1)
        self.assertEqual(first["exclusions"]["conflicting_duplicate_url_samples"], 2)
        self.assertEqual(first["exclusions"]["review_status_reject"], 1)
        self.assertEqual(first["exclusions"]["review_status_uncertain"], 1)

        repo = ResearchCoreRepository(ResearchCoreDatabase(self.database_path, self.artifacts))
        try:
            collection = repo.collection(first["collection_id"])
            self.assertEqual(collection["name"], "F0")
            self.assertEqual(collection["sample_count"], 5)
            self.assertEqual(collection["error_count"], 1)
            self.assertEqual(repo.samples(first["collection_id"], limit=20)["total"], 5)
            with repo.database._lock:
                tables = {row[0] for row in repo.database.connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
                self.assertEqual(tables, {"collection_types", "collections", "urls", "samples",
                                          "sample_labels", "sample_errors"})
                self.assertEqual(repo.database.connection.execute(
                    "SELECT count(*) FROM sample_labels WHERE stage='C'").fetchone()[0], 5)
                self.assertEqual(repo.database.connection.execute(
                    "SELECT count(*) FROM sample_labels WHERE stage='A' AND label='QUALITY'").fetchone()[0], 5)
                self.assertEqual(repo.database.connection.execute(
                    "SELECT count(*) FROM sample_labels WHERE stage='B' AND label='VN_RELEVANT'").fetchone()[0], 5)
            unknown = next(row for row in repo.samples(first["collection_id"], limit=20)["items"]
                           if row["original_url"].startswith("https://unknown"))
            metadata = json.loads(repo.database.artifact(unknown["sample_id"], "metadata").read_text())
            imported = metadata["import"]
            self.assertEqual(imported["source_label"], "unknown")
            self.assertEqual(imported["normalized_label"], "OTHER")
            self.assertNotIn(str(self.source), json.dumps(imported))
            self.assertIn("visible source content", repo.database.artifact(unknown["sample_id"], "text").read_text())
            self.assertTrue(repo.database.artifact(unknown["sample_id"], "screenshot").is_file())
            integrity = repo.database.connection.execute("PRAGMA integrity_check").fetchone()[0]
            self.assertEqual(integrity, "ok")
        finally:
            repo.close()

        with self.assertRaisesRegex(ValueError, "fixed historical Collection"):
            import_f0(self.source, self.database_path, self.artifacts, processor=self.processor)
        with ResearchCoreDatabase(self.database_path, self.artifacts) as database:
            self.assertEqual(database.connection.execute("SELECT count(*) FROM collections").fetchone()[0], 1)
            self.assertEqual(database.connection.execute("SELECT count(*) FROM samples").fetchone()[0], 5)
            self.assertEqual(database.connection.execute("SELECT count(*) FROM sample_errors").fetchone()[0], 1)

    def test_dry_run_does_not_open_or_write_a_database(self):
        self._write_source()
        missing = self.root / "missing.db"
        result = import_f0(self.source, missing, self.artifacts, processor=self.processor, dry_run=True)
        self.assertTrue(result["dry_run"])
        self.assertIsNone(result["collection_id"])
        self.assertEqual(result["legacy_run_id"], LEGACY_RUN_ID)
        self.assertEqual(result["collection_name"], "F0")
        self.assertFalse(missing.exists())

    def test_distinct_original_urls_keep_independent_labels_when_normalized_url_matches(self):
        records = [
            self._source_sample("phish-query", "https://shared.test/path?source=phish",
                                "malicious", "impersonation_phishing"),
            self._source_sample("safe-query", "https://shared.test/path?source=safe",
                                "benign", None),
        ]
        (self.dataset / "manifest.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row, _ in records), encoding="utf-8")
        (self.annotation_dir / "v1.jsonl").write_text(
            "".join(json.dumps(annotation) + "\n" for _, annotation in records), encoding="utf-8")

        result = import_f0(self.source, self.database_path, self.artifacts,
                           processor=self.processor)
        self.assertEqual(result["imported_samples"], 2)
        self.assertEqual(result["exclusions"].get("conflicting_duplicate_url_samples", 0), 0)
        with ResearchCoreDatabase(self.database_path, self.artifacts) as database:
            rows = database.list_samples(result["collection_id"], limit=10)["items"]
            self.assertEqual(len(rows), 2)
            self.assertEqual({row["original_url"] for row in rows}, {
                "https://shared.test/path?source=phish",
                "https://shared.test/path?source=safe",
            })
            self.assertEqual(len({row["url_id"] for row in rows}), 1)
            labels = {row["original_url"].rsplit("=", 1)[1]: database.labels_for_sample(row["sample_id"])["C"]["label"]
                      for row in rows}
            self.assertEqual(labels, {"phish": "PHISHING", "safe": "SAFE"})


if __name__ == "__main__":
    unittest.main()
