import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from backend.core.database.research_core import ResearchCoreDatabase
from backend.repositories.research_core import ResearchCoreRepository
from backend.viphish_app.services.research_core_ml_export import ResearchCoreMLDatasetExporter


class ResearchCoreMLExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-core-ml-export-")
        self.root = Path(self.temp.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        page = "<html><body>This example page has enough visible words.</body></html>"
        (self.artifacts / "source.html").write_text(page, encoding="utf-8")
        (self.artifacts / "rendered.html").write_text(page, encoding="utf-8")
        (self.artifacts / "visible.txt").write_text("This example page has enough visible words.", encoding="utf-8")
        (self.artifacts / "shot.png").write_bytes(b"\x89PNG\r\n\x1a\nfixture-image")
        self.db = ResearchCoreDatabase.create_new(
            self.root / "core.db", self.artifacts, ["URLScan", "F0"]
        )
        self.repo = ResearchCoreRepository(self.db)
        self.collection = self.db.create_collection("URLScan", "export fixture")
        self.f0_collection = self.db.create_collection(
            "F0", "F0 fixture", allow_initial_f0_import=True
        )
        self.exporter = ResearchCoreMLDatasetExporter(self.repo, self.root / "exports")

    def tearDown(self):
        self.exporter.shutdown()
        self.db.close()
        self.temp.cleanup()

    def add_sample(self, name, stage_c, collection=None, *, artifacts=None,
                   normalized_url=None, original_url=None, stage_d="INCLUDE"):
        collection = collection or self.collection
        sample_id = self.db.save_capture(
            collection, original_url=original_url or f"https://{name}.example.test/",
            normalized_url=normalized_url or f"https://{name}.example.test/",
            hostname=f"{name}.example.test", registered_domain="example.test",
            artifacts=artifacts or {"html_path": "source.html", "dom_path": "rendered.html",
                                    "text_path": "visible.txt", "screenshot_path": "shot.png"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", stage_c), ("D", stage_d)):
            self.db.set_label(sample_id, stage, label)
        return sample_id

    def preflight(self):
        started = self.exporter.start_preflight()
        self.exporter._thread.join(timeout=5)
        state = self.exporter.status(started["operation_id"])
        self.assertEqual(state["status"], "COMPLETED", state.get("error"))
        return started, state

    def export(self, preflight):
        started = self.exporter.start_export(preflight["operation_id"])
        self.exporter._thread.join(timeout=5)
        return self.exporter.status(started["operation_id"])

    def test_stage_d_export_preserves_all_include_sample_ids_and_labels(self):
        phishing = self.add_sample(
            "phishing", "PHISHING",
            original_url="https://phishing.example.test/login?campaign=original",
            normalized_url="https://phishing.example.test/login",
        )
        safe = self.add_sample("safe", "SAFE")
        other = self.add_sample("other", "OTHER")
        excluded = self.add_sample("excluded", "PHISHING", stage_d="EXCLUDE")
        pending = self.add_sample("pending", "SAFE", stage_d="PENDING")
        started, checked = self.preflight()
        report = checked["report"]
        self.assertTrue(report["ready"])
        self.assertEqual(report["total_include"], 2)
        self.assertEqual(report["phishing_include"], 1)
        self.assertEqual(report["safe_include"], 1)
        self.assertEqual(report["selected_sample_ids"], [phishing, safe])
        self.assertEqual(report["selection_method"], "all_eligible_stage_d_include")
        self.assertNotIn("seed", report)
        self.assertNotIn("sampling_method", report)
        self.assertNotIn("plans", self.exporter._public())

        state = self.export(started)
        self.assertEqual(state["status"], "COMPLETED", state.get("error"))
        self.assertEqual(state["report"]["total_include"], 2)
        archive = self.exporter.download_path(state["operation_id"])
        with zipfile.ZipFile(archive) as zipped:
            self.assertIsNone(zipped.testzip())
            manifest = json.loads(zipped.read("data/manifest.json"))
            summary = json.loads(zipped.read("data/dataset_summary.json"))
        self.assertEqual({item["sample_id"] for item in manifest["samples"]}, {phishing, safe})
        self.assertEqual(manifest["labels"], {"PHISHING": 1, "SAFE": 1})
        self.assertEqual(manifest["selection"], {"method": "all_eligible_stage_d_include"})
        phishing_entry = next(item for item in manifest["samples"] if item["sample_id"] == phishing)
        self.assertEqual(phishing_entry["original_url"],
                         "https://phishing.example.test/login?campaign=original")
        self.assertEqual(phishing_entry["normalized_url"],
                         "https://phishing.example.test/login")
        self.assertNotIn("sampling", manifest)
        self.assertNotIn("seed", json.dumps(manifest).lower())
        self.assertEqual(summary["exported_total"], summary["include_total_examined"])
        self.assertEqual(summary["selected_sample_ids"], [phishing, safe])
        self.assertEqual(summary["duplicates_collapsed"], 0)
        self.assertTrue({other, excluded, pending}.isdisjoint(
            {item["sample_id"] for item in manifest["samples"]}
        ))
        with zipfile.ZipFile(archive) as zipped:
            for item in manifest["samples"]:
                metadata = json.loads(zipped.read(item["directory"] + "/metadata.json"))
                self.assertEqual(metadata["sample_id"], item["sample_id"])
                self.assertEqual(metadata["stage_d"], "INCLUDE")
                self.assertEqual(metadata["normalized_url"], item["normalized_url"])
                self.assertEqual(metadata["original_url"], item["original_url"])

    def test_export_uses_all_eligible_stage_a_b_c_d_include_samples(self):
        phishing = self.add_sample("eligible-phishing", "PHISHING")
        safe = self.add_sample("eligible-safe", "SAFE")
        other = self.add_sample("ineligible-other", "OTHER")
        gambling = self.add_sample("ineligible-gambling", "GAMBLING")
        bad_quality = self.add_sample("ineligible-quality", "SAFE")
        self.db.set_label(bad_quality, "A", "NO_QUALITY")
        bad_vietnam = self.add_sample("ineligible-vietnam", "PHISHING")
        self.db.set_label(bad_vietnam, "B", "NOT_VN_RELEVANT")
        self.assertEqual([row["sample_id"] for row in self.repo.ml_include_rows()], [phishing, safe])
        started, checked = self.preflight()
        self.assertEqual(checked["report"]["selected_sample_ids"], [phishing, safe])
        exported = self.export(started)
        self.assertEqual(exported["status"], "COMPLETED", exported.get("error"))
        with zipfile.ZipFile(self.exporter.download_path(exported["operation_id"])) as zipped:
            ids = {item["sample_id"] for item in json.loads(
                zipped.read("data/manifest.json"))["samples"]}
        self.assertEqual(ids, {phishing, safe})
        self.assertTrue({other, gambling, bad_quality, bad_vietnam}.isdisjoint(ids))

    def test_f0_is_preserved_as_provenance_without_selection_priority(self):
        f0_phishing = self.add_sample("f0-phishing", "PHISHING", self.f0_collection)
        regular_phishing = self.add_sample("regular-phishing", "PHISHING")
        f0_safe = self.add_sample("f0-safe", "SAFE", self.f0_collection)
        regular_safe = self.add_sample("regular-safe", "SAFE")
        started, checked = self.preflight()
        self.assertEqual(checked["report"]["selected_sample_ids"],
                         [f0_phishing, regular_phishing, f0_safe, regular_safe])
        exported = self.export(started)
        self.assertEqual(exported["status"], "COMPLETED", exported.get("error"))
        with zipfile.ZipFile(self.exporter.download_path(exported["operation_id"])) as zipped:
            manifest = json.loads(zipped.read("data/manifest.json"))
        by_id = {item["sample_id"]: item for item in manifest["samples"]}
        self.assertEqual(by_id[f0_phishing]["collection_type"], "F0")
        self.assertEqual(by_id[f0_safe]["collection_type"], "F0")
        self.assertEqual(by_id[regular_phishing]["collection_type"], "URLScan")
        self.assertEqual(by_id[regular_safe]["collection_type"], "URLScan")
        self.assertNotIn("sampling", manifest)

    def test_preflight_blocks_export_when_any_include_artifact_is_invalid(self):
        valid = self.add_sample("valid-safe", "SAFE")
        incomplete = self.add_sample("incomplete-safe", "SAFE", artifacts={
            "html_path": "source.html", "dom_path": "rendered.html",
            "text_path": None, "screenshot_path": "shot.png",
        })
        (self.artifacts / "bad-shot.png").write_bytes(b"not-an-image")
        error = self.add_sample("error-phishing", "PHISHING", artifacts={
            "html_path": "source.html", "dom_path": "rendered.html",
            "text_path": "visible.txt", "screenshot_path": "bad-shot.png",
        })
        started, state = self.preflight()
        report = state["report"]
        self.assertFalse(report["ready"])
        self.assertEqual(report["total_include"], 3)
        self.assertEqual(report["valid"], 1)
        self.assertEqual(report["incomplete"], 1)
        self.assertEqual(report["error"], 1)
        self.assertEqual(report["selected_sample_ids"], [valid, incomplete, error])
        self.assertEqual({item["sample_id"] for item in report["skipped"]}, {incomplete, error})
        with self.assertRaisesRegex(ValueError, "missing or out of date"):
            self.exporter.start_export(started["operation_id"])

    def test_empty_include_dataset_cannot_be_exported(self):
        self.add_sample("pending-only", "PHISHING", stage_d="PENDING")
        started, state = self.preflight()
        self.assertFalse(state["report"]["ready"])
        self.assertEqual(state["report"]["total_include"], 0)
        self.assertEqual(state["report"]["selection_error"],
                         "No eligible Stage D INCLUDE Samples are available")
        with self.assertRaisesRegex(ValueError, "missing or out of date"):
            self.exporter.start_export(started["operation_id"])

    def test_preflight_rejects_added_include_and_same_count_membership_change(self):
        first = self.add_sample("first", "PHISHING")
        second = self.add_sample("second", "SAFE")
        checked, report = self.preflight()
        self.assertEqual(report["report"]["selected_sample_ids"], [first, second])
        self.add_sample("added", "SAFE")
        result = self.export(checked)
        self.assertEqual(result["status"], "FAILED")
        self.assertIn("Sample set or eligibility changed", result["error"])

        checked, report = self.preflight()
        old_ids = set(report["report"]["selected_sample_ids"])
        self.db.set_label(second, "D", "PENDING")
        replacement = self.add_sample("replacement", "SAFE")
        self.assertEqual(len(self.repo.ml_include_rows()), len(old_ids))
        result = self.export(checked)
        self.assertEqual(result["status"], "FAILED")
        self.assertIn("Sample set or eligibility changed", result["error"])
        self.assertNotIn(replacement, old_ids)

    def test_label_or_artifact_change_after_preflight_rejects_export(self):
        phishing = self.add_sample("stale-label", "PHISHING")
        first, _ = self.preflight()
        self.db.set_label(phishing, "C", "SAFE")
        result = self.export(first)
        self.assertEqual(result["status"], "FAILED")
        self.assertIn("Sample set or eligibility changed", result["error"])
        self.assertIsNone(result["download_url"])

        safe = self.add_sample("stale-artifact", "SAFE")
        second, _ = self.preflight()
        (self.artifacts / "source.html").write_text(
            "<html><body>Changed artifact content with enough words for validation.</body></html>",
            encoding="utf-8",
        )
        result = self.export(second)
        self.assertEqual(result["status"], "FAILED")
        self.assertIn(f"Sample {safe} artifact changed after Preflight", result["error"])

    def test_duplicate_normalized_urls_keep_each_sample_id(self):
        ids = [
            self.add_sample(name, label, normalized_url="https://shared.example.test/login")
            for name, label in (("url-dupe-phishing", "PHISHING"),
                                ("url-dupe-safe-1", "SAFE"), ("url-dupe-safe-2", "SAFE"))
        ]
        started, checked = self.preflight()
        self.assertEqual(checked["report"]["selected_duplicate_normalized_url_groups"], 1)
        self.assertEqual(checked["report"]["selected_sample_ids"], ids)
        exported = self.export(started)
        with zipfile.ZipFile(self.exporter.download_path(exported["operation_id"])) as zipped:
            manifest = json.loads(zipped.read("data/manifest.json"))
            summary = json.loads(zipped.read("data/dataset_summary.json"))
            self.assertEqual({item["sample_id"] for item in manifest["samples"]}, set(ids))
            self.assertEqual(summary["duplicates_collapsed"], 0)

    def test_export_preserves_canonical_artifact_and_sample_provenance(self):
        provenance = {
            kind: {"source_capture_id": 901, "source_kind": source_kind,
                   "artifact_type": "HISTORICAL_" + source_kind.upper(),
                   "capture_alignment": "HISTORICAL", "content_relation": None,
                   "ml_eligible": None, "source_path": f"901/capture/page.{source_kind}",
                   "destination": f"canonical/{kind}", "sha256": "preserved-source-hash",
                   "size_bytes": 12}
            for kind, source_kind in (("source_html", "html"), ("rendered_dom", "dom"),
                                      ("visible_text", "text"), ("screenshot", "screenshot"))
        }
        (self.artifacts / "canonical-metadata.json").write_text(json.dumps({
            "canonical_sample_id": 812, "source_capture_id": 901,
            "provenance": provenance,
        }), encoding="utf-8")
        sample_id = self.db.save_capture(
            self.collection, original_url="https://canonical.example.test/",
            normalized_url="https://canonical.example.test/", hostname="canonical.example.test",
            registered_domain="example.test",
            artifacts={"html_path": "source.html", "dom_path": "rendered.html",
                       "text_path": "visible.txt", "screenshot_path": "shot.png",
                       "metadata_path": "canonical-metadata.json"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "PHISHING"), ("D", "INCLUDE")):
            self.db.set_label(sample_id, stage, label)

        preflight, _ = self.preflight()
        state = self.export(preflight)
        self.assertEqual(state["status"], "COMPLETED", state.get("error"))
        with zipfile.ZipFile(self.exporter.download_path(state["operation_id"])) as zipped:
            manifest = json.loads(zipped.read("data/manifest.json"))
            exported = manifest["samples"][0]
            metadata = json.loads(zipped.read(exported["directory"] + "/metadata.json"))
        self.assertEqual(exported["sample_id"], sample_id)
        self.assertEqual(metadata["source_sample_id"], 812)
        self.assertEqual(metadata["capture_id"], 901)
        self.assertEqual(metadata["collection_ids"], [str(self.collection)])
        self.assertEqual(metadata["provenance"], [
            {"collection_id": str(self.collection), "sample_id": sample_id}
        ])
        self.assertEqual(metadata["artifact_sources"]["source_html"]["canonical_provenance"],
                         provenance["source_html"])
        self.assertEqual(metadata["artifact_sources"]["source_html"]["artifact_type"],
                         "HISTORICAL_HTML")


if __name__ == "__main__":
    unittest.main()
