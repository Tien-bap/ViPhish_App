"""Chromium E2E for all-INCLUDE Preflight and exact-ID ZIP export."""

import json
import os
from pathlib import Path
import shutil
import tempfile
import threading
import unittest
import zipfile
from http.server import ThreadingHTTPServer

from backend.core.database.research_core import CollectionCoordinator, ResearchCoreDatabase
from backend.repositories.research_core import ResearchCoreRepository
from backend.viphish_app.api import handler
from backend.viphish_app.services.research_core_ml_export import ResearchCoreMLDatasetExporter
from backend.viphish_app.services.tasks import TaskService

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class MLDatasetExportBrowserE2E(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-ml-export-browser-")
        self.root = Path(self.temp.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        page_html = "<html><body><main>Browser export fixture contains enough useful text for validation.</main></body></html>"
        (self.artifacts / "page.html").write_text(page_html, encoding="utf-8")
        (self.artifacts / "dom.html").write_text(page_html, encoding="utf-8")
        (self.artifacts / "text.txt").write_text(
            "Browser export fixture contains enough useful text for validation.", encoding="utf-8"
        )
        (self.artifacts / "shot.png").write_bytes(b"\x89PNG\r\n\x1a\nfixture-image")
        self.database = ResearchCoreDatabase.create_new(
            self.root / "research.db", self.artifacts, ["URLScan", "F0"]
        )
        self.repository = ResearchCoreRepository(self.database)
        self.normal_collection = self.database.create_collection("URLScan", "Browser exports")
        self.f0_collection = self.database.create_collection(
            "F0", "F0 browser fixture", allow_initial_f0_import=True
        )
        self.samples = [
            self.add_sample("PHISHING", f"f0-phishing-{index}", self.f0_collection)
            for index in range(2)
        ]
        self.samples.append(self.add_sample("PHISHING", "other-phishing", self.normal_collection))
        self.samples.extend(
            self.add_sample("SAFE", f"safe-{index}", self.normal_collection)
            for index in range(3)
        )
        self.dynamic_safe = self.add_sample("SAFE", "safe-added-after-load", self.normal_collection)
        self.database.set_label(self.dynamic_safe, "D", "EXCLUDE")
        self.exporter = ResearchCoreMLDatasetExporter(self.repository, self.root / "exports")
        self.coordinator = CollectionCoordinator(self.database, self.root / "active.lock")
        self.tasks = TaskService(self.coordinator, self.artifacts, PROJECT_ROOT)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler(
            self.repository, self.exporter, self.coordinator, self.tasks
        ))
        self.server.daemon_threads = True
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.playwright = self.browser = self.page = None

    def add_sample(self, label, name, collection):
        sample_id = self.database.save_capture(
            collection, original_url=f"https://{name}.example.test/login",
            normalized_url=f"https://{name}.example.test/login",
            hostname=f"{name}.example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html", "dom_path": "dom.html",
                       "text_path": "text.txt", "screenshot_path": "shot.png"},
        )
        for stage, value in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", label), ("D", "INCLUDE")):
            self.database.set_label(sample_id, stage, value)
        return sample_id

    def tearDown(self):
        if self.browser:
            self.browser.close()
        if self.playwright:
            self.playwright.stop()
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join(timeout=2)
        self.tasks.shutdown()
        self.exporter.shutdown()
        self.repository.close()
        self.temp.cleanup()

    def test_counts_preflight_filter_independence_and_exported_zip(self):
        if sync_playwright is None:
            self.skipTest("Playwright is required for the local Chromium E2E")
        executable = (os.environ.get("VIPHISH_CHROMIUM_EXECUTABLE")
                      or shutil.which("chromium") or "/snap/bin/chromium")
        if not Path(executable).is_file():
            self.skipTest("Chromium is required for the local browser E2E")

        self.playwright = sync_playwright().start()
        self.browser = self.playwright.chromium.launch(
            headless=True, executable_path=executable, args=["--no-sandbox"]
        )
        self.page = self.browser.new_page(viewport={"width": 1440, "height": 1000})
        page = self.page
        page_errors = []
        failed_responses = []
        page.on("pageerror", lambda error: page_errors.append(str(error)))
        page.on("response", lambda response: failed_responses.append(
            (response.status, response.url)
        ) if response.status >= 400 else None)

        page.goto(self.base + "/?page=ml-training", wait_until="domcontentloaded")
        page.locator(".ml-training-stats .labeled-stat").nth(2).wait_for()
        self.assertEqual(page.locator(".ml-training-stats .labeled-stat").count(), 3)
        self.assertEqual(page.locator(".ml-training-stats .labeled-stat span").all_text_contents(),
                         ["Tổng số mẫu INCLUDE đủ điều kiện", "PHISHING INCLUDE", "SAFE INCLUDE"])
        self.assertEqual(page.locator(".ml-export-label-counts p").all_text_contents(),
                         ["PHISHING: 3", "SAFE: 3"])
        self.assertEqual(page.locator("[data-ml-export-total]").inner_text(), "6")
        self.assertEqual(page.locator("#ml-export-panel input, #ml-export-panel select, #ml-export-panel textarea").count(), 0)
        self.assertEqual(page.locator("[data-ml-export-count]").count(), 0)

        self.assertEqual(page.locator('[name="stage_d_status"]').input_value(), "INCLUDE")
        page.locator('[name="stage_d_status"]').select_option("EXCLUDE")
        page.locator('[data-ml-training-filters] [type="submit"]').click()
        page.locator(f'.ml-training-grid[data-ml-training-total="1"] article[data-sample="{self.dynamic_safe}"]').wait_for()
        self.assertEqual(page.locator("[data-ml-export-total]").inner_text(), "6")
        self.assertEqual(page.locator("[data-ml-training-card] .ml-training-decision-exclude").count(), 1)
        page.locator('[name="stage_d_status"]').select_option("INCLUDE")
        page.locator('[data-ml-training-filters] [type="submit"]').click()
        page.locator('.ml-training-grid[data-ml-training-total="6"]').wait_for()

        # Include one SAFE Sample and remove one PHISHING Sample after page load;
        # the explicit refresh must reload counts from the backend.
        self.database.set_label(self.dynamic_safe, "D", "INCLUDE")
        page.locator("[data-ml-training-refresh]").click()
        page.wait_for_function("""() => [...document.querySelectorAll('.ml-export-label-counts p')]
          .map(node => node.innerText).join('|') === 'PHISHING: 3|SAFE: 4'""")
        self.assertEqual(page.locator(".ml-export-label-counts p").all_text_contents(),
                         ["PHISHING: 3", "SAFE: 4"])
        self.database.set_label(self.samples[2], "D", "PENDING")
        page.locator("[data-ml-training-refresh]").click()
        page.wait_for_function("""() => [...document.querySelectorAll('.ml-export-label-counts p')]
          .map(node => node.innerText).join('|') === 'PHISHING: 2|SAFE: 4'""")
        self.assertEqual(page.locator(".ml-export-label-counts p").all_text_contents(),
                         ["PHISHING: 2", "SAFE: 4"])
        self.assertEqual(page.locator("[data-ml-export-total]").inner_text(), "6")

        include_ids = {row["sample_id"] for row in self.repository.ml_include_rows()}
        self.assertEqual(len(include_ids), 6)
        page.locator("[data-ml-export-preflight]").click()
        page.get_by_text("Trạng thái: Sẵn sàng trích xuất").wait_for(timeout=30000)
        self.assertFalse(page.locator("[data-ml-export-start]").is_disabled())
        ids_before_filter = page.evaluate("""async()=>{
          const r=await fetch('/api/ml-dataset-export/current'); return (await r.json()).report.selected_sample_ids;
        }""")
        self.assertEqual(set(ids_before_filter), include_ids)

        page.locator('[name="collection_id"]').select_option(str(self.f0_collection))
        page.locator('[data-ml-training-filters] [type="submit"]').click()
        page.locator('.ml-training-grid[data-ml-training-total="2"]').wait_for()
        self.assertFalse(page.locator("[data-ml-export-start]").is_disabled())
        self.assertEqual(page.locator("[data-ml-export-total]").inner_text(), "6")

        # Export remains the frozen INCLUDE population even when the visible
        # list is explicitly filtered to a non-exportable Stage D status.
        page.locator('[name="stage_d_status"]').select_option("EXCLUDE")
        page.locator('[data-ml-training-filters] [type="submit"]').click()
        page.locator('.sample-grid-panel[data-grid-total="0"]').wait_for()
        self.assertEqual(page.locator("[data-ml-export-total]").inner_text(), "6")
        self.assertFalse(page.locator("[data-ml-export-start]").is_disabled())

        page.locator("[data-ml-export-start]").click()
        page.get_by_text("Đã tạo ZIP gồm 6 mẫu INCLUDE.").wait_for(timeout=30000)
        self.exporter._thread.join(timeout=5)
        final = self.exporter.current()
        self.assertEqual(final["status"], "COMPLETED", final.get("error"))
        archive_path = self.exporter.download_path(final["operation_id"])
        with zipfile.ZipFile(archive_path) as zipped:
            self.assertIsNone(zipped.testzip(), "ZIP CRC check failed")
            manifest = json.loads(zipped.read("data/manifest.json"))
            summary = json.loads(zipped.read("data/dataset_summary.json"))
        ids = [item["sample_id"] for item in manifest["samples"]]
        self.assertEqual(set(ids), include_ids)
        self.assertEqual(set(ids_before_filter), include_ids)
        self.assertEqual(len(ids), 6)
        self.assertEqual(manifest["labels"], {"PHISHING": 2, "SAFE": 4})
        self.assertEqual(manifest["selection"], {"method": "all_eligible_stage_d_include"})
        self.assertNotIn("sampling", manifest)
        self.assertNotIn("seed", json.dumps(manifest).lower())
        self.assertEqual(summary["exported_total"], 6)
        for item in manifest["samples"]:
            self.assertEqual(item["collection_type"], "F0" if item["sample_id"] in self.samples[:2] else "URLScan")
        for sample_id in include_ids:
            self.assertEqual(self.repository.label(sample_id, "D")["label"], "INCLUDE")
        self.assertEqual(page_errors, [])
        self.assertEqual(failed_responses, [])


if __name__ == "__main__":
    unittest.main()
