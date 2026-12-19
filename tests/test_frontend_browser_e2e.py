"""Browser E2E for the official frontend; uses only an isolated six-table fixture."""

import os
import json
from datetime import datetime, timedelta
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

from backend.core.database.research_core import CollectionCoordinator, ResearchCoreDatabase
from backend.repositories.research_core import ResearchCoreRepository
from backend.viphish_app.api import handler
from backend.viphish_app.services.tasks import TaskService
try:
    from tests.cdp_browser import Browser as CDPBrowser
except ImportError:
    CDPBrowser = None

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class EmptyExporter:
    def current(self):
        return {"status": "IDLE", "report": None, "download_url": None}


class OfficialFrontendBrowserE2E(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="viphish-browser-e2e-")
        self.root = Path(self.temp.name)
        self.urlscan_environment_patch = patch.dict(os.environ, {"URLSCAN_API_KEY": ""})
        self.urlscan_environment_patch.start()
        self.artifacts = self.root / "captures"
        self.artifacts.mkdir()
        (self.artifacts / "page.html").write_text(
            "<html><body><main>Browser fixture account portal.</main></body></html>",
            encoding="utf-8",
        )
        self.database = ResearchCoreDatabase.create_new(
            self.root / "research.db", self.artifacts,
            ["URLScan", "VN Collection", "Blacklist", "Trusted Safe"]
        )
        self.repository = ResearchCoreRepository(self.database)
        for _ in range(45):
            collection_id = self.database.create_collection("URLScan", "Empty browser seed")
            self.database.finish_collection(collection_id)
        empty_collection_id = self.database.create_collection("URLScan", "Empty browser seed")
        self.database.finish_collection(empty_collection_id)
        with self.database.transaction() as connection:
            connection.execute("UPDATE collections SET name='Browser empty collection' WHERE id=?",
                               (empty_collection_id,))
        self.collection_id = self.database.create_collection("URLScan", "Browser fixture")
        if self.collection_id != 47 or self.database.collection_detail(self.collection_id)["name"] != "Collection-46":
            raise AssertionError("Browser fixture must keep Collection ID 47 independent from Collection-46")
        self.sample_id = self.database.save_capture(
            self.collection_id,
            original_url="https://browser.example.test/login?sample=one",
            normalized_url="https://browser.example.test/login",
            hostname="browser.example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "SAFE"), ("D", "INCLUDE")):
            self.repository.set_label(self.sample_id, stage, label)
        self.related_collection_id = self.database.create_collection("URLScan", "Related fixture")
        self.related_sample_id = self.database.save_capture(
            self.related_collection_id,
            original_url="https://browser.example.test/login?sample=two",
            normalized_url="https://browser.example.test/login",
            hostname="browser.example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html"},
        )
        self.database.record_error(self.collection_id, "https://failed.example.test/", {
            "error_stage": "CAPTURE", "error_code": "FIXTURE_ERROR",
            "error_message": "isolated browser fixture",
        })
        self.database.finish_collection(self.collection_id)
        self.database.finish_collection(self.related_collection_id)
        self.coordinator = CollectionCoordinator(
            self.database, self.root / "active.lock"
        )
        self.tasks = TaskService(
            self.coordinator, self.artifacts, PROJECT_ROOT,
            urlscan_data_root=self.root / "data",
        )
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler(
            self.repository, EmptyExporter(), self.coordinator, self.tasks,
            data_root=self.root / "data",
        ))
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tasks.shutdown()
        self.repository.close()
        self.urlscan_environment_patch.stop()
        self.temp.cleanup()

    def test_dashboard_review_errors_ml_and_discovery_type_controls(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this Python environment")
        executable = os.environ.get("VIPHISH_CHROMIUM_EXECUTABLE") or shutil.which("chromium")
        if not executable or not Path(executable).is_file():
            self.skipTest("Set VIPHISH_CHROMIUM_EXECUTABLE or install Chromium for browser E2E")

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=executable, args=["--no-sandbox"]
            )
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                console_errors = []
                http_failures = []
                summary_requests = []
                removed_dashboard_requests = []
                labeled_detail_requests = []
                page.on("pageerror", lambda error: console_errors.append(str(error)))
                page.on("console", lambda message: console_errors.append(message.text)
                        if message.type == "error" else None)
                page.on("response", lambda response: http_failures.append(
                    (response.status, response.url)
                ) if response.status >= 400 else None)
                page.on("request", lambda request: summary_requests.append(request.url)
                        if "/api/dashboard/summary" in request.url else None)
                page.on("request", lambda request: removed_dashboard_requests.append(request.url)
                        if any(path in request.url for path in ("/api/overview", "/api/dashboard/samples",
                                                                "/api/dashboard/sample?")) else None)
                page.on("request", lambda request: labeled_detail_requests.append(request.url)
                        if "/api/labeled-data/sample?" in request.url else None)

                page.goto(self.base + "/?page=overview", wait_until="domcontentloaded", timeout=20000)
                page.get_by_role("heading", name="Tổng quan dữ liệu ViPhish").wait_for()
                self.assertEqual(page.locator(".dashboard-collection-grid .dashboard-stat-card").count(), 3)
                self.assertEqual(page.locator(".dashboard-stage-grid .dashboard-stat-card").count(), 4)
                self.assertEqual(len(summary_requests), 1)
                self.assertEqual(removed_dashboard_requests, [])
                with page.expect_response(lambda response: "/api/dashboard/summary" in response.url):
                    page.locator("[data-dashboard-refresh]").click()
                self.assertEqual(len(summary_requests), 2)

                # The six-table UI does not have a separate errors page. Exercise
                # the supported collection error endpoint with this isolated DB.
                errors_response = page.evaluate("""async (collectionId) => {
                    const response = await fetch(`/api/collections/${collectionId}/errors`);
                    return {status: response.status, body: await response.json()};
                }""", self.collection_id)
                self.assertEqual(errors_response["status"], 200)
                self.assertEqual(errors_response["body"]["items"][0]["error_code"], "FIXTURE_ERROR")

                def navigate(page_name, content_selector):
                    page.locator(".top-nav-dropdown > summary").click()
                    page.locator(f'.nav-item[data-page="{page_name}"]').click()
                    page.locator(content_selector).wait_for()

                navigate("review", ".review-panel")
                page.locator("#review-run-picker > summary").click()
                page.locator(f'[data-review-run-option="{self.collection_id}"]').click()
                page.locator(".run-picker-current").get_by_text("Collection-46").wait_for()
                self.assertIn("Collection-46", page.locator(".run-picker-current").inner_text())
                page.locator(f'.review-card[data-review-card="{self.sample_id}"]').wait_for()
                self.assertIn("Phishing", page.locator(".review-tabs").inner_text())

                # Completion is user confirmed, ordered A -> B -> C, and the
                # picker badges reflect the persisted collection-level stage.
                page.locator('[data-review-stage="1"]').click()
                stage_button = page.locator('[data-review-completion-toggle][data-stage="VIETNAM"]')
                stage_button.wait_for()
                self.assertTrue(stage_button.is_disabled())
                self.assertIn("Stage A", page.locator(".review-completion-state").inner_text())
                page.locator('[data-review-stage="0"]').click()
                stage_button = page.locator('[data-review-completion-toggle][data-stage="QUALITY"]')
                stage_button.wait_for()
                self.assertFalse(stage_button.is_disabled())
                cqf_button = page.locator('[data-cqf-run]')
                cqf_button.wait_for()
                self.assertFalse(cqf_button.is_disabled())
                stage_button.click()
                page.locator('[data-review-completion-toggle][data-stage="QUALITY"][data-completed="true"]').wait_for()
                self.assertTrue(page.locator('[data-cqf-run]').is_disabled())
                self.assertIn("A ✓", page.locator(
                    f'[data-completion-run="{self.collection_id}"]').first.inner_text())
                self.assertIn("B —", page.locator(
                    f'[data-completion-run="{self.collection_id}"]').first.inner_text())

                # Undoing the persisted Stage A confirmation unlocks CQF again.
                page.locator('[data-review-completion-toggle][data-stage="QUALITY"]').click()
                page.locator('[data-review-completion-toggle][data-stage="QUALITY"][data-completed="false"]').wait_for()
                self.assertFalse(page.locator('[data-cqf-run]').is_disabled())
                page.locator('[data-review-completion-toggle][data-stage="QUALITY"]').click()
                page.locator('[data-review-completion-toggle][data-stage="QUALITY"][data-completed="true"]').wait_for()
                self.assertTrue(page.locator('[data-cqf-run]').is_disabled())

                page.locator('[data-review-stage="1"]').click()
                stage_button = page.locator('[data-review-completion-toggle][data-stage="VIETNAM"]')
                stage_button.wait_for()
                self.assertFalse(stage_button.is_disabled())
                stage_button.click()
                page.locator('[data-review-completion-toggle][data-stage="VIETNAM"][data-completed="true"]').wait_for()
                self.assertTrue(page.locator('[data-vrf-run]').is_disabled())
                self.assertIn("B ✓", page.locator(
                    f'[data-completion-run="{self.collection_id}"]').first.inner_text())

                page.locator('[data-review-stage="2"]').click()
                stage_button = page.locator('[data-review-completion-toggle][data-stage="PHISHING"]')
                stage_button.wait_for()
                self.assertFalse(stage_button.is_disabled())
                stage_button.click()
                page.locator('[data-review-completion-toggle][data-stage="PHISHING"][data-completed="true"]').wait_for()
                self.assertEqual(self.database.collection_detail(self.collection_id)["review_stage"], 3)
                self.assertIn("C ✓", page.locator(
                    f'[data-completion-run="{self.collection_id}"]').first.inner_text())

                # Seed enough isolated, fully labeled Samples to verify the
                # six-column desktop Grid without touching the live database.
                grid_sample_ids = [self.sample_id]
                for index in range(5):
                    sample_id = self.database.save_capture(
                        self.collection_id,
                        original_url=f"https://grid-{index}.example.test/path?long={'x' * 70}",
                        normalized_url=f"https://grid-{index}.example.test/path",
                        hostname=f"grid-{index}.example.test", registered_domain="example.test",
                        artifacts={"html_path": "page.html"},
                    )
                    for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                         ("C", "PHISHING" if index % 2 else "SAFE"),
                                         ("D", "INCLUDE")):
                        self.repository.set_label(sample_id, stage, label)
                    grid_sample_ids.append(sample_id)

                with self.database.transaction() as connection:
                    connection.execute("UPDATE samples SET screenshot_path=? WHERE id=?",
                                       ("stale/screenshot.png", self.sample_id))
                navigate("ml-training", ".ml-training-grid")
                cards = page.locator("[data-ml-training-card]")
                self.assertEqual(cards.count(), 6)
                ml_card = page.locator(
                    f'[data-ml-training-card][data-sample="{self.sample_id}"]'
                )
                ml_card.wait_for()
                self.assertEqual(ml_card.get_attribute("data-sample"), str(self.sample_id))
                self.assertEqual(page.locator(".ml-training-grid").evaluate(
                    "element => getComputedStyle(element).gridTemplateColumns.split(' ').length"), 6)
                self.assertIn(str(self.sample_id), page.locator("#content").inner_text())
                self.assertIn("Collection-46", page.locator("#content").inner_text())
                self.assertIn("INCLUDE", page.locator("#content").inner_text())
                first_card = page.locator(f'[data-ml-training-card][data-sample="{self.sample_id}"]')
                self.assertIn("https://browser.example.test/login?sample=one", first_card.inner_text())
                self.assertIn("browser.example.test", first_card.inner_text())
                self.assertIn("SAFE", first_card.inner_text())
                self.assertEqual(first_card.locator(".ml-training-label-safe").count(), 1)
                first_card.get_by_text("Không tải được screenshot").wait_for()
                self.assertIn("Chưa có screenshot", page.locator(
                    f'[data-ml-training-card][data-sample="{grid_sample_ids[1]}"]'
                ).inner_text())
                self.assertEqual(first_card.locator("button").all_text_contents(),
                                 ["Xem chi tiết", "Loại khỏi ML"])
                first_card.get_by_role("button", name="Xem chi tiết").click()
                page.locator("#d-body").get_by_text("Sample ID", exact=True).wait_for()
                self.assertEqual(parse_qs(urlsplit(labeled_detail_requests[-1]).query).get("sample_id"),
                                 [str(self.sample_id)])
                self.assertEqual(parse_qs(urlsplit(labeled_detail_requests[-1]).query).get("run_id"),
                                 [str(self.collection_id)])
                page.locator("#d-close").click()
                filters = page.locator("[data-ml-training-filters]")
                filters.locator('[name="phishing_label"]').select_option("PHISHING")
                filters.locator('button[type="submit"]').click()
                page.locator('.ml-training-grid[data-ml-training-total="2"]').wait_for()
                filters = page.locator("[data-ml-training-filters]")
                filters.locator('[name="phishing_label"]').select_option("ALL")
                filters.locator('[name="collection_id"]').select_option(str(self.collection_id))
                filters.locator('[name="provider"]').select_option("URLScan")
                filters.locator('[name="search"]').fill("Collection-46")
                filters.locator('button[type="submit"]').click()
                page.locator('.ml-training-grid[data-ml-training-total="6"]').wait_for()
                page.locator("[data-ml-training-reset]").click()
                page.locator('.ml-training-grid[data-ml-training-total="6"]').wait_for()
                page.set_viewport_size({"width": 400, "height": 850})
                self.assertEqual(page.locator(".ml-training-grid").evaluate(
                    "element => getComputedStyle(element).gridTemplateColumns.split(' ').length"), 1)
                page.set_viewport_size({"width": 1440, "height": 900})

                submitted_tasks = []

                def collection_task_route(route):
                    if route.request.method == "POST":
                        submitted_tasks.append(json.loads(route.request.post_data))
                        route.fulfill(status=202, content_type="application/json", body=json.dumps({
                            "id": "fixture-task", "task_id": "fixture-task",
                            "status": "DISCOVERING", "capture_workers": 8,
                        }))
                    else:
                        route.continue_()

                page.route("**/api/tasks**", collection_task_route)
                navigate("collection", "#launch")
                worker_input = page.locator('#launch [name="capture_workers"]')
                self.assertEqual(worker_input.input_value(), "4")
                self.assertEqual(worker_input.get_attribute("type"), "number")
                self.assertEqual(worker_input.get_attribute("min"), "4")
                self.assertEqual(worker_input.get_attribute("max"), "8")
                self.assertEqual(worker_input.get_attribute("step"), "1")
                self.assertEqual(worker_input.locator("xpath=../small").inner_text(),
                                 "Số Playwright Workers cho lần thu thập này (4–8).")
                for workers in (4, 5, 6, 7, 8):
                    worker_input.fill(str(workers))
                    self.assertTrue(worker_input.evaluate("element => element.validity.valid"), workers)
                worker_input.fill("3")
                self.assertTrue(worker_input.evaluate("element => element.validity.rangeUnderflow"))
                worker_input.fill("9")
                self.assertTrue(worker_input.evaluate("element => element.validity.rangeOverflow"))
                worker_input.fill("8")
                page.locator('#launch [type="submit"]').click()
                page.wait_for_function("""() => {
                    const toast = document.querySelector('#toast');
                    return toast?.classList.contains('show') && toast.textContent === 'Đã khởi chạy tác vụ';
                }""")
                self.assertEqual(len(submitted_tasks), 1)
                self.assertEqual(submitted_tasks[0]["capture_workers"], 8)
                worker_input = page.locator('#launch [name="capture_workers"]')
                worker_input.wait_for()
                self.assertEqual(worker_input.input_value(), "4")
                page.reload(wait_until="domcontentloaded")
                page.locator('#launch [name="capture_workers"]').wait_for()
                self.assertEqual(page.locator('#launch [name="capture_workers"]').input_value(), "4")

                navigate("collection", "#launch")
                page.locator("#collection-source").select_option("blacklist")
                self.assertTrue(page.locator("#blacklist-options").is_visible())
                page.locator('input[name="providers"][value="openphish"]').uncheck()
                mode = page.locator('#blacklist-options select[name="collection_mode"]')
                mode.select_option("recent")
                self.assertTrue(page.locator('[name="recent_days"]').is_visible())
                self.assertTrue(page.locator('input[name="providers"][value="phishing_database"]').is_disabled())
                self.assertEqual(page.locator(".nav-item[data-page]").count(), 4)
                self.assertEqual(page.locator('.nav-item[data-page="settings"]').count(), 0)
                expected_screenshot_path = f"/api/artifact/{self.sample_id}/screenshot"
                self.assertTrue(any(urlsplit(url).path == expected_screenshot_path
                                    for _, url in http_failures))
                self.assertEqual({urlsplit(url).path for _, url in http_failures},
                                 {expected_screenshot_path})
                self.assertTrue(all("status of 400" in error for error in console_errors))
            finally:
                browser.close()

    def test_dashboard_system_status_urlscan_modal_and_legacy_route(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this Python environment")
        executable = os.environ.get("VIPHISH_CHROMIUM_EXECUTABLE") or shutil.which("chromium")
        if not executable or not Path(executable).is_file():
            self.skipTest("Set VIPHISH_CHROMIUM_EXECUTABLE or install Chromium for browser E2E")

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=executable, args=["--no-sandbox"]
            )
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                page_errors = []
                console_errors = []
                page.on("pageerror", lambda error: page_errors.append(str(error)))
                page.on("console", lambda message: console_errors.append(message.text)
                        if message.type == "error" else None)
                page.goto(self.base + "/?page=settings", wait_until="domcontentloaded")
                page.get_by_role("heading", name="Tổng quan dữ liệu ViPhish").wait_for()
                self.assertIn("page=overview", page.url)
                self.assertEqual(page.locator(".nav-item[data-page]").count(), 4)
                self.assertEqual(page.locator('.nav-item[data-page="settings"]').count(), 0)
                self.assertEqual(page.locator(".dashboard-research-section").count(), 2)
                self.assertEqual(page.locator(".dashboard-stat-card").count(), 7)
                self.assertEqual(page.locator("#dashboard-system-status .badge").count(), 2)
                self.assertIn("Database: Sẵn sàng",
                              page.locator("#dashboard-system-status").inner_text())
                self.assertIn("URLScan API Key: Chưa nạp",
                              page.locator("#dashboard-system-status").inner_text())

                first_key = "first-isolated-dashboard-key"
                replacement_key = "replacement-isolated-dashboard-key"
                page.locator("[data-open-urlscan-key]").click()
                dialog = page.locator("#urlscan-key-dialog")
                self.assertTrue(dialog.is_visible())
                self.assertEqual(page.locator("#urlscan-key-input").get_attribute("type"), "password")
                self.assertEqual(page.locator("#urlscan-key-input").get_attribute("placeholder"),
                                 "Nhập URLScan API Key mới")
                page.locator("#urlscan-key-input").fill(first_key)
                page.locator("[data-urlscan-key-close]").click()
                self.assertEqual(page.locator("#urlscan-key-input").input_value(), "")
                self.assertIn("URLScan API Key: Chưa nạp",
                              page.locator("#dashboard-system-status").inner_text())

                page.locator("[data-open-urlscan-key]").click()
                page.locator("#urlscan-key-input").fill(first_key)
                with page.expect_response(lambda response:
                        response.url.endswith("/api/settings/urlscan") and
                        response.request.method == "POST") as response_info:
                    page.locator("#urlscan-key-form [type=submit]").click()
                first_response = response_info.value
                self.assertEqual(first_response.status, 200)
                self.assertNotIn(first_key, first_response.text())
                page.locator("#dashboard-system-status").get_by_text(
                    "URLScan API Key: Đã nạp"
                ).wait_for()
                self.assertEqual(page.locator("#urlscan-key-input").input_value(), "")

                page.locator("#urlscan-key-input").fill(replacement_key)
                with page.expect_response(lambda response:
                        response.url.endswith("/api/settings/urlscan") and
                        response.request.method == "POST") as response_info:
                    page.locator("#urlscan-key-form [type=submit]").click()
                replacement_response = response_info.value
                self.assertEqual(replacement_response.status, 200)
                self.assertNotIn(replacement_key, replacement_response.text())
                self.assertEqual(page.locator("#urlscan-key-input").input_value(), "")
                self.assertIn("URLScan API Key: Đã nạp",
                              page.locator("#dashboard-system-status").inner_text())

                def fail_only_test_key(route):
                    payload = json.loads(route.request.post_data or "{}")
                    if payload.get("api_key") == "failed-isolated-key":
                        route.fulfill(status=503, content_type="application/json",
                                      body='{"error":"isolated failure"}')
                    else:
                        route.continue_()

                page.route("**/api/settings/urlscan", fail_only_test_key)
                page.locator("#urlscan-key-input").fill("failed-isolated-key")
                page.locator("#urlscan-key-form [type=submit]").click()
                page.locator("#urlscan-key-feedback").get_by_text(
                    "Không thể lưu URLScan API Key: isolated failure"
                ).wait_for()
                self.assertEqual(page.locator("#urlscan-key-input").input_value(),
                                 "failed-isolated-key")
                self.assertIn("URLScan API Key: Đã nạp",
                              page.locator("#dashboard-system-status").inner_text())
                page.unroute("**/api/settings/urlscan", fail_only_test_key)

                page.once("dialog", lambda confirm: confirm.dismiss())
                page.locator("[data-urlscan-key-clear]").click()
                self.assertIn("URLScan API Key: Đã nạp",
                              page.locator("#dashboard-system-status").inner_text())
                page.once("dialog", lambda confirm: confirm.accept())
                with page.expect_response(lambda response:
                        response.url.endswith("/api/settings/urlscan") and
                        response.request.method == "POST") as response_info:
                    page.locator("[data-urlscan-key-clear]").click()
                clear_response = response_info.value
                self.assertEqual(clear_response.status, 200)
                self.assertNotIn(replacement_key, clear_response.text())
                page.locator("#dashboard-system-status").get_by_text(
                    "URLScan API Key: Chưa nạp"
                ).wait_for()
                self.assertEqual(page.locator("#urlscan-key-input").input_value(), "")
                self.assertNotIn(first_key, page.locator("body").inner_text())
                self.assertNotIn(replacement_key, page.locator("body").inner_text())
                self.assertNotIn(first_key, page.evaluate("JSON.stringify(localStorage)"))
                self.assertNotIn(first_key, page.evaluate("JSON.stringify(sessionStorage)"))

                page.locator("[data-urlscan-key-close]").click()
                with page.expect_response(lambda response:
                        "/api/dashboard/summary" in response.url):
                    page.locator("[data-dashboard-refresh]").click()
                self.assertIn("URLScan API Key: Chưa nạp",
                              page.locator("#dashboard-system-status").inner_text())

                page.set_viewport_size({"width": 390, "height": 844})
                self.assertTrue(page.locator("#dashboard-system-status").is_visible())
                self.assertLessEqual(page.locator("body").evaluate(
                    "element => element.scrollWidth"), 390)
                self.assertEqual(page_errors, [])
                self.assertTrue(all("503" in error for error in console_errors), console_errors)
            finally:
                browser.close()

    def test_collection_scoped_vrf_cqf_reruns_and_running_ui(self):
        if CDPBrowser is None:
            self.skipTest("websocket-client is not installed for the local Chromium CDP driver")
        executable = os.environ.get("VIPHISH_CHROMIUM_EXECUTABLE") or shutil.which("chromium")
        if not executable or not Path(executable).is_file():
            self.skipTest("Set VIPHISH_CHROMIUM_EXECUTABLE or install Chromium for browser E2E")

        profile = Path(self.temp.name) / "chromium-profile"
        profile.mkdir()
        import socket
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            debug_port = listener.getsockname()[1]
        process = subprocess.Popen(
            [executable, "--headless", "--no-sandbox", "--disable-dev-shm-usage",
             f"--remote-debugging-port={debug_port}", f"--user-data-dir={profile}",
             "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        browser = None
        vrf_release = threading.Event()
        cqf_release = threading.Event()
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    with urlopen(f"http://127.0.0.1:{debug_port}/json/version", timeout=0.3):
                        break
                except Exception:
                    time.sleep(0.05)
            else:
                self.fail("Chromium remote debugging endpoint did not start")

            browser = CDPBrowser(debug_port, self.base)
            browser.goto("/?page=review")
            browser.click("#review-run-picker > summary")
            browser.click(f'[data-review-run-option="{self.collection_id}"]')
            browser.wait(
                f'document.querySelector(".run-picker-current").textContent.includes("Collection-46")'
            )
            browser.click('[data-review-stage="1"]')
            browser.wait('!!document.querySelector("[data-vrf-run]")')

            vrf_entered = threading.Event()

            def delayed_vrf(*_args, **_kwargs):
                vrf_entered.set()
                if not vrf_release.wait(5):
                    raise TimeoutError("Browser test did not release VRF")
                return {"label": "NOT_VN_RELEVANT", "reason": "browser fixture"}

            def change_collection_while_busy(entered, button_text):
                self.assertTrue(entered.wait(4), "Automatic classifier did not start")
                browser.wait(
                    f'document.querySelector("{button_text}").disabled && '
                    f'document.querySelector("{button_text}").textContent.includes("'
                    f'{"Đang xử lý VRF" if "vrf" in button_text else "Đang chạy CQF"}")'
                )
                browser.click("#review-run-picker > summary")
                browser.click(f'[data-review-run-option="{self.related_collection_id}"]')
                browser.wait(
                    f'document.querySelector("[data-review-run-option=\\"{self.related_collection_id}\\"]")'
                    f'.classList.contains("selected")'
                )
                if "vrf" in button_text:
                    vrf_release.set()
                else:
                    cqf_release.set()

            try:
                with patch("backend.repositories.vrf.enabled_rule_ids", return_value=set()), \
                        patch("backend.repositories.vrf.classify", side_effect=delayed_vrf):
                    started = browser.post_click(
                        '[data-vrf-run]', "/api/review/vrf/run",
                        after_click=lambda: change_collection_while_busy(
                            vrf_entered, '[data-vrf-run]'
                        ),
                    )
                    self.assertEqual(started["collection_id"], str(self.collection_id))
                deadline = time.monotonic() + 4
                while self.repository.label(self.sample_id, "B")["label"] != "NOT_VN_RELEVANT" \
                        and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(self.repository.label(self.sample_id, "B")["label"], "NOT_VN_RELEVANT")
                self.assertIsNone(self.repository.label(self.sample_id, "C")["label"])
                self.assertIsNone(self.repository.label(self.sample_id, "D")["label"])

                browser.click("#review-run-picker > summary")
                browser.click(f'[data-review-run-option="{self.collection_id}"]')
                browser.wait('!!document.querySelector("[data-vrf-run]")')
                self.assertFalse(browser.evaluate('document.querySelector("[data-vrf-run]").disabled'))
                self.assertFalse(browser.evaluate('!!document.querySelector("[data-vrf-complete]")'))
                self.assertFalse(browser.evaluate('document.querySelector(".vrf-toolbar [role=status]")'))

                browser.click('[data-review-stage="0"]')
                browser.wait('!!document.querySelector("[data-cqf-run]")')
                cqf_entered = threading.Event()

                def delayed_cqf(*_args, **_kwargs):
                    cqf_entered.set()
                    if not cqf_release.wait(5):
                        raise TimeoutError("Browser test did not release CQF")
                    return {"label": "NO_QUALITY", "reason": "browser fixture"}

                try:
                    with patch("backend.repositories.cqf.enabled_rule_ids", return_value=set()), \
                            patch("backend.repositories.cqf.classify_dom", side_effect=delayed_cqf):
                        started = browser.post_click(
                            '[data-cqf-run]', "/api/review/cqf/run",
                            after_click=lambda: change_collection_while_busy(
                                cqf_entered, '[data-cqf-run]'
                            ),
                        )
                        self.assertEqual(started["collection_id"], str(self.collection_id))
                finally:
                    cqf_release.set()
                deadline = time.monotonic() + 4
                while self.repository.label(self.sample_id, "A")["label"] != "NO_QUALITY" \
                        and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(self.repository.label(self.sample_id, "A")["label"], "NO_QUALITY")

                browser.click("#review-run-picker > summary")
                browser.click(f'[data-review-run-option="{self.collection_id}"]')
                browser.wait(
                    'document.querySelector("[data-review-label-count=NO_QUALITY]")?.textContent === "1"'
                )
                self.assertFalse(browser.evaluate('document.querySelector("[data-cqf-run]").disabled'))
                self.assertFalse(browser.evaluate('!!document.querySelector("[data-cqf-complete]")'))
                self.assertFalse(browser.evaluate('document.querySelector(".cqf-toolbar [role=status]")'))
                browser.click('[data-review-all]')
                browser.wait('!!document.querySelector("[data-review-all].selected")')
                self.assertFalse(browser.evaluate('!!document.querySelector("[data-cqf-run]")'))
                self.assertEqual(browser.errors, [])
            finally:
                vrf_release.set()
                cqf_release.set()
        finally:
            if browser:
                try:
                    browser.call("Browser.close", timeout=3)
                except Exception:
                    pass
                browser.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    process.terminate()
                    process.wait(timeout=3)
                except PermissionError:
                    self.fail("Chromium did not stop after Browser.close")

    def test_review_collection_and_stage_selection_is_shared_ephemeral_and_race_safe(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this Python environment")
        executable = (os.environ.get("VIPHISH_CHROMIUM_EXECUTABLE")
                      or shutil.which("chromium") or "/snap/bin/chromium")
        if not executable or not Path(executable).is_file():
            self.skipTest("Install Chromium or set VIPHISH_CHROMIUM_EXECUTABLE for browser E2E")

        # The second Collection supplies stage-specific rows and counts for the
        # browser to verify; these writes stay inside the temporary fixture DB.
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "PHISHING")):
            self.repository.set_label(self.related_sample_id, stage, label)

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=executable,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                review_requests = []
                page.on("request", lambda request: review_requests.append(
                    parse_qs(urlsplit(request.url).query)
                ) if "/api/data-center/samples?" in request.url else None)
                page.add_init_script("""() => {
                    sessionStorage.setItem('viphish.review.stages', JSON.stringify([
                        {runId: '47', page: 9, scrollY: 800, labelFilter: 'SAFE'},
                        {runId: '48', page: 5, scrollY: 600, labelFilter: 'PHISHING'},
                        {runId: '47', page: 3, scrollY: 400, labelFilter: 'OTHER'}
                    ]));
                }""")

                # Legacy URL and session state must not override newest + Stage A.
                page.goto(
                    self.base + f"/?page=review&run_id={self.collection_id}&stage=2"
                    f"&scope=all&previous_run_id={self.collection_id}",
                    wait_until="domcontentloaded",
                )
                page.locator(".review-panel").wait_for()
                page.locator('[data-review-stage="0"][aria-selected="true"]').wait_for()
                page.locator(".run-picker-current").get_by_text("Collection-47", exact=True).wait_for()
                page.locator(f'.review-card[data-review-card="{self.related_sample_id}"]').wait_for()
                self.assertEqual(page.locator("#review-total").inner_text(), "1")
                self.assertEqual(review_requests[-1].get("run_id"), [str(self.related_collection_id)])
                self.assertEqual(review_requests[-1].get("review_stage"), ["0"])
                query = parse_qs(urlsplit(page.url).query)
                self.assertEqual(query, {"page": ["review"]})
                self.assertIsNone(page.evaluate("sessionStorage.getItem('viphish.review.stages')"))
                self.assertEqual(page.evaluate("Object.keys(localStorage).filter(k => /review.*(run|stage|collection)/i.test(k))"), [])

                def choose_collection(collection_id):
                    picker = page.locator("#review-run-picker")
                    if not picker.evaluate("element => element.open"):
                        page.locator("#review-run-picker > summary").click()
                    page.locator(f'[data-review-run-option="{collection_id}"]').click()

                def assert_pair(collection_id, stage, sample_id, name, check_request=True):
                    page.locator(f'[data-review-stage="{stage}"][aria-selected="true"]').wait_for()
                    page.locator(".run-picker-current").get_by_text(name, exact=True).wait_for()
                    page.locator(f'.review-card[data-review-card="{sample_id}"]').wait_for()
                    if stage < 3:
                        self.assertEqual(page.locator("#review-total").inner_text(), "1")
                    else:
                        self.assertEqual(page.locator(".review-summary").count(), 1)
                        self.assertEqual(page.locator("[data-review-label-count]").count(), 4)
                        self.assertEqual(int(page.locator("#review-total").inner_text()), 1)
                        expected_group = self.repository.label(sample_id, "D")["label"] or "UNLABELED"
                        for label in ("INCLUDE", "EXCLUDE", "PENDING", "UNLABELED"):
                            self.assertEqual(
                                int(page.locator(
                                    f'[data-review-label-count="{label}"]'
                                ).inner_text()), int(label == expected_group),
                            )
                        self.assertEqual(page.locator(".review-filter").count(), 1)
                    if check_request:
                        self.assertTrue(any(
                            request.get("run_id") == [str(collection_id)]
                            and request.get("review_stage") == (["ML"] if stage == 3 else [str(stage)])
                            for request in review_requests
                        ), f"No sample request for Collection {collection_id}, Stage {stage}")

                # Collection changes preserve stage; Stage changes preserve Collection.
                choose_collection(self.collection_id)
                assert_pair(self.collection_id, 0, self.sample_id, "Collection-46")
                page.locator('[data-review-stage="1"]').click()
                assert_pair(self.collection_id, 1, self.sample_id, "Collection-46")
                page.locator('[data-review-stage="2"]').click()
                assert_pair(self.collection_id, 2, self.sample_id, "Collection-46")
                with page.expect_response(lambda response:
                                          urlsplit(response.url).path == "/api/review/labels"
                                          and response.request.method == "POST"):
                    page.locator(
                        f'[data-review-label-type="phishing"]'
                        f'[data-review-sample-id="{self.sample_id}"]'
                        f'[data-review-run-id="{self.collection_id}"]'
                        f'[data-review-label="SAFE"]'
                    ).click()
                self.assertIsNone(self.repository.label(self.sample_id, "C")["label"])
                self.assertEqual(self.repository.label(self.related_sample_id, "C")["label"],
                                 "PHISHING")
                with page.expect_response(lambda response:
                                          urlsplit(response.url).path == "/api/review/labels"
                                          and response.request.method == "POST"):
                    page.locator(
                        f'[data-review-label-type="phishing"]'
                        f'[data-review-sample-id="{self.sample_id}"]'
                        f'[data-review-run-id="{self.collection_id}"]'
                        f'[data-review-label="PHISHING"]'
                    ).click()
                self.assertEqual(self.repository.label(self.sample_id, "C")["label"], "PHISHING")
                self.assertEqual(self.database.collection_detail(self.collection_id)["review_stage"], 0)
                choose_collection(self.related_collection_id)
                assert_pair(self.related_collection_id, 2, self.related_sample_id, "Collection-47")
                page.locator('[data-review-stage="0"]').click()
                assert_pair(self.related_collection_id, 0, self.related_sample_id, "Collection-47")
                page.locator('[data-review-stage="3"]').click()
                assert_pair(self.related_collection_id, 3, self.related_sample_id, "Collection-47")
                self.assertEqual(page.locator('[data-review-all]').count(), 1)
                self.assertEqual(page.locator('[data-review-all]').get_attribute(
                    "aria-pressed"), "false")
                self.assertEqual(page.locator('[data-review-run-option="ALL"]').count(), 0)
                choose_collection(self.collection_id)
                assert_pair(self.collection_id, 3, self.sample_id, "Collection-46")
                choose_collection(self.related_collection_id)
                page.locator('[data-review-stage="0"]').click()
                assert_pair(self.related_collection_id, 0, self.related_sample_id, "Collection-47")

                # SPA navigation away and back retains the in-memory pair.
                page.locator(".top-nav-dropdown > summary").click()
                page.locator('.nav-item[data-page="ml-training"]').click()
                page.locator(".ml-training-page").wait_for()
                page.locator(".top-nav-dropdown > summary").click()
                page.locator('.nav-item[data-page="review"]').click()
                page.locator(".review-panel").wait_for()
                assert_pair(self.related_collection_id, 0, self.related_sample_id,
                            "Collection-47", check_request=False)
                self.assertEqual(parse_qs(urlsplit(page.url).query), {"page": ["review"]})

                # Reload and an isolated backend HTTP restart both reset to newest + A.
                page.reload(wait_until="domcontentloaded")
                page.locator(".review-panel").wait_for()
                assert_pair(self.related_collection_id, 0, self.related_sample_id, "Collection-47")
                port = self.server.server_port
                self.server.shutdown()
                self.server.server_close()
                self.thread.join(timeout=2)
                self.server = ThreadingHTTPServer(("127.0.0.1", port), handler(
                    self.repository, EmptyExporter(), self.coordinator, self.tasks
                ))
                self.server.daemon_threads = True
                self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
                self.thread.start()
                page.reload(wait_until="domcontentloaded")
                page.locator(".review-panel").wait_for()
                assert_pair(self.related_collection_id, 0, self.related_sample_id, "Collection-47")

                # Delay an old Stage A response for Collection 47, then render a
                # newer Stage B response. Releasing the old response must not win.
                entered = threading.Event()
                release = threading.Event()
                original_view_sample_rows = self.repository.view_sample_rows
                delayed_once = {"value": False}

                def delayed_view_sample_rows(q, **kwargs):
                    if (str(q.get("run_id")) == str(self.collection_id)
                            and str(q.get("review_stage")) == "0"
                            and not delayed_once["value"]):
                        delayed_once["value"] = True
                        entered.set()
                        release.wait(timeout=8)
                    return original_view_sample_rows(q, **kwargs)

                self.repository.view_sample_rows = delayed_view_sample_rows
                try:
                    choose_collection(self.collection_id)
                    self.assertTrue(entered.wait(timeout=5), "Stage A sample request did not reach the delayed fixture")
                    page.locator('[data-review-stage="1"]').click()
                    page.locator(f'.review-card[data-review-card="{self.sample_id}"]').wait_for()
                    page.locator('[data-review-stage="1"][aria-selected="true"]').wait_for()
                    release.set()
                    page.wait_for_timeout(250)
                    assert_pair(self.collection_id, 1, self.sample_id, "Collection-46",
                                check_request=False)
                finally:
                    release.set()
                    self.repository.view_sample_rows = original_view_sample_rows

                # Stage D uses the same collection and stage pair. A delayed
                # ML request from an old Collection must not replace the new one.
                page.reload(wait_until="domcontentloaded")
                page.locator(".review-panel").wait_for()
                entered_d = threading.Event()
                release_d = threading.Event()
                original_view_stage_d_rows = self.repository.view_data_center_stage_d_rows
                delayed_d_once = {"value": False}

                def delayed_stage_d_rows(q, **kwargs):
                    if (str(q.get("run_id", q.get("collection_id"))) == str(self.collection_id)
                            and not delayed_d_once["value"]):
                        delayed_d_once["value"] = True
                        entered_d.set()
                        release_d.wait(timeout=8)
                    return original_view_stage_d_rows(q, **kwargs)

                self.repository.view_data_center_stage_d_rows = delayed_stage_d_rows
                try:
                    choose_collection(self.collection_id)
                    page.locator('[data-review-stage="3"]').click()
                    self.assertTrue(entered_d.wait(timeout=5),
                                    "Stage D sample request did not reach the delayed fixture")
                    choose_collection(self.related_collection_id)
                    page.locator(
                        f'.review-stage-d-card[data-review-card="{self.related_sample_id}"]'
                    ).wait_for()
                    page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()
                    release_d.set()
                    page.wait_for_timeout(250)
                    assert_pair(self.related_collection_id, 3, self.related_sample_id,
                                "Collection-47", check_request=False)
                finally:
                    release_d.set()
                    self.repository.view_data_center_stage_d_rows = original_view_stage_d_rows

                # Selection never appears in URL or browser storage.
                query = parse_qs(urlsplit(page.url).query)
                self.assertEqual(query, {"page": ["review"]})
                self.assertIsNone(page.evaluate("sessionStorage.getItem('viphish.review.stages')"))
                self.assertEqual(page.evaluate("Object.keys(localStorage).filter(k => /review.*(run|stage|collection)/i.test(k))"), [])
            finally:
                browser.close()

    def test_stage_d_review_collection_eligibility_and_ml_sync(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this Python environment")
        executable = (os.environ.get("VIPHISH_CHROMIUM_EXECUTABLE")
                      or shutil.which("chromium") or "/snap/bin/chromium")
        if not executable or not Path(executable).is_file():
            self.skipTest("Install Chromium or set VIPHISH_CHROMIUM_EXECUTABLE for browser E2E")

        with self.database.transaction() as connection:
            connection.execute("UPDATE collections SET name=?,review_stage=0 WHERE id=?",
                               ("Browser fixture name", self.collection_id))
        pending_id = self.database.save_capture(
            self.collection_id,
            original_url="https://browser.example.test/stage-d-no-record",
            normalized_url="https://browser.example.test/stage-d-no-record",
            hostname="browser.example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"), ("C", "PHISHING")):
            self.repository.set_label(pending_id, stage, label)

        explicit_pending_id = self.database.save_capture(
            self.collection_id,
            original_url="https://browser.example.test/stage-d-pending",
            normalized_url="https://browser.example.test/stage-d-pending",
            hostname="browser.example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "SAFE"), ("D", "PENDING")):
            self.repository.set_label(explicit_pending_id, stage, label)

        excluded_id = self.database.save_capture(
            self.collection_id,
            original_url="https://browser.example.test/stage-d-exclude",
            normalized_url="https://browser.example.test/stage-d-exclude",
            hostname="browser.example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "PHISHING"), ("D", "EXCLUDE")):
            self.repository.set_label(excluded_id, stage, label)

        ineligible_ids = {}
        for label in ("GAMBLING", "OTHER"):
            sample_id = self.database.save_capture(
                self.collection_id,
                original_url=f"https://browser.example.test/stage-d-{label.lower()}",
                normalized_url=f"https://browser.example.test/stage-d-{label.lower()}",
                hostname="browser.example.test", registered_domain="example.test",
                artifacts={"html_path": "page.html"},
            )
            for stage, value in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                 ("C", label), ("D", "PENDING")):
                self.repository.set_label(sample_id, stage, value)
            ineligible_ids[label] = sample_id

        unlabeled_c_id = self.database.save_capture(
            self.collection_id,
            original_url="https://browser.example.test/stage-d-unlabeled-c",
            normalized_url="https://browser.example.test/stage-d-unlabeled-c",
            hostname="browser.example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT")):
            self.repository.set_label(unlabeled_c_id, stage, label)
        null_label_id = self.database.save_capture(
            self.collection_id,
            original_url="https://browser.example.test/stage-d-null-label",
            normalized_url="https://browser.example.test/stage-d-null-label",
            hostname="browser.example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html"},
        )
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"), ("C", "SAFE")):
            self.repository.set_label(null_label_id, stage, label)
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO sample_labels(sample_id,stage,label,comment,updated_at) "
                "VALUES(?,'D',NULL,'null label fixture','2026-12-13T00:00:00Z')",
                (null_label_id,),
            )
        incomplete_id = self.database.save_capture(
            self.collection_id,
            original_url="https://browser.example.test/stage-d-incomplete",
            normalized_url="https://browser.example.test/stage-d-incomplete",
            hostname="browser.example.test", registered_domain="example.test",
            artifacts={"html_path": "page.html"},
        )
        self.repository.set_label(incomplete_id, "A", "QUALITY")
        with self.database.transaction() as connection:
            connection.execute("UPDATE collections SET review_stage=0 WHERE id=?",
                               (self.collection_id,))
        self.assertEqual(self.database.collection_detail(self.collection_id)["review_stage"], 0)
        self.assertIsNone(self.repository.label(pending_id, "D")["label"])

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=executable,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                page_errors = []
                http_failures = []
                page.on("pageerror", lambda error: page_errors.append(str(error)))
                page.on("console", lambda message: page_errors.append(message.text)
                        if message.type == "error" else None)
                page.on("response", lambda response: http_failures.append(
                    (response.status, response.url)
                ) if response.status >= 400 else None)

                page.goto(self.base + "/?page=review", wait_until="domcontentloaded")
                page.locator(".review-panel").wait_for()
                self.assertEqual(page.locator(".nav-item[data-page]").count(), 4)
                self.assertEqual(page.locator('.nav-item[data-page="labeled"]').count(), 0)
                page.locator('[data-review-stage="3"]').click()
                page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()
                self.assertEqual(page.locator("[data-review-all]").count(), 1)
                self.assertEqual(page.locator("[data-review-all]").get_attribute(
                    "aria-pressed"), "false")
                self.assertEqual(page.locator('[data-review-run-option="ALL"]').count(), 0)
                self.assertEqual(page.locator(".review-summary").count(), 1)
                self.assertEqual(page.locator(".review-filter").count(), 1)
                self.assertEqual(page.locator('input[type="search"]').count(), 0)

                def assert_stage_d_counts(*, total, include, exclude, pending, unlabeled):
                    expected = {
                        "INCLUDE": include, "EXCLUDE": exclude,
                        "PENDING": pending, "UNLABELED": unlabeled,
                    }
                    page.wait_for_function("""expected => {
                        const count = key => Number(document.querySelector(
                            `[data-review-label-count="${key}"]`
                        )?.textContent);
                        return Number(document.querySelector('#review-total')?.textContent) === expected.total
                            && Object.entries(expected).filter(([key]) => key !== 'total')
                                .every(([key, value]) => count(key) === value);
                    }""", arg={"total": total, **expected}, timeout=5000)
                    self.assertEqual(int(page.locator("#review-total").inner_text()), total)
                    actual = {
                        key: int(page.locator(f'[data-review-label-count="{key}"]').inner_text())
                        for key in expected
                    }
                    self.assertEqual(actual, expected)
                    self.assertEqual(sum(actual.values()), total)

                def choose_collection(collection_id):
                    page.locator("#review-run-picker > summary").click()
                    page.locator(f'[data-review-run-option="{collection_id}"]').click()
                    page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()

                choose_collection(self.collection_id)
                assert_stage_d_counts(total=5, include=1, exclude=1, pending=1, unlabeled=2)
                no_record = page.locator(
                    f'.review-stage-d-card[data-review-card="{pending_id}"]'
                )
                no_record.wait_for()
                self.assertIn("stage-d-no-record", no_record.inner_text())
                self.assertIn("browser.example.test", no_record.inner_text())
                self.assertIn("Browser fixture name", no_record.inner_text())
                self.assertIn("PHISHING", no_record.inner_text())
                self.assertIn("Chưa có bản ghi Stage D", no_record.inner_text())
                self.assertEqual(no_record.locator('[aria-pressed="true"]').count(), 0)
                self.assertIsNone(self.repository.label(pending_id, "D")["label"])

                explicit_pending = page.locator(
                    f'.review-stage-d-card[data-review-card="{explicit_pending_id}"]'
                )
                explicit_pending.wait_for()
                self.assertIn("PENDING · Đã gán nhãn", explicit_pending.inner_text())
                self.assertEqual(explicit_pending.locator(
                    '[data-review-stage-d-label="PENDING"][aria-pressed="true"]'
                ).count(), 1)
                self.assertEqual(page.locator(
                    f'.review-stage-d-card[data-review-card="{self.sample_id}"]'
                    ' [data-review-stage-d-label="INCLUDE"][aria-pressed="true"]'
                ).count(), 1)
                self.assertIsNone(self.repository.label(null_label_id, "D")["label"])
                for sample_id in (*ineligible_ids.values(), unlabeled_c_id, incomplete_id):
                    self.assertEqual(page.locator(
                        f'.review-stage-d-card[data-review-card="{sample_id}"]'
                    ).count(), 0)

                with page.expect_response(lambda response:
                                          urlsplit(response.url).path == "/api/labeled-data/ml-review"
                                          and response.request.method == "POST"):
                    no_record.locator('[data-review-stage-d-label="INCLUDE"]').click()
                page.locator(
                    f'.review-stage-d-card[data-review-card="{pending_id}"] '
                    '[data-review-stage-d-label="INCLUDE"][aria-pressed="true"]'
                ).wait_for()
                self.assertEqual(self.repository.label(pending_id, "D")["label"], "INCLUDE")
                assert_stage_d_counts(total=5, include=2, exclude=1, pending=1, unlabeled=1)

                page.locator(".top-nav-dropdown > summary").click()
                page.locator('.nav-item[data-page="ml-training"]').click()
                page.locator(".ml-training-page").wait_for()
                sample_card = page.locator(
                    f'[data-ml-training-card][data-sample="{pending_id}"]'
                )
                sample_card.wait_for()
                self.assertIn("Browser fixture name", sample_card.inner_text())
                self.assertEqual(sample_card.locator(".ml-training-label-phishing").count(), 1)
                self.assertEqual(page.locator(".ml-training-grid").evaluate(
                    "node => getComputedStyle(node).gridTemplateColumns.split(' ').length"
                ), 6)
                sample_card.locator('[data-sample-detail]').click()
                page.locator("#d-body").get_by_text(
                    "stage-d-no-record", exact=False
                ).first.wait_for()
                page.locator("#d-close").click()

                sample_card.locator("[data-ml-training-remove]").click()
                page.locator("[data-ml-training-confirm-action]").click()
                sample_card.wait_for(state="detached")
                self.assertEqual(self.repository.label(pending_id, "D")["label"], "PENDING")
                self.assertEqual(self.database.collection_detail(self.collection_id)["review_stage"], 0)
                for stage, expected in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                        ("C", "PHISHING")):
                    self.assertEqual(self.repository.label(pending_id, stage)["label"], expected)
                self.assertIsNotNone(self.database.sample(pending_id))
                self.assertTrue((self.artifacts / "page.html").is_file())

                page.locator(".top-nav-dropdown > summary").click()
                page.locator('.nav-item[data-page="review"]').click()
                page.locator(
                    f'.review-stage-d-card[data-review-card="{pending_id}"] '
                    '[data-review-stage-d-label="PENDING"][aria-pressed="true"]'
                ).wait_for()
                assert_stage_d_counts(total=5, include=1, exclude=1, pending=2, unlabeled=1)
                no_record = page.locator(
                    f'.review-stage-d-card[data-review-card="{pending_id}"]'
                )
                no_record.locator('[data-review-stage-d-label="EXCLUDE"]').click()
                page.locator(
                    f'.review-stage-d-card[data-review-card="{pending_id}"] '
                    '[data-review-stage-d-label="EXCLUDE"][aria-pressed="true"]'
                ).wait_for()
                self.assertEqual(self.repository.label(pending_id, "D")["label"], "EXCLUDE")
                assert_stage_d_counts(total=5, include=1, exclude=2, pending=1, unlabeled=1)
                no_record.locator('[data-review-stage-d-label="PENDING"]').click()
                page.locator(
                    f'.review-stage-d-card[data-review-card="{pending_id}"] '
                    '[data-review-stage-d-label="PENDING"][aria-pressed="true"]'
                ).wait_for()
                self.assertEqual(self.repository.label(pending_id, "D")["label"], "PENDING")
                assert_stage_d_counts(total=5, include=1, exclude=1, pending=2, unlabeled=1)

                def reject_stage_d_write(route):
                    route.fulfill(status=503, content_type="application/json",
                                  body='{"error":"fixture rejection"}')

                page.route("**/api/labeled-data/ml-review", reject_stage_d_write)
                base_card = page.locator(
                    f'.review-stage-d-card[data-review-card="{self.sample_id}"]'
                )
                base_card.locator('[data-review-stage-d-label="EXCLUDE"]').click()
                page.locator("#toast.show").wait_for()
                self.assertEqual(self.repository.label(self.sample_id, "D")["label"], "INCLUDE")
                assert_stage_d_counts(total=5, include=1, exclude=1, pending=2, unlabeled=1)
                page.unroute("**/api/labeled-data/ml-review", reject_stage_d_write)

                base_card.locator('[data-review-stage-d-label="EXCLUDE"]').click()
                page.locator(
                    f'.review-stage-d-card[data-review-card="{self.sample_id}"] '
                    '[data-review-stage-d-label="EXCLUDE"][aria-pressed="true"]'
                ).wait_for()
                assert_stage_d_counts(total=5, include=0, exclude=2, pending=2, unlabeled=1)
                base_card.locator('[data-review-stage-d-label="PENDING"]').click()
                page.locator(
                    f'.review-stage-d-card[data-review-card="{self.sample_id}"] '
                    '[data-review-stage-d-label="PENDING"][aria-pressed="true"]'
                ).wait_for()
                assert_stage_d_counts(total=5, include=0, exclude=1, pending=3, unlabeled=1)
                base_card.locator('[data-review-stage-d-label="INCLUDE"]').click()
                page.locator(
                    f'.review-stage-d-card[data-review-card="{self.sample_id}"] '
                    '[data-review-stage-d-label="INCLUDE"][aria-pressed="true"]'
                ).wait_for()
                assert_stage_d_counts(total=5, include=1, exclude=1, pending=2, unlabeled=1)

                # Reassigning the same label keeps every aggregate unchanged.
                no_record.locator('[data-review-stage-d-label="PENDING"]').click()
                page.locator(
                    f'.review-stage-d-card[data-review-card="{pending_id}"] '
                    '[data-review-stage-d-label="PENDING"][aria-pressed="true"]'
                ).wait_for()
                assert_stage_d_counts(total=5, include=1, exclude=1, pending=2, unlabeled=1)

                # A Collection with captures but no A/B/C-eligible Samples is valid in Stage D.
                choose_collection(self.related_collection_id)
                page.get_by_text("Collection này không có Sample đủ điều kiện Stage D.").wait_for()
                assert_stage_d_counts(total=0, include=0, exclude=0, pending=0, unlabeled=0)
                self.assertEqual(page.locator("[data-review-stage-d-label]").count(), 0)
                choose_collection(self.collection_id)
                page.locator(
                    f'.review-stage-d-card[data-review-card="{pending_id}"]'
                ).wait_for()

                page.reload(wait_until="domcontentloaded")
                page.locator(".review-panel").wait_for()
                page.locator('[data-review-stage="0"][aria-selected="true"]').wait_for()
                page.locator(".run-picker-current").get_by_text("Collection-47", exact=True).wait_for()
                self.assertEqual(page.locator(
                    f'.review-stage-d-card[data-review-card="{pending_id}"]'
                ).count(), 0)
                self.assertEqual(self.repository.label(pending_id, "D")["label"], "PENDING")
                self.assertEqual([error for error in page_errors
                                  if "503 (Service Unavailable)" not in error], [])
                self.assertEqual([failure for failure in http_failures
                                  if failure[0] != 503], [])
                self.assertTrue(any(status == 503 and "/api/labeled-data/ml-review" in url
                                    for status, url in http_failures))
            finally:
                browser.close()

    def test_stage_d_shared_all_button_pagination_and_ml_sync(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this Python environment")
        executable = (os.environ.get("VIPHISH_CHROMIUM_EXECUTABLE")
                      or shutil.which("chromium") or "/snap/bin/chromium")
        if not executable or not Path(executable).is_file():
            self.skipTest("Install Chromium or set VIPHISH_CHROMIUM_EXECUTABLE for browser E2E")

        with self.database.transaction() as connection:
            connection.execute("INSERT INTO collection_types(name) VALUES('F0')")
        f0_collection_id = self.database.create_collection(
            "F0", "F0 browser fixture", allow_initial_f0_import=True,
        )
        f0_sample_ids = []
        decisions = (None, "EXCLUDE", "PENDING", "INCLUDE")
        for index in range(21):
            sample_id = self.database.save_capture(
                f0_collection_id,
                original_url=f"https://f0-browser.example.test/sample-{index:02d}",
                normalized_url=f"https://f0-browser.example.test/sample-{index:02d}",
                hostname="f0-browser.example.test", registered_domain="example.test",
                artifacts={"html_path": "page.html"},
            )
            for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                 ("C", "PHISHING" if index % 2 else "SAFE")):
                self.repository.set_label(sample_id, stage, label)
            decision = decisions[index % len(decisions)]
            if decision:
                self.repository.set_label(sample_id, "D", decision)
            f0_sample_ids.append(sample_id)
        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "PHISHING")):
            self.repository.set_label(self.related_sample_id, stage, label)

        counts_before_all = self.repository.stats()
        all_ids = sorted([self.sample_id, self.related_sample_id, *f0_sample_ids])

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=executable,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                page_errors = []
                http_failures = []
                detail_requests = []
                page.on("pageerror", lambda error: page_errors.append(str(error)))
                page.on("console", lambda message: page_errors.append(message.text)
                        if message.type == "error" else None)
                page.on("response", lambda response: http_failures.append(
                    (response.status, response.url)
                ) if response.status >= 400 else None)
                page.on("request", lambda request: detail_requests.append(request.url)
                        if "/api/data-center/sample/captures/" in request.url else None)

                page.goto(self.base + "/?page=review", wait_until="domcontentloaded")
                page.locator(".review-panel").wait_for()
                page.locator('[data-review-stage="0"][aria-selected="true"]').wait_for()
                page.locator(".run-picker-current").get_by_text("F0", exact=True).wait_for()
                self.assertEqual(page.locator('[data-review-run-option="ALL"]').count(), 0)
                self.assertEqual(page.locator("[data-review-all]").count(), 1)
                self.assertEqual(page.locator("[data-review-all]").get_attribute(
                    "aria-pressed"), "false")

                def choose_collection(collection_id):
                    picker = page.locator("#review-run-picker")
                    if not picker.evaluate("element => element.open"):
                        page.locator("#review-run-picker > summary").click()
                    page.locator(f'[data-review-run-option="{collection_id}"]').click()

                def assert_counts(*, total, include, exclude, pending, unlabeled):
                    expected = {
                        "total": total, "INCLUDE": include, "EXCLUDE": exclude,
                        "PENDING": pending, "UNLABELED": unlabeled,
                    }
                    page.wait_for_function("""expected => {
                        const count = key => Number(document.querySelector(
                            `[data-review-label-count="${key}"]`
                        )?.textContent);
                        return Number(document.querySelector('#review-total')?.textContent) === expected.total
                            && Object.entries(expected).filter(([key]) => key !== 'total')
                                .every(([key, value]) => count(key) === value);
                    }""", arg=expected)
                    actual = {
                        key: int(page.locator(f'[data-review-label-count="{key}"]').inner_text())
                        for key in ("INCLUDE", "EXCLUDE", "PENDING", "UNLABELED")
                    }
                    self.assertEqual(sum(actual.values()), total)

                # The existing All control spans A/B/C/D and keeps its scope on stage changes.
                page.locator("[data-review-all]").click()
                page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                page.wait_for_function("document.querySelector('#review-total')?.textContent === '23'")
                for stage in (1, 2):
                    page.locator(f'[data-review-stage="{stage}"]').click()
                    page.locator(f'[data-review-stage="{stage}"][aria-selected="true"]').wait_for()
                    page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                    page.wait_for_function("document.querySelector('#review-total')?.textContent === '23'")
                page.locator('[data-review-stage="3"]').click()
                page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()
                page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                self.assertEqual(page.locator('[data-review-run-option="ALL"]').count(), 0)
                assert_counts(total=23, include=6, exclude=5, pending=5, unlabeled=7)

                # A Collection selection turns off the shared All scope without changing Stage D.
                choose_collection(self.collection_id)
                page.locator(".run-picker-current").get_by_text("Collection-46", exact=True).wait_for()
                page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()
                page.locator('[data-review-all][aria-pressed="false"]').wait_for()
                assert_counts(total=1, include=1, exclude=0, pending=0, unlabeled=0)
                self.assertEqual(page.locator('[data-review-run-option="ALL"]').count(), 0)

                # The same All button restores the global Stage D scope.
                page.locator("[data-review-all]").click()
                page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                assert_counts(total=23, include=6, exclude=5, pending=5, unlabeled=7)
                self.assertEqual(page.locator(".review-stage-d-card[data-review-card]").count(), 20)
                page_ids = page.locator(
                    ".review-stage-d-card[data-review-card]"
                ).evaluate_all("nodes => nodes.map(node => Number(node.dataset.reviewCard))")
                self.assertEqual(page_ids, all_ids[:20])
                f0_card = page.locator(
                    f'.review-stage-d-card[data-review-card="{f0_sample_ids[0]}"]'
                )
                self.assertIn("F0", f0_card.inner_text())
                self.assertIn("SAFE", f0_card.inner_text())

                # Sample details from ALL resolve by the real Sample ID and use global scope.
                f0_card.locator("[data-review-sample]").click()
                page.locator("#d-body").get_by_text("F0", exact=True).wait_for()
                self.assertTrue(any("scope=all" in request for request in detail_requests))
                page.locator("#d-close").click()

                page.locator('[data-review-page="next"]').click()
                page.wait_for_function("""expected => [...document.querySelectorAll(
                    '.review-stage-d-card[data-review-card]'
                )].map(node => Number(node.dataset.reviewCard)).join(',') === expected.join(',')""",
                    arg=all_ids[20:])
                page_ids_second = page.locator(
                    ".review-stage-d-card[data-review-card]"
                ).evaluate_all("nodes => nodes.map(node => Number(node.dataset.reviewCard))")
                self.assertEqual(page_ids_second, all_ids[20:])
                assert_counts(total=23, include=6, exclude=5, pending=5, unlabeled=7)
                page.locator('[data-review-page="prev"]').click()
                page.wait_for_function("""expected => [...document.querySelectorAll(
                    '.review-stage-d-card[data-review-card]'
                )].map(node => Number(node.dataset.reviewCard)).join(',') === expected.join(',')""",
                    arg=all_ids[:20])

                # An unlabeled Sample from another Collection can be labeled in ALL.
                all_card = page.locator(
                    f'.review-stage-d-card[data-review-card="{self.related_sample_id}"]'
                )
                all_card.locator('[data-review-stage-d-label="INCLUDE"]').click()
                page.locator(
                    f'.review-stage-d-card[data-review-card="{self.related_sample_id}"] '
                    '[data-review-stage-d-label="INCLUDE"][aria-pressed="true"]'
                ).wait_for()
                self.assertEqual(self.repository.label(self.related_sample_id, "D")["label"],
                                 "INCLUDE")
                assert_counts(total=23, include=7, exclude=5, pending=5, unlabeled=6)

                # The real Collection and the ML page observe that same label.
                choose_collection(self.related_collection_id)
                page.locator(
                    f'.review-stage-d-card[data-review-card="{self.related_sample_id}"] '
                    '[data-review-stage-d-label="INCLUDE"][aria-pressed="true"]'
                ).wait_for()
                assert_counts(total=1, include=1, exclude=0, pending=0, unlabeled=0)
                page.locator(".top-nav-dropdown > summary").click()
                page.locator('.nav-item[data-page="ml-training"]').click()
                page.locator(".ml-training-page").wait_for()
                ml_card = page.locator(
                    f'[data-ml-training-card][data-sample="{self.related_sample_id}"]'
                )
                ml_card.wait_for()
                ml_card.locator("[data-ml-training-remove]").click()
                page.locator("[data-ml-training-confirm-action]").click()
                ml_card.wait_for(state="detached")
                self.assertEqual(self.repository.label(self.related_sample_id, "D")["label"],
                                 "PENDING")
                page.locator(".top-nav-dropdown > summary").click()
                page.locator('.nav-item[data-page="review"]').click()
                page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()
                page.locator(
                    f'.review-stage-d-card[data-review-card="{self.related_sample_id}"] '
                    '[data-review-stage-d-label="PENDING"][aria-pressed="true"]'
                ).wait_for()
                assert_counts(total=1, include=0, exclude=0, pending=1, unlabeled=0)

                page.locator("[data-review-all]").click()
                page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                assert_counts(total=23, include=6, exclude=5, pending=6, unlabeled=6)
                # EXCLUDE and PENDING changes at ALL update the same full-set counters.
                f0_card = page.locator(
                    f'.review-stage-d-card[data-review-card="{f0_sample_ids[0]}"]'
                )
                f0_card.locator('[data-review-stage-d-label="EXCLUDE"]').click()
                page.locator(
                    f'.review-stage-d-card[data-review-card="{f0_sample_ids[0]}"] '
                    '[data-review-stage-d-label="EXCLUDE"][aria-pressed="true"]'
                ).wait_for()
                assert_counts(total=23, include=6, exclude=6, pending=6, unlabeled=5)
                f0_card.locator('[data-review-stage-d-label="PENDING"]').click()
                page.locator(
                    f'.review-stage-d-card[data-review-card="{f0_sample_ids[0]}"] '
                    '[data-review-stage-d-label="PENDING"][aria-pressed="true"]'
                ).wait_for()
                assert_counts(total=23, include=6, exclude=5, pending=7, unlabeled=5)

                self.assertEqual(self.repository.stats()["collections"], counts_before_all["collections"])
                self.assertEqual(self.repository.stats()["collection_types"],
                                 counts_before_all["collection_types"])
                self.assertEqual(self.database.sample(self.related_sample_id)["collection_id"],
                                 self.related_collection_id)

                # Moving between stages retains the All scope through A/B/C/D.
                page.locator('[data-review-stage="0"]').click()
                page.locator('[data-review-stage="0"][aria-selected="true"]').wait_for()
                page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                self.assertEqual(page.locator('[data-review-run-option="ALL"]').count(), 0)
                page.locator('[data-review-stage="1"]').click()
                page.locator('[data-review-stage="1"][aria-selected="true"]').wait_for()
                page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                page.locator('[data-review-stage="2"]').click()
                page.locator('[data-review-stage="2"][aria-selected="true"]').wait_for()
                page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                page.locator('[data-review-stage="3"]').click()
                page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()
                page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                assert_counts(total=23, include=6, exclude=5, pending=7, unlabeled=5)

                # Reload resets the in-memory pair to newest + Stage A, with no stored ALL.
                page.reload(wait_until="domcontentloaded")
                page.locator('[data-review-stage="0"][aria-selected="true"]').wait_for()
                page.locator(".run-picker-current").get_by_text("F0", exact=True).wait_for()
                self.assertEqual(page.locator("[data-review-all]").get_attribute(
                    "aria-pressed"), "false")
                self.assertEqual(page.locator('[data-review-run-option="ALL"]').count(), 0)
                self.assertEqual(parse_qs(urlsplit(page.url).query), {"page": ["review"]})
                self.assertIsNone(page.evaluate("sessionStorage.getItem('viphish.review.stages')"))
                self.assertEqual(page.evaluate(
                    "Object.keys(localStorage).filter(k => /review.*(run|stage|collection)/i.test(k))"
                ), [])

                # A late ALL response cannot replace a newer real-Collection response.
                entered = threading.Event()
                release = threading.Event()
                original_view_stage_d_rows = self.repository.view_data_center_stage_d_rows
                delayed_once = {"value": False}

                def delayed_all_rows(q, **kwargs):
                    if (q.get("label_filter") == "ALL" and "collection_id" not in q
                            and not delayed_once["value"]):
                        delayed_once["value"] = True
                        entered.set()
                        release.wait(timeout=8)
                    return original_view_stage_d_rows(q, **kwargs)

                self.repository.view_data_center_stage_d_rows = delayed_all_rows
                try:
                    page.locator('[data-review-stage="3"]').click()
                    page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()
                    page.locator("[data-review-all]").click()
                    page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                    self.assertTrue(entered.wait(timeout=5), "ALL query did not reach delayed fixture")
                    choose_collection(self.related_collection_id)
                    page.locator(".run-picker-current").get_by_text(
                        "Collection-47", exact=True
                    ).wait_for()
                    assert_counts(total=1, include=0, exclude=0, pending=1, unlabeled=0)
                    release.set()
                    page.wait_for_timeout(250)
                    self.assertEqual(page.locator(".run-picker-current").locator(
                        "strong").inner_text(), "Collection-47")
                    assert_counts(total=1, include=0, exclude=0, pending=1, unlabeled=0)
                finally:
                    release.set()
                    self.repository.view_data_center_stage_d_rows = original_view_stage_d_rows

                self.assertEqual(page_errors, [])
                self.assertEqual(http_failures, [])
            finally:
                browser.close()

    def test_stage_d_label_filtering_scope_pagination_stats_and_ml_sync(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this Python environment")
        executable = (os.environ.get("VIPHISH_CHROMIUM_EXECUTABLE")
                      or shutil.which("chromium") or "/snap/bin/chromium")
        if not executable or not Path(executable).is_file():
            self.skipTest("Install Chromium or set VIPHISH_CHROMIUM_EXECUTABLE for browser E2E")

        with self.database.transaction() as connection:
            connection.execute("INSERT INTO collection_types(name) VALUES('F0')")
        f0_collection_id = self.database.create_collection(
            "F0", "F0 Stage D filter fixture", allow_initial_f0_import=True,
        )
        f0_ids = {"INCLUDE": [], "EXCLUDE": [], "PENDING": [], "UNLABELED": []}
        f0_null_label_id = None
        f0_decisions = [
            *("INCLUDE" for _ in range(21)),
            "EXCLUDE", "EXCLUDE", "PENDING", "PENDING", None, None, None,
        ]
        for index, decision in enumerate(f0_decisions):
            sample_id = self.database.save_capture(
                f0_collection_id,
                original_url=f"https://f0-filter.example.test/{index:02d}",
                normalized_url=f"https://f0-filter.example.test/{index:02d}",
                hostname="f0-filter.example.test", registered_domain="example.test",
                artifacts={"html_path": "page.html"},
            )
            for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                 ("C", "PHISHING" if index % 2 else "SAFE")):
                self.repository.set_label(sample_id, stage, label)
            if decision:
                self.repository.set_label(sample_id, "D", decision)
                f0_ids[decision].append(sample_id)
            else:
                f0_ids["UNLABELED"].append(sample_id)
                if index == len(f0_decisions) - 1:
                    f0_null_label_id = sample_id
                    with self.database.transaction() as connection:
                        connection.execute(
                            "INSERT INTO sample_labels(sample_id,stage,label,comment,updated_at) "
                            "VALUES(?,'D',NULL,'explicit NULL fixture','2026-12-13T00:00:00Z')",
                            (sample_id,),
                        )

        for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                             ("C", "PHISHING")):
            self.repository.set_label(self.related_sample_id, stage, label)
        global_ids = sorted([
            self.sample_id, self.related_sample_id,
            *f0_ids["INCLUDE"], *f0_ids["EXCLUDE"], *f0_ids["PENDING"],
            *f0_ids["UNLABELED"],
        ])
        global_filters = {
            "ALL": set(global_ids),
            "INCLUDE": {*f0_ids["INCLUDE"], self.sample_id},
            "EXCLUDE": set(f0_ids["EXCLUDE"]),
            "PENDING": set(f0_ids["PENDING"]),
            "UNLABELED": {*f0_ids["UNLABELED"], self.related_sample_id},
        }
        f0_filters = {key: set(value) for key, value in f0_ids.items()}
        f0_filters["ALL"] = set().union(*f0_filters.values())

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=executable,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                page_errors = []
                http_failures = []
                page.on("pageerror", lambda error: page_errors.append(str(error)))
                page.on("console", lambda message: page_errors.append(message.text)
                        if message.type == "error" else None)
                page.on("response", lambda response: http_failures.append(
                    (response.status, response.url)
                ) if response.status >= 400 else None)

                page.goto(self.base + "/?page=review", wait_until="domcontentloaded")
                page.locator(".review-panel").wait_for()
                page.locator("[data-review-all]").click()
                page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                page.locator('[data-review-stage="3"]').click()
                page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()
                self.assertEqual(page.locator(".review-filter").count(), 1)
                self.assertEqual(set(page.locator(
                    "[data-review-label-option]"
                ).evaluate_all("nodes => nodes.map(node => node.dataset.reviewLabelOption)")),
                    {"ALL", "INCLUDE", "EXCLUDE", "PENDING", "UNLABELED"})

                def assert_counts(*, total, include, exclude, pending, unlabeled):
                    expected = {
                        "total": total, "INCLUDE": include, "EXCLUDE": exclude,
                        "PENDING": pending, "UNLABELED": unlabeled,
                    }
                    page.wait_for_function("""expected => {
                        const count = key => Number(document.querySelector(
                            `[data-review-label-count="${key}"]`
                        )?.textContent);
                        return Number(document.querySelector('#review-total')?.textContent) === expected.total
                            && Object.entries(expected).filter(([key]) => key !== 'total')
                                .every(([key, value]) => count(key) === value);
                    }""", arg=expected)
                    actual = {
                        key: int(page.locator(f'[data-review-label-count="{key}"]').inner_text())
                        for key in ("INCLUDE", "EXCLUDE", "PENDING", "UNLABELED")
                    }
                    self.assertEqual(sum(actual.values()), total)

                def select_filter(value, *, expected_ids=None):
                    picker = page.locator(".review-filter-picker")
                    if not picker.evaluate("element => element.open"):
                        picker.locator("summary").click()
                    page.locator(f'[data-review-label-option="{value}"]').click()
                    if expected_ids is not None:
                        page_count = max(1, (len(expected_ids) + 19) // 20)
                        assert_grid(set(sorted(expected_ids)[:20]), page_number=1,
                                    page_count=page_count)

                def assert_grid(expected_ids, *, page_number, page_count):
                    wanted = sorted(expected_ids)
                    page.wait_for_function("""wanted => {
                        const actual = [...document.querySelectorAll(
                            '.review-stage-d-card[data-review-card]'
                        )].map(node => Number(node.dataset.reviewCard)).sort((a,b) => a-b);
                        return actual.length === wanted.length
                            && actual.every((value, index) => value === wanted[index]);
                    }""", arg=wanted)
                    page.get_by_text(
                        f"Trang {page_number} / {page_count}", exact=True
                    ).wait_for()
                    actual = page.locator(
                        ".review-stage-d-card[data-review-card]"
                    ).evaluate_all("nodes => nodes.map(node => Number(node.dataset.reviewCard))")
                    self.assertEqual(set(actual), set(expected_ids))
                    self.assertEqual(len(actual), len(set(actual)))

                def exercise_scope(filters, counts, *, newest_first=False):
                    for label_filter, expected_ids in filters.items():
                        select_filter(label_filter)
                        assert_counts(**counts)
                        page_count = max(1, (len(expected_ids) + 19) // 20)
                        accumulated = []
                        for page_number in range(1, page_count + 1):
                            ordered_ids = sorted(expected_ids, reverse=newest_first)
                            page_ids = set(ordered_ids[(page_number - 1) * 20:page_number * 20])
                            if page_count > 1:
                                expected_size = 20 if page_number < page_count else (
                                    len(expected_ids) - 20 * (page_count - 1)
                                )
                                page.wait_for_function("""size => document.querySelectorAll(
                                    '.review-stage-d-card[data-review-card]'
                                ).length === size""", arg=expected_size)
                                self.assertEqual(page.locator(
                                    '[data-review-page="prev"]'
                                ).is_disabled(), page_number == 1)
                                self.assertEqual(page.locator(
                                    '[data-review-page="next"]'
                                ).is_disabled(), page_number == page_count)
                            else:
                                page.wait_for_function("""size => document.querySelectorAll(
                                    '.review-stage-d-card[data-review-card]'
                                ).length === size""", arg=len(expected_ids))
                            assert_grid(page_ids, page_number=page_number,
                                        page_count=page_count)
                            accumulated.extend(page.locator(
                                ".review-stage-d-card[data-review-card]"
                            ).evaluate_all("nodes => nodes.map(node => Number(node.dataset.reviewCard))"))
                            if page_number < page_count:
                                page.locator('[data-review-page="next"]').click()
                        self.assertEqual(set(accumulated), expected_ids, label_filter)
                        self.assertEqual(len(accumulated), len(set(accumulated)), label_filter)
                        while page.locator('[data-review-page="prev"]').is_enabled():
                            page.locator('[data-review-page="prev"]').click()
                            page.get_by_text("Trang 1 / " + str(page_count), exact=True).wait_for()

                all_scope_counts = {
                    "total": 30, "include": 22, "exclude": 2,
                    "pending": 2, "unlabeled": 4,
                }
                exercise_scope(global_filters, all_scope_counts)

                def choose_collection(collection_id, name):
                    picker = page.locator("#review-run-picker")
                    if not picker.evaluate("element => element.open"):
                        picker.locator("summary").click()
                    page.locator(f'[data-review-run-option="{collection_id}"]').click()
                    page.locator(".run-picker-current").get_by_text(name, exact=True).wait_for()

                choose_collection(f0_collection_id, "F0")
                page.locator('[data-review-all][aria-pressed="false"]').wait_for()
                page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()
                f0_scope_counts = {
                    "total": 28, "include": 21, "exclude": 2,
                    "pending": 2, "unlabeled": 3,
                }
                exercise_scope(f0_filters, f0_scope_counts, newest_first=True)
                self.assertIn("Chưa có bản ghi Stage D", page.locator(
                    f'.review-stage-d-card[data-review-card="{f0_null_label_id}"]'
                ).inner_text())

                # Changing Collection preserves Stage D and clears the prior Collection's filter.
                select_filter("PENDING", expected_ids=f0_ids["PENDING"])
                choose_collection(self.collection_id, "Collection-46")
                page.locator('[data-review-all][aria-pressed="false"]').wait_for()
                page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()
                page.locator(".review-filter-trigger").get_by_text("Tất cả", exact=True).wait_for()
                assert_counts(total=1, include=1, exclude=0, pending=0, unlabeled=0)

                # Global INCLUDE filtering uses SQL pagination; a moved Sample is backfilled,
                # and removing the last row on page 2 moves the view back to page 1.
                page.locator("[data-review-all]").click()
                page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                select_filter("INCLUDE")
                assert_counts(**all_scope_counts)
                assert_grid(sorted(global_filters["INCLUDE"])[:20], page_number=1, page_count=2)
                page.locator('[data-review-page="next"]').click()
                assert_grid(sorted(global_filters["INCLUDE"])[20:], page_number=2, page_count=2)
                page.locator('[data-review-page="prev"]').click()
                page.locator(
                    f'.review-stage-d-card[data-review-card="{self.sample_id}"] '
                    '[data-review-stage-d-label="EXCLUDE"]'
                ).click()
                after_first_move = set(global_filters["INCLUDE"]) - {self.sample_id}
                page1_after_move = set(f0_ids["INCLUDE"][:20])
                assert_counts(total=30, include=21, exclude=3, pending=2, unlabeled=4)
                assert_grid(page1_after_move, page_number=1, page_count=2)
                self.assertEqual(self.repository.label(self.sample_id, "D")["label"], "EXCLUDE")
                self.assertTrue(after_first_move.issuperset(page1_after_move))
                page.locator('[data-review-page="next"]').click()
                assert_grid({f0_ids["INCLUDE"][20]}, page_number=2, page_count=2)
                f0_last_include = f0_ids["INCLUDE"][20]
                page.locator(
                    f'.review-stage-d-card[data-review-card="{f0_last_include}"] '
                    '[data-review-stage-d-label="EXCLUDE"]'
                ).click()
                assert_counts(total=30, include=20, exclude=4, pending=2, unlabeled=4)
                assert_grid(set(f0_ids["INCLUDE"][:20]), page_number=1, page_count=1)
                self.assertEqual(page.locator(
                    ".review-stage-d-card[data-review-card]"
                ).count(), 20)

                # The same Sample decisions are reflected by the ML training page.
                page.locator(".top-nav-dropdown > summary").click()
                page.locator('.nav-item[data-page="ml-training"]').click()
                page.locator(".ml-training-page").wait_for()
                page.locator('.ml-training-grid[data-ml-training-total="20"]').wait_for()
                self.assertEqual(page.locator(
                    f'[data-ml-training-card][data-sample="{self.sample_id}"]'
                ).count(), 0)
                self.assertEqual(page.locator(
                    f'[data-ml-training-card][data-sample="{f0_last_include}"]'
                ).count(), 0)
                page.locator(".top-nav-dropdown > summary").click()
                page.locator('.nav-item[data-page="review"]').click()
                page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()

                # Switching Stage drops the Stage D-only filter while retaining All scope.
                select_filter("EXCLUDE")
                page.locator('[data-review-stage="0"]').click()
                page.locator('[data-review-stage="0"][aria-selected="true"]').wait_for()
                page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                self.assertEqual(page.locator('[data-review-label-option="EXCLUDE"]').count(), 0)
                page.locator(".review-filter-trigger").get_by_text("Tất cả", exact=True).wait_for()
                page.locator('[data-review-stage="3"]').click()
                page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()
                page.locator('[data-review-all][aria-pressed="true"]').wait_for()

                # A delayed INCLUDE response cannot replace a newer EXCLUDE filter response.
                page.reload(wait_until="domcontentloaded")
                page.locator('[data-review-stage="0"][aria-selected="true"]').wait_for()
                page.locator('[data-review-all][aria-pressed="false"]').wait_for()
                page.locator("[data-review-all]").click()
                page.locator('[data-review-all][aria-pressed="true"]').wait_for()
                page.locator('[data-review-stage="3"]').click()
                page.locator('[data-review-stage="3"][aria-selected="true"]').wait_for()
                entered = threading.Event()
                release = threading.Event()
                original_view_stage_d_rows = self.repository.view_data_center_stage_d_rows
                delayed_once = {"value": False}

                def delayed_include_rows(query, **kwargs):
                    if query.get("label_filter") == "INCLUDE" and not delayed_once["value"]:
                        delayed_once["value"] = True
                        entered.set()
                        release.wait(timeout=8)
                    return original_view_stage_d_rows(query, **kwargs)

                self.repository.view_data_center_stage_d_rows = delayed_include_rows
                try:
                    select_filter("INCLUDE")
                    self.assertTrue(entered.wait(timeout=5), "INCLUDE query did not reach delayed fixture")
                    select_filter("EXCLUDE")
                    expected_exclude = {*f0_ids["EXCLUDE"], self.sample_id, f0_last_include}
                    assert_counts(total=30, include=20, exclude=4, pending=2, unlabeled=4)
                    assert_grid(expected_exclude, page_number=1, page_count=1)
                    release.set()
                    page.wait_for_timeout(250)
                    assert_grid(expected_exclude, page_number=1, page_count=1)
                finally:
                    release.set()
                    self.repository.view_data_center_stage_d_rows = original_view_stage_d_rows

                self.assertEqual(page_errors, [])
                self.assertEqual(http_failures, [])
            finally:
                browser.close()

    def test_ml_training_grid_uses_30_item_pages_without_gaps_or_duplicates(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this Python environment")
        executable = (os.environ.get("VIPHISH_CHROMIUM_EXECUTABLE")
                      or shutil.which("chromium") or "/snap/bin/chromium")
        if not executable or not Path(executable).is_file():
            self.skipTest("Install Chromium or set VIPHISH_CHROMIUM_EXECUTABLE for browser E2E")

        groups = {"1": (self.collection_id, [self.sample_id])}
        expected_ids = [self.sample_id]
        phishing_ids = []
        group_sizes = (("29", 29), ("30", 30), ("31-refill", 31),
                       ("31-last", 31), ("60", 60), ("131", 131))
        for name, count in group_sizes:
            collection_id = self.database.create_collection("URLScan", f"Pagination {name}")
            with self.database.transaction() as connection:
                connection.execute("UPDATE collections SET name=? WHERE id=?",
                                   (f"Pagination {name}", collection_id))
            ids = []
            for index in range(count):
                host = f"{name.replace('-', '')}-{index}.pagination.example.test"
                sample_id = self.database.save_capture(
                    collection_id,
                    original_url=f"https://{host}/sample",
                    normalized_url=f"https://{host}/sample",
                    hostname=host, registered_domain="example.test",
                    artifacts={"html_path": "page.html"},
                )
                stage_c = "PHISHING" if index % 2 else "SAFE"
                for stage, label in (("A", "QUALITY"), ("B", "VN_RELEVANT"),
                                     ("C", stage_c), ("D", "INCLUDE")):
                    self.repository.set_label(sample_id, stage, label)
                ids.append(sample_id)
                expected_ids.append(sample_id)
                if stage_c == "PHISHING":
                    phishing_ids.append(sample_id)
            groups[name] = (collection_id, ids)
        empty_collection_id = self.database.create_collection("URLScan", "Pagination empty")
        with self.database.transaction() as connection:
            connection.execute("UPDATE collections SET name=? WHERE id=?",
                               ("Pagination empty", empty_collection_id))
        groups["0"] = (empty_collection_id, [])
        self.assertEqual(len(expected_ids), 313)

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=executable,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                page_errors = []
                grid_requests = []
                page.on("pageerror", lambda error: page_errors.append(str(error)))
                page.on("console", lambda message: page_errors.append(message.text)
                        if message.type == "error" else None)
                page.on("request", lambda request: grid_requests.append(request.url)
                        if "/api/ml-training/samples?" in request.url else None)

                def wait_grid(total, current_page=1, pages=None, collection_id=None):
                    page.wait_for_function(
                        """expected => {
                            const grid = document.querySelector('.sample-grid-panel');
                            return grid && Number(grid.dataset.gridTotal) === expected.total &&
                                Number(grid.dataset.gridPage) === expected.page &&
                                Number(grid.dataset.gridPageSize) === 30 &&
                                (expected.collectionId == null ||
                                 grid.dataset.gridCollection === String(expected.collectionId)) &&
                                (expected.pages == null ||
                                 Number(grid.dataset.gridPages) === expected.pages);
                        }""",
                        arg={"total": total, "page": current_page, "pages": pages,
                             "collectionId": collection_id},
                        timeout=20000,
                    )

                def card_ids():
                    return [int(value) for value in page.locator(
                        ".ml-training-card"
                    ).evaluate_all("nodes => nodes.map(node => node.dataset.sample)")]

                def select_collection(collection_id, total, current_page=1):
                    form = page.locator("[data-ml-training-filters]")
                    form.locator('[name="collection_id"]').select_option(str(collection_id))
                    form.locator('[name="sort"]').select_option("sample_asc")
                    form.locator('button[type="submit"]').click()
                    wait_grid(total, current_page, max(1, (total + 29) // 30),
                              collection_id=collection_id)

                page.goto(self.base + "/?page=ml-training", wait_until="domcontentloaded")
                page.locator(".ml-training-page").wait_for()
                self.assertEqual(page.locator(".ml-training-grid").evaluate(
                    "element => getComputedStyle(element).gridTemplateColumns.split(' ').length"), 6)
                for name in ("0", "1", "29", "30", "31-refill", "31-last", "60"):
                    collection_id, ids = groups[name]
                    select_collection(collection_id, len(ids))
                    expected_page_size = min(30, len(ids))
                    first_page_ids = card_ids()
                    self.assertEqual(len(first_page_ids), expected_page_size, name)
                    self.assertEqual(set(first_page_ids), set(ids[:expected_page_size]), name)
                    if len(ids) in (31, 60):
                        page.locator(".ml-training-pager [data-ml-training-page='next']").click()
                        wait_grid(len(ids), 2, 2)
                        second_ids = card_ids()
                        self.assertEqual(len(second_ids), len(ids) - 30, name)
                        self.assertEqual(set(second_ids), set(ids[30:]), name)
                        self.assertFalse(set(first_page_ids) & set(second_ids), name)
                        page.locator(".ml-training-pager [data-ml-training-page='prev']").click()
                        wait_grid(len(ids), 1, 2)

                page.locator("[data-ml-training-reset]").click()
                wait_grid(313, 1, 11)
                collected = []
                for page_number in range(1, 12):
                    wait_grid(313, page_number, 11)
                    current_ids = card_ids()
                    expected_count = min(30, 313 - ((page_number - 1) * 30))
                    self.assertEqual(len(current_ids), expected_count)
                    collected.extend(current_ids)
                    if page_number < 11:
                        page.locator("[data-ml-training-page='next']").click()
                self.assertEqual(len(collected), 313)
                self.assertEqual(len(set(collected)), 313)
                self.assertEqual(set(collected), set(expected_ids))
                page.locator("[data-ml-training-page='prev']").click()
                wait_grid(313, 10, 11)
                page.locator("[data-ml-training-page='next']").click()
                wait_grid(313, 11, 11)
                self.assertTrue(page.locator("[data-ml-training-page='next']").is_disabled())

                page.set_viewport_size({"width": 400, "height": 850})
                self.assertEqual(page.locator(".ml-training-grid").evaluate(
                    "element => getComputedStyle(element).gridTemplateColumns.split(' ').length"), 1)
                page.set_viewport_size({"width": 1440, "height": 900})

                filters = page.locator("[data-ml-training-filters]")
                filters.locator('[name="phishing_label"]').select_option("PHISHING")
                filters.locator('button[type="submit"]').click()
                expected_phishing = len(phishing_ids)
                wait_grid(expected_phishing, 1, max(1, (expected_phishing + 29) // 30))
                self.assertTrue(set(card_ids()).issubset(set(phishing_ids)))
                filters = page.locator("[data-ml-training-filters]")
                filters.locator('[name="phishing_label"]').select_option("ALL")
                filters.locator('[name="search"]').fill(str(phishing_ids[-1]))
                filters.locator('button[type="submit"]').click()
                wait_grid(1, 1, 1)
                self.assertEqual(card_ids(), [phishing_ids[-1]])

                # Removal refills the first page and clamps a now-empty last page.
                page.locator("[data-ml-training-reset]").click()
                wait_grid(313, 1, 11)
                fill_collection, fill_ids = groups["31-refill"]
                select_collection(fill_collection, 31)
                before_page_one = card_ids()
                page.locator("[data-ml-training-page='next']").click()
                wait_grid(31, 2, 2)
                former_page_two_id = card_ids()[0]
                page.locator("[data-ml-training-page='prev']").click()
                wait_grid(31, 1, 2)
                removed_from_first = before_page_one[0]
                old_a_b_c = {stage: self.repository.label(removed_from_first, stage)["label"]
                             for stage in ("A", "B", "C")}
                page.locator(
                    f'[data-ml-training-card][data-sample="{removed_from_first}"] '
                    '[data-ml-training-remove]'
                ).click()
                page.locator("[data-ml-training-confirm-action]").click()
                wait_grid(30, 1, 1)
                self.assertEqual(len(card_ids()), 30)
                self.assertIn(former_page_two_id, card_ids())
                self.assertEqual(self.repository.label(removed_from_first, "D")["label"], "PENDING")
                self.assertEqual({stage: self.repository.label(removed_from_first, stage)["label"]
                                  for stage in ("A", "B", "C")}, old_a_b_c)
                self.assertIsNotNone(self.database.sample(removed_from_first))

                last_collection, last_ids = groups["31-last"]
                select_collection(last_collection, 31)
                page.locator("[data-ml-training-page='next']").click()
                wait_grid(31, 2, 2)
                last_sample = card_ids()[0]
                page.locator(
                    f'[data-ml-training-card][data-sample="{last_sample}"] '
                    '[data-ml-training-remove]'
                ).click()
                page.locator("[data-ml-training-confirm-action]").click()
                wait_grid(30, 1, 1)
                self.assertEqual(self.repository.label(last_sample, "D")["label"], "PENDING")
                self.assertEqual(page_errors, [])
                self.assertTrue(grid_requests)
            finally:
                browser.close()

    def test_blacklist_full_of_day_ui_request_runs_real_local_pipeline(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this Python environment")
        executable = (os.environ.get("VIPHISH_CHROMIUM_EXECUTABLE")
                      or shutil.which("chromium") or "/snap/bin/chromium")
        if not executable or not Path(executable).is_file():
            self.skipTest("Install Chromium or set VIPHISH_CHROMIUM_EXECUTABLE for browser E2E")

        page_requested = threading.Event()
        page_gate = threading.Event()
        fixture_requests = []
        html = ("<!doctype html><html><head><title>ViPhish local fixture</title></head>"
                "<body><main><h1>Harmless local collection fixture</h1>"
                "<p>Owned content for the Full of Day browser regression.</p></main></body></html>").encode()

        class FixtureHandler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                path = urlsplit(self.path).path
                user_agent = self.headers.get("User-Agent", "")
                fixture_requests.append((path, user_agent))
                if path != "/page":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.flush()
                if not user_agent.startswith("ViPhish-HTTP-Live-Check/1.0"):
                    page_requested.set()
                    page_gate.wait(25)
                try:
                    self.wfile.write(html)
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    pass

        fixture_server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        fixture_server.daemon_threads = True
        fixture_thread = threading.Thread(target=fixture_server.serve_forever, daemon=True)
        fixture_thread.start()
        fixture_url = f"http://fixture.example.test:{fixture_server.server_port}/page"
        children = []

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=executable,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            try:
                page = browser.new_page()
                page_errors = []
                posted_bodies = []
                page.on("pageerror", lambda error: page_errors.append(str(error)))
                page.on("console", lambda message: page_errors.append(message.text)
                        if message.type == "error" else None)
                page.on("request", lambda request: posted_bodies.append(request.post_data_json)
                        if request.url.endswith("/api/tasks") and request.method == "POST" else None)

                page.goto(self.base + "/?page=collection", wait_until="domcontentloaded")
                page.locator("#launch").wait_for()
                page.locator("#collection-source").select_option("blacklist")
                for provider in ("phishunt", "tweetfeed"):
                    page.locator(f'input[name="providers"][value="{provider}"]').check()
                page.locator('#blacklist-options select[name="collection_mode"]').select_option(
                    "full_of_day"
                )

                real_popen = subprocess.Popen

                def fixture_worker_popen(command, *args, **kwargs):
                    command = list(command)
                    if "-m" in command:
                        module_index = command.index("-m") + 1
                        module = command[module_index]
                        environment = dict(kwargs.get("env") or os.environ)
                        if module == "backend.modules.collection.discovery.core_discovery_runner":
                            command[module_index] = "tests.blacklist_fixture_discovery_worker"
                            environment["VIPHISH_FIXTURE_URL"] = fixture_url
                            kwargs["env"] = environment
                        elif module == "backend.modules.collection.playwright.core_runner":
                            command[module_index] = "tests.real_pipeline_worker"
                        if module in (
                            "backend.modules.collection.discovery.core_discovery_runner",
                            "backend.modules.collection.playwright.core_runner",
                        ):
                            child = real_popen(command, *args, **kwargs)
                            children.append(child)
                            return child
                    return real_popen(command, *args, **kwargs)

                with patch("backend.viphish_app.services.tasks.subprocess.Popen",
                           side_effect=fixture_worker_popen):
                    with page.expect_response(
                        lambda response: response.url.endswith("/api/tasks")
                        and response.request.method == "POST", timeout=20_000
                    ) as response_info:
                        page.locator("#launch [type=submit]").click()
                    response = response_info.value
                    self.assertEqual(response.status, 202, response.text())
                    created = response.json()
                    self.assertEqual(created["status"], "DISCOVERING")
                    self.assertTrue(page_requested.wait(40),
                                    f"real capture worker did not request local fixture: {fixture_requests}; "
                                    f"task={self.tasks.get(created['task_id'])}; "
                                    f"children={[child.poll() for child in children]}")

                    deadline = time.monotonic() + 10
                    current = self.tasks.get(created["task_id"])
                    while current["phase"] not in ("CAPTURE", "DONE") and time.monotonic() < deadline:
                        time.sleep(.05)
                        current = self.tasks.get(created["task_id"])
                    self.assertEqual(current["phase"], "CAPTURE", current)
                    card = page.locator(f'.task-card[data-task-id="{created["task_id"]}"]')
                    card.wait_for(timeout=15_000)
                    card_text = card.inner_text()
                    self.assertIn("FULL_OF_DAY", card_text)
                    self.assertIn("UTC", card_text)
                    self.assertIn("Live Check", card_text)
                    self.assertIn("Capture Target", card_text)

                    page_gate.set()
                    deadline = time.monotonic() + 60
                    current = self.tasks.get(created["task_id"])
                    while current["status"] in self.tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
                        time.sleep(.05)
                        current = self.tasks.get(created["task_id"])
                    self.assertEqual(current["status"], "COMPLETED", current)
                    self.assertEqual(current["sample_count"], 1)
                    self.assertEqual(current["discovery"]["completed_providers"], 3)
                    self.assertEqual(current["discovery"]["failed_providers"], 0)
                    self.assertEqual(len(posted_bodies), 1)
                    self.assertEqual(set(posted_bodies[0]["providers"]),
                                     {"openphish", "phishunt", "tweetfeed"})
                    self.assertEqual(posted_bodies[0]["collection_mode"], "full_of_day")
                    self.assertNotIn("window_start", posted_bodies[0])
                    self.assertNotIn("window_end", posted_bodies[0])

                    expected_start = datetime.fromisoformat(
                        json.loads(current["config_json"])["window_start"].replace("Z", "+00:00")
                    )
                    expected_end = datetime.fromisoformat(
                        json.loads(current["config_json"])["window_end"].replace("Z", "+00:00")
                    )
                    self.assertEqual(expected_end - expected_start, timedelta(hours=24))
                    collection_id = created["collection_id"]
                    samples = self.repository.samples(collection_id, limit=10)["items"]
                    self.assertEqual(len(samples), 1)
                    saved = self.repository.sample(samples[0]["sample_id"])
                    self.assertTrue(Path(self.artifacts / saved["html_path"]).is_file())

                    # The terminal task disappears from the active list; history
                    # refresh must expose the completed Collection and its Sample.
                    history_card = page.locator(f'[data-collection-run="{collection_id}"]')
                    history_card.wait_for(timeout=20_000)
                    history_text = history_card.inner_text()
                    self.assertIn("Số mẫu thành công\n1", history_text)
                    self.assertIn("Samples\n1", history_text)
                    self.assertEqual(page_errors, [])
            finally:
                page_gate.set()
                browser.close()
                fixture_server.shutdown()
                fixture_server.server_close()
                fixture_thread.join(timeout=3)

    def test_urlscan_and_vn_ui_requests_run_real_discovery_and_capture(self):
        if sync_playwright is None:
            self.skipTest("Playwright is not installed in this Python environment")
        executable = (os.environ.get("VIPHISH_CHROMIUM_EXECUTABLE")
                      or shutil.which("chromium") or "/snap/bin/chromium")
        if not executable or not Path(executable).is_file():
            self.skipTest("Install Chromium or set VIPHISH_CHROMIUM_EXECUTABLE for browser E2E")

        page_requested = threading.Event()
        page_gate = threading.Event()
        html = ("<!doctype html><html><head><title>ViPhish local fixture</title></head>"
                "<body><main><h1>Harmless local search fixture</h1>"
                "<p>Owned content for URLScan and VN Collection browser regressions.</p>"
                "</main></body></html>").encode()

        class FixtureHandler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                if urlsplit(self.path).path != "/page":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.flush()
                if not self.headers.get("User-Agent", "").startswith(
                    "ViPhish-HTTP-Live-Check/1.0"
                ):
                    page_requested.set()
                    page_gate.wait(25)
                try:
                    self.wfile.write(html)
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    pass

        fixture_server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        fixture_server.daemon_threads = True
        fixture_thread = threading.Thread(target=fixture_server.serve_forever, daemon=True)
        fixture_thread.start()
        fixture_url = f"http://fixture.example.test:{fixture_server.server_port}/page"
        children = []

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=executable,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            try:
                page = browser.new_page()
                page_errors = []
                posted_bodies = []
                page.on("pageerror", lambda error: page_errors.append(str(error)))
                page.on("console", lambda message: page_errors.append(message.text)
                        if message.type == "error" else None)
                page.on("request", lambda request: posted_bodies.append(request.post_data_json)
                        if request.url.endswith("/api/tasks") and request.method == "POST" else None)
                page.goto(self.base + "/?page=collection", wait_until="domcontentloaded")
                page.locator("#launch").wait_for()

                real_popen = subprocess.Popen

                def fixture_worker_popen(command, *args, **kwargs):
                    command = list(command)
                    if "-m" in command:
                        module_index = command.index("-m") + 1
                        module = command[module_index]
                        environment = dict(kwargs.get("env") or os.environ)
                        if module == "backend.modules.collection.discovery.core_discovery_runner":
                            command[module_index] = "tests.search_fixture_discovery_worker"
                            environment["VIPHISH_FIXTURE_URL"] = fixture_url
                            kwargs["env"] = environment
                        elif module == "backend.modules.collection.playwright.core_runner":
                            command[module_index] = "tests.real_pipeline_worker"
                        if module in (
                            "backend.modules.collection.discovery.core_discovery_runner",
                            "backend.modules.collection.playwright.core_runner",
                        ):
                            child = real_popen(command, *args, **kwargs)
                            children.append(child)
                            return child
                    return real_popen(command, *args, **kwargs)

                with patch.dict(os.environ, {"URLSCAN_API_KEY": "fixture-only-not-a-secret"}), \
                     patch("backend.viphish_app.services.tasks.subprocess.Popen",
                           side_effect=fixture_worker_popen):
                    for source in ("urlscan", "vn_collection"):
                        page_gate.clear()
                        page_requested.clear()
                        page.locator("#collection-source").select_option(source)
                        if source == "urlscan":
                            page.locator('[name="request_budget"]').fill("3")
                        else:
                            page.locator('[name="vn_strategies"][value="infrastructure"]').check()
                            page.locator(
                                '#vn-collection-options .provider-option input[name="vn_strategies"]'
                            ).nth(3).check()
                            page.locator('[name="vn_target_terms"]').fill("Example Service")

                        with page.expect_response(
                            lambda response: response.url.endswith("/api/tasks")
                            and response.request.method == "POST", timeout=20_000
                        ) as response_info:
                            page.locator("#launch [type=submit]").click()
                        response = response_info.value
                        self.assertEqual(response.status, 202, response.text())
                        created = response.json()
                        self.assertEqual(created["status"], "DISCOVERING")
                        self.assertEqual(created["capture_workers"], 4)
                        self.assertEqual(posted_bodies[-1]["capture_workers"], 4)
                        self.assertTrue(page_requested.wait(40),
                                        f"real capture worker did not request local search fixture; "
                                        f"task={self.tasks.get(created['task_id'])}; "
                                        f"children={[child.poll() for child in children]}; "
                                        f"request={posted_bodies[-1] if posted_bodies else None}")

                        deadline = time.monotonic() + 10
                        current = self.tasks.get(created["task_id"])
                        while current["phase"] not in ("CAPTURE", "DONE") and time.monotonic() < deadline:
                            time.sleep(.05)
                            current = self.tasks.get(created["task_id"])
                        self.assertEqual(current["phase"], "CAPTURE", current)
                        card = page.locator(f'.task-card[data-task-id="{created["task_id"]}"]')
                        card.wait_for(timeout=15_000)
                        self.assertIn("Live Check", card.inner_text())
                        self.assertIn("Capture Target", card.inner_text())

                        page_gate.set()
                        deadline = time.monotonic() + 60
                        while current["status"] in self.tasks.ACTIVE_STATUSES and time.monotonic() < deadline:
                            time.sleep(.05)
                            current = self.tasks.get(created["task_id"])
                        self.assertEqual(current["status"], "COMPLETED", current)
                        self.assertEqual(current["sample_count"], 1)
                        self.assertEqual(current["discovery"]["source"], source)
                        collection_id = created["collection_id"]
                        samples = self.repository.samples(collection_id, limit=10)["items"]
                        self.assertEqual(len(samples), 1)
                        saved = self.repository.sample(samples[0]["sample_id"])
                        self.assertTrue(Path(self.artifacts / saved["html_path"]).is_file())
                        page.locator(f'[data-collection-run="{collection_id}"]').wait_for(
                            timeout=20_000
                        )

                        if source == "urlscan":
                            self.assertEqual(posted_bodies[-1]["source"], "urlscan")
                            self.assertEqual(posted_bodies[-1]["request_budget"], 3)
                            self.assertEqual(posted_bodies[-1]["preset_hours"], 24)
                            self.assertNotIn("start", posted_bodies[-1])
                            self.assertNotIn("end", posted_bodies[-1])
                            self.assertEqual(current["discovery"]["requests"], 2)
                            config = json.loads(current["config_json"])
                            self.assertEqual(datetime.fromisoformat(config["end"].replace(
                                "Z", "+00:00")) - datetime.fromisoformat(
                                    config["start"].replace("Z", "+00:00")), timedelta(hours=24))
                        else:
                            self.assertEqual(posted_bodies[-1]["source"], "vn_collection")
                            self.assertEqual(set(posted_bodies[-1]["strategies"]),
                                             {"domain", "language", "infrastructure", "targets"})
                            self.assertEqual(posted_bodies[-1]["target_terms"], ["Example Service"])
                            self.assertEqual(current["discovery"]["strategies"],
                                             ["domain", "language", "infrastructure", "targets"])

                        # Refresh the active task list from the real API before
                        # launching the next source in this isolated browser.
                        page.goto(self.base + "/?page=collection", wait_until="domcontentloaded")
                        page.locator("#launch").wait_for()
                        page.locator("#launch [type=submit]:not([disabled])").wait_for(
                            timeout=10_000
                        )

                    self.assertEqual(len(posted_bodies), 2)
                    self.assertEqual(page_errors, [])
            finally:
                page_gate.set()
                browser.close()
                fixture_server.shutdown()
                fixture_server.server_close()
                fixture_thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
