"""Offline fixture tests for safe_collection.recovery.analyze."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from backend.repositories.ml_artifacts import safe_artifact_path
from scripts.safe_collection.recovery.analyze import classify_root_cause, valid_http_url


class UrlValidationFixtures(unittest.TestCase):
    def test_verified_domain_accepts_its_subdomains_without_network(self):
        result = valid_http_url("https://login.example.com/signin", "example.com")
        self.assertTrue(result["valid"])
        self.assertTrue(result["in_registered_domain"])

    def test_unrelated_redirect_is_out_of_scope(self):
        result = valid_http_url("https://example-login.invalid/", "example.com")
        self.assertTrue(result["valid"])
        self.assertFalse(result["in_registered_domain"])

    def test_non_http_url_is_rejected(self):
        self.assertFalse(valid_http_url("file:///etc/passwd", "example.com")["valid"])


class RootCauseFixtures(unittest.TestCase):
    def classify(self, **overrides):
        defaults = dict(
            status="PARTIAL", reason="artifact_or_evidence_quality_gate_failed",
            http_status=200, navigation_error="", resource_failure=False,
            resource_reasons=[], artifact_issues=[], screenshot_near_blank=False,
            useful_html=True, visible_text=300, text_challenge=False,
            final_outside_domain=False,
        )
        defaults.update(overrides)
        return classify_root_cause(**defaults)

    def test_captcha_is_never_classified_as_retryable_render_failure(self):
        code, group, _ = self.classify(status="CHALLENGE", http_status=403)
        self.assertEqual((code, group), ("E04", "website_access_control"))

    def test_outside_domain_redirect_requires_url_revalidation(self):
        code, group, _ = self.classify(reason="redirect_outside_verified_registered_domain",
                                      final_outside_domain=True)
        self.assertEqual((code, group), ("E03", "url_scope"))

    def test_artifact_resolver_issue_is_separate_from_page_quality(self):
        code, group, _ = self.classify(artifact_issues=["unsafe_resolver_path:page.html"])
        self.assertEqual((code, group), ("E09", "artifact_resolver"))

    def test_resource_policy_failure_is_not_called_empty_content(self):
        code, group, _ = self.classify(resource_failure=True)
        self.assertEqual((code, group), ("E07", "capture_resource_policy"))

    def test_blank_screenshot_with_readable_page_is_screenshot_issue(self):
        code, group, _ = self.classify(screenshot_near_blank=True)
        self.assertEqual((code, group), ("E06", "screenshot_timing"))


class ArtifactResolverFixtures(unittest.TestCase):
    def test_resolver_accepts_file_inside_fixture_root(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "ok.html").write_text("<html>ok</html>", encoding="utf-8")
            self.assertEqual(safe_artifact_path(root, "ok.html"), (root / "ok.html").resolve())

    def test_resolver_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.assertIsNone(safe_artifact_path(root, "../outside.html"))


if __name__ == "__main__":
    unittest.main()
