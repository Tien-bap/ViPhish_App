import csv
import json
import socket
import sqlite3
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts" / "safe_collection"
sys.path.insert(0, str(SCRIPTS))
import plan


FIELDS = [
    "slot_id", "dataset_tier", "candidate_id", "proposed_url", "expected_final_url",
    "registered_domain", "hostname", "verification_status", "verification_evidence",
    "verification_checked_at", "collection_status", "review_status", "slot_status",
    "template_family", "provisional_template_group",
]


def config_data():
    return {
        "capture_enabled": False,
        "database_writes": False,
        "stage_mutations": False,
        "browser": {
            "viewport": {"width": 1280, "height": 720},
            "javascript_enabled": True,
            "accept_downloads": False,
            "custom_user_agent": False,
        },
        "network_policy": {
            "schemes": ["http", "https"],
            "reject_private_loopback_link_local_and_metadata_addresses": True,
            "validate_dns_and_every_redirect_hop": True,
            "stop_on_captcha_or_anti_bot": True,
            "allow_login_or_form_submission": False,
            "allow_downloads": False,
            "proxy_rotation": False,
        },
        "privacy_policy": {
            "store_cookies": False,
            "store_auth_headers": False,
            "redact_sensitive_url_query_values_before_persist": True,
        },
        "quality_gates": {"stage_d_include_automatic": False},
    }


def rows_with_candidates(candidates=None):
    candidates = candidates or {
        "SAFE-A-001": {"candidate_id": "FIX-A", "url": "https://a.example.com/login", "host": "a.example.com", "domain": "example.com", "tier": "A"},
        "SAFE-B-001": {"candidate_id": "FIX-B", "url": "https://b.example.net/help", "host": "b.example.net", "domain": "example.net", "tier": "B"},
        "SAFE-C-001": {"candidate_id": "FIX-C", "url": "https://c.example.org/info", "host": "c.example.org", "domain": "example.org", "tier": "C"},
    }
    rows = []
    for tier in "ABC":
        for index in range(1, 117):
            slot_id = f"SAFE-{tier}-{index:03d}"
            row = {key: "" for key in FIELDS}
            row.update({
                "slot_id": slot_id, "dataset_tier": tier,
                "expected_final_url": "UNKNOWN_NOT_CHECKED",
                "verification_status": "NEEDS_VERIFICATION",
                "verification_checked_at": "2026-12-08",
                "collection_status": "UNFILLED", "review_status": "NOT_REVIEWED",
                "slot_status": "UNFILLED", "template_family": "UNKNOWN_PRECAPTURE",
                "provisional_template_group": "UNKNOWN",
            })
            item = candidates.get(slot_id)
            if item:
                row.update({
                    "candidate_id": item["candidate_id"], "proposed_url": item["url"],
                    "registered_domain": item["domain"], "hostname": item["host"],
                    "verification_status": item.get("status", "VERIFIED_FUNCTION"),
                    "verification_evidence": "offline fixture source reference",
                    "collection_status": "PLANNED_NOT_CAPTURED", "review_status": "NOT_REVIEWED",
                    "slot_status": "CANDIDATE_ASSIGNED", "provisional_template_group": "fixture",
                })
            rows.append(row)
    return rows


def write_fixture(tmp_path, rows=None, config=None):
    manifest = tmp_path / "manifest.csv"
    with manifest.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows if rows is not None else rows_with_candidates())
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(config if config is not None else config_data()), encoding="utf-8")
    return manifest, config_path


def test_offline_dry_run_is_inert_and_checks_laminar_tiers(tmp_path, monkeypatch, capsys):
    manifest, config = write_fixture(tmp_path)
    before = {p.name for p in tmp_path.iterdir()}
    calls = {"dns": 0, "db": 0}
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: calls.__setitem__("dns", calls["dns"] + 1))
    original_connect = sqlite3.connect
    def connect(*args, **kwargs):
        calls["db"] += 1
        return original_connect(*args, **kwargs)
    monkeypatch.setattr(sqlite3, "connect", connect)

    assert plan.main(["--dry-run", "--manifest", str(manifest), "--config", str(config)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["manifest_rows"] == 348
    assert result["assigned_verified_candidate_counts_by_addition_tier"] == {"A": 1, "B": 1, "C": 1}
    assert [row["candidate_ids"] for row in result["cumulative_datasets"]] == [["FIX-A"], ["FIX-A", "FIX-B"], ["FIX-A", "FIX-B", "FIX-C"]]
    assert result["network_used"] is False
    assert result["database_opened"] is False
    assert result["browser_started"] is False
    assert result["artifacts_created"] is False
    assert result["actual_template_family_quota"] == "NOT_ASSESSABLE_PRECAPTURE"
    assert calls == {"dns": 0, "db": 0}
    assert {p.name for p in tmp_path.iterdir()} == before


def test_duplicate_url_and_candidate_are_rejected(tmp_path):
    candidates = {
        "SAFE-A-001": {"candidate_id": "DUP", "url": "https://a.example.com/one", "host": "a.example.com", "domain": "example.com", "tier": "A"},
        "SAFE-B-001": {"candidate_id": "DUP", "url": "https://a.example.com/one", "host": "a.example.com", "domain": "example.com", "tier": "B"},
    }
    manifest, config = write_fixture(tmp_path, rows_with_candidates(candidates))
    with pytest.raises(plan.PlanError, match="duplicate candidate_id"):
        plan.validate_manifest(manifest, plan.read_config(config))


def test_quota_uses_cumulative_target_cap(tmp_path):
    candidates = {}
    for index in range(1, 13):
        host = f"h{index}.example.com"
        candidates[f"SAFE-A-{index:03d}"] = {
            "candidate_id": f"A{index}", "url": f"https://{host}/p{index}",
            "host": host, "domain": "example.com", "tier": "A",
        }
    manifest, config = write_fixture(tmp_path, rows_with_candidates(candidates))
    with pytest.raises(plan.PlanError, match="registered_domain quota 11"):
        plan.validate_manifest(manifest, plan.read_config(config))


def test_deferred_or_blocked_url_cannot_be_assigned(tmp_path):
    candidates = {
        "SAFE-A-001": {"candidate_id": "HOLD", "url": "https://a.example.com/", "host": "a.example.com", "domain": "example.com", "tier": "A", "status": "DEFERRED"},
    }
    manifest, config = write_fixture(tmp_path, rows_with_candidates(candidates))
    with pytest.raises(plan.PlanError, match="non-verified status"):
        plan.validate_manifest(manifest, plan.read_config(config))


def test_url_credentials_and_malformed_syntax_are_rejected(tmp_path):
    candidates = {
        "SAFE-A-001": {"candidate_id": "BAD", "url": "https://user:pass@example.com/", "host": "example.com", "domain": "example.com", "tier": "A"},
    }
    manifest, config = write_fixture(tmp_path, rows_with_candidates(candidates))
    with pytest.raises(plan.PlanError, match="user information"):
        plan.validate_manifest(manifest, plan.read_config(config))


def test_context_configuration_is_bounded_and_keeps_safe_defaults():
    from backend.modules.collection.playwright.context import browser_context_options

    options = browser_context_options({
        "viewport_width": 1280, "viewport_height": 720,
        "locale": "vi-VN", "timezone_id": "Asia/Ho_Chi_Minh", "device_scale_factor": 1,
    })
    assert options["viewport"] == {"width": 1280, "height": 720}
    assert options["locale"] == "vi-VN"
    assert options["timezone_id"] == "Asia/Ho_Chi_Minh"
    assert options["device_scale_factor"] == 1.0
    assert options["ignore_https_errors"] is False
    assert options["accept_downloads"] is False
    assert options["service_workers"] == "block"
    assert "user_agent" not in options
    with pytest.raises(ValueError, match="Invalid Playwright locale"):
        browser_context_options({"viewport_width": 1280, "viewport_height": 720, "locale": "../bad"})


def test_offline_capture_bundle_is_sanitized_and_atomic(tmp_path):
    from backend.modules.collection.playwright.artifacts import Bundle
    from backend.modules.collection.playwright.safe_storage import publish_safe_bundle, redact_url, sanitize_artifact

    root = tmp_path / "safe-staging"
    bundle = Bundle(root, 1001)
    page = b'''<!doctype html><html><body><form action="/go?csrf=CSRF_SECRET&lang=vi"><input type="hidden" name="token" value="INPUT_SECRET"><script>const data={"csrfToken":"SCRIPT_SECRET","next":"https://example.com/?access_token=URL_SECRET"};</script><p>token=TEXT_SECRET</p></form></body></html>'''
    dom = json.dumps({"inputs": [{"value": "DOM_SECRET", "name": "email"}], "links": [{"href": "https://example.com/?sessionid=DOM_URL_SECRET"}]}).encode()
    bundle.write("page.html", page, 10000)
    bundle.write("dom.json", dom, 10000)
    bundle.write("text.txt", b"Sign in: code=TEXT_CODE_SECRET", 10000)
    bundle.write("screenshot.png", b"offline-fixture-png", 10000)

    published = publish_safe_bundle(bundle, "safe-test-001", {
        "candidate_id": "FIXTURE", "final_url": "https://example.com/?token=META_SECRET&lang=en",
    })
    capture_dir = Path(published["directory"])
    assert capture_dir.is_dir()
    assert (capture_dir / "capture.json").is_file()
    all_text = "".join(path.read_text(encoding="utf-8", errors="ignore") for path in capture_dir.iterdir() if path.suffix in {".html", ".json", ".txt"})
    for secret in ("CSRF_SECRET", "INPUT_SECRET", "SCRIPT_SECRET", "URL_SECRET", "TEXT_SECRET", "DOM_SECRET", "DOM_URL_SECRET", "TEXT_CODE_SECRET", "META_SECRET"):
        assert secret not in all_text
    capture = json.loads((capture_dir / "capture.json").read_text(encoding="utf-8"))
    assert capture["artifact_alignment"].startswith("ALL_FILES_IN_THIS_BUNDLE")
    assert set(capture["artifacts"]) == {"page.html", "dom.json", "text.txt", "screenshot.png"}
    assert capture["artifacts"]["page.html"]["sha256"]
    assert sanitize_artifact("page.html", b'<input value="hidden">') == b'<input>'

    sanitized_url = redact_url("https://example.com/reset/AbCdEfghij12345678901234567890?token=URL_SECRET&lang=vi")
    assert "URL_SECRET" not in sanitized_url
    assert "AbCdEfghij12345678901234567890" not in sanitized_url
    assert "example.com/reset/" in sanitized_url
    assert "lang=vi" in sanitized_url
    credential_url = redact_url("https://user:PASS_SECRET@example.com:8443/page")
    assert "user" not in credential_url and "PASS_SECRET" not in credential_url
    assert "example.com:8443/page" in credential_url
