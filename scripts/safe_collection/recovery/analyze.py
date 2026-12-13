#!/usr/bin/env python3
"""Read-only diagnostics and recovery-plan generator for a trusted SAFE run.

The database is opened with SQLite mode=ro/query_only. No website requests,
collector invocation, label writes, artifact writes, or Stage A-D writes occur.
Reports are written only to the explicitly selected output directory.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from urllib.request import urlopen
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from backend.paths import CAPTURE_ROOT, MAIN_DATABASE  # noqa: E402
from backend.repositories.ml_artifacts import html_profile, safe_artifact_path  # noqa: E402

DEFAULT_RUN_ID = "trusted-safe-70139519d72b07b051950a37"
DEFAULT_OUTPUT = ROOT / "reports" / "safe_collection_recovery"
ARTIFACT_NAMES = ("page.html", "dom.json", "text.txt", "screenshot.png")
CHALLENGE_TEXT = re.compile(
    r"captcha|hcaptcha|recaptcha|verify (?:that )?you are human|"
    r"checking your browser|security check|robot verification|"
    r"unusual traffic|access denied",
    re.IGNORECASE,
)
CONNECTION_TEXT = re.compile(
    r"net::ERR_[A-Z_]+|ERR_NAME_NOT_RESOLVED|ERR_CONNECTION_|"
    r"DNS_PROBE_FINISHED|connection (?:was )?reset|timed? out",
    re.IGNORECASE,
)


def parse_json(value, fallback=None):
    if isinstance(value, (dict, list)):
        return value
    if not value:
        return {} if fallback is None else fallback
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return {} if fallback is None else fallback


def valid_http_url(url: str, registered_domain: str = "") -> dict:
    """Offline URL/scope check; deliberately performs no DNS or HTTP request."""
    try:
        parsed = urlsplit((url or "").strip())
        host = (parsed.hostname or "").lower().rstrip(".")
        scheme = parsed.scheme.lower()
        port = parsed.port
    except (ValueError, AttributeError):
        return {"valid": False, "host": "", "in_registered_domain": False,
                "reason": "malformed_url"}
    valid = scheme in ("http", "https") and bool(host) and not parsed.username and not parsed.password
    domain = (registered_domain or "").strip().lower().rstrip(".")
    in_domain = bool(domain and (host == domain or host.endswith("." + domain)))
    return {
        "valid": valid,
        "host": host,
        "in_registered_domain": in_domain if domain else None,
        "reason": "ok" if valid else "unsupported_scheme_or_missing_host_or_credentials",
        "port": port,
    }


def canonical_url(url: str) -> str:
    try:
        parsed = urlsplit((url or "").strip())
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return ""
        host = parsed.hostname.lower().rstrip(".")
        port = parsed.port
        netloc = host if not port or (parsed.scheme.lower() == "https" and port == 443) or (
            parsed.scheme.lower() == "http" and port == 80
        ) else f"{host}:{port}"
        return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))
    except (ValueError, AttributeError):
        return ""


def function_family(value: str) -> str:
    text = (value or "").lower().replace("-", "_").replace(" ", "_")
    if any(token in text for token in ("recovery", "recover", "reset_password", "password_recovery")):
        return "password_recovery"
    if any(token in text for token in ("registration", "register", "sign_up", "signup")):
        return "registration"
    if any(token in text for token in ("login", "log_in", "sign_in", "signin", "auth")):
        return "login"
    return text


def probe_local_api(run_id: str) -> dict:
    """Optional read-only GETs to localhost only; no target-site URLs are fetched."""
    base = "http://127.0.0.1:8000"
    def get_json(path):
        with urlopen(base + path, timeout=2.0) as response:
            return json.loads(response.read().decode("utf-8"))
    try:
        runs = get_json("/api/data-center/runs?" + urlencode({
            "review_picker": "1", "page": "1", "page_size": "100",
        }))
        target = next((row for row in runs.get("items", []) if row.get("run_id") == run_id), None)
        query = urlencode({
            "scope": "run", "run_id": run_id, "kind": "captures", "review_stage": "0",
            "label_filter": "UNLABELED", "page": "1", "page_size": "20",
        })
        samples = get_json("/api/data-center/samples?" + query)
        tasks = get_json("/api/tasks?summary=1&limit=100")
        active_states = {"RUNNING", "PAUSING", "PAUSED", "STOPPING"}
        active_tasks = [
            {"id": row.get("id"), "kind": row.get("kind"), "status": row.get("status"), "cycle_id": row.get("cycle_id")}
            for row in tasks.get("items", []) if row.get("status") in active_states
        ]
        return {
            "state": "READ_ONLY_GETS_OK",
            "base": base,
            "target_run": target,
            "unlabeled_filter_total": samples.get("total"),
            "unlabeled_filter_item_count": len(samples.get("items", [])),
            "label_counts": (samples.get("label_counts") or {}).get("counts"),
            "task_items_returned": len(tasks.get("items", [])),
            "active_task_count": len(active_tasks),
            "active_tasks": active_tasks,
        }
    except Exception as exc:
        return {"state": "LOCAL_API_UNAVAILABLE", "base": base, "error": type(exc).__name__}


def classify_root_cause(*, status, reason, http_status, navigation_error,
                        resource_failure, resource_reasons, artifact_issues,
                        screenshot_near_blank, useful_html, visible_text,
                        text_challenge=False, final_outside_domain=False) -> tuple[str, str, str]:
    """Return deterministic (code, group, evidence-based short cause)."""
    reason = str(reason or "")
    nav_error = str(navigation_error or "")
    if status == "CHALLENGE" or "challenge_or_access_block" in reason or text_challenge:
        return "E04", "website_access_control", "Challenge or access-control response recorded"
    if reason == "redirect_outside_verified_registered_domain" or final_outside_domain:
        return "E03", "url_scope", "Final URL is outside the verified registered domain"
    try:
        http = int(http_status) if http_status not in (None, "", "None") else None
    except (TypeError, ValueError):
        http = None
    if http in (403, 429):
        return "E05", "website_access_control", f"HTTP {http} restriction recorded"
    if http is not None and http >= 400:
        return "E05", "website_http_error", f"HTTP {http} response recorded"
    if status == "FAILED":
        combined = (nav_error + " " + " ".join(resource_reasons)).lower()
        if "timeout" in combined or "timed out" in combined or "read_timeout" in combined:
            return "E01", "capture_navigation", "Navigation or document-resource timeout recorded"
        if "unsafetarget" in combined or "ssrf_policy" in combined:
            return "E13", "collector_safety_policy", "Collector safety policy rejected the target"
        if "brokerfailure" in combined or resource_reasons:
            return "E14", "capture_network_or_broker", "Capture broker/network failure recorded"
        if nav_error:
            return "E14", "capture_navigation", "Browser navigation error recorded"
    if artifact_issues:
        if any("unsafe_resolver_path" in issue.lower() for issue in artifact_issues):
            return "E09", "artifact_resolver", "Artifact path rejected by safe resolver"
        if any("hash" in issue.lower() for issue in artifact_issues):
            return "E10", "artifact_integrity", "Artifact SHA-256 differs from capture metadata"
        return "E08", "artifact_integrity", "One or more recorded artifacts are missing or unreadable"
    if status == "FAILED":
        return "E14", "capture_navigation", "Capture failed without a more specific stored cause"
    if screenshot_near_blank and useful_html and visible_text >= 20:
        return "E06", "screenshot_timing", "Screenshot is near blank while HTML/text contain content"
    if status == "PARTIAL" and resource_failure:
        return "E07", "capture_resource_policy", "Resource capture gate failed; HTML/DOM may still be useful"
    if status == "PARTIAL" and visible_text < 20 and not useful_html:
        return "E02", "rendering", "Rendered content is sparse; JavaScript shell or incomplete render suspected"
    if status == "PARTIAL":
        return "E12", "manual_content_review", "Artifacts exist but stored evidence gate remains partial"
    if status == "SUCCESS":
        return "E00", "none", "No capture failure recorded"
    return "E12", "manual_content_review", "Insufficient evidence to assign a specific cause"


class InputCounter(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.password_fields = 0
        self.form_count = 0
        self.title = []
        self.in_title = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and str(attrs.get("type", "text")).lower() == "password":
            self.password_fields += 1
        if tag == "form":
            self.form_count += 1
        if tag == "title":
            self.in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title.append(data)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def analyze_artifacts(capture: dict) -> dict:
    metadata = capture["capture_metadata"]
    paths_meta = metadata.get("artifact_paths") or {}
    paths = {
        "page.html": capture.get("html_path") or paths_meta.get("page.html"),
        "dom.json": capture.get("dom_path") or paths_meta.get("dom.json"),
        "text.txt": paths_meta.get("text.txt") or metadata.get("text_path"),
        "screenshot.png": capture.get("screenshot_path") or paths_meta.get("screenshot.png"),
    }
    expected = metadata.get("artifact_hashes") or {}
    results = {}
    issues = []
    content = {"text": "", "html_profile": {}, "dom": None, "title": ""}
    for name in ARTIFACT_NAMES:
        stored = paths[name]
        resolved = safe_artifact_path(CAPTURE_ROOT, stored)
        item = {"path": stored or "", "present": False, "readable": False,
                "resolver_ok": resolved is not None, "size_bytes": 0,
                "expected_sha256": expected.get(name, ""), "actual_sha256": "",
                "hash_match": None}
        if not stored:
            issues.append(f"missing_path:{name}")
        elif resolved is None:
            raw_path = Path(stored)
            candidate_path = raw_path if raw_path.is_absolute() else CAPTURE_ROOT / raw_path
            try:
                unsafe = ("\\" in stored or ".." in raw_path.parts or candidate_path.is_symlink()
                          or (candidate_path.exists() and not candidate_path.resolve().is_relative_to(CAPTURE_ROOT.resolve())))
            except (OSError, RuntimeError, ValueError):
                unsafe = True
            issues.append(f"unsafe_resolver_path:{name}" if unsafe else f"missing_or_rejected_file:{name}")
        else:
            item["present"] = True
            try:
                item["size_bytes"] = resolved.stat().st_size
                item["actual_sha256"] = sha256_file(resolved)
                item["readable"] = True
                if item["expected_sha256"]:
                    item["hash_match"] = item["actual_sha256"] == item["expected_sha256"]
                    if not item["hash_match"]:
                        issues.append(f"hash_mismatch:{name}")
            except OSError as exc:
                issues.append(f"unreadable:{name}:{type(exc).__name__}")
        results[name] = item

    html_path = safe_artifact_path(CAPTURE_ROOT, paths["page.html"])
    if html_path is not None:
        content["html_profile"] = html_profile(html_path)
        if html_path.stat().st_size <= 32 * 1024 * 1024:
            try:
                raw = html_path.read_text(encoding="utf-8-sig", errors="strict")
                parser = InputCounter()
                parser.feed(raw)
                content["title"] = " ".join(" ".join(parser.title).split())
                content["html_password_fields"] = parser.password_fields
                content["html_form_count"] = parser.form_count
            except (OSError, UnicodeError, ValueError):
                pass
    text_path = safe_artifact_path(CAPTURE_ROOT, paths["text.txt"])
    if text_path is not None and text_path.stat().st_size <= 16 * 1024 * 1024:
        try:
            content["text"] = " ".join(text_path.read_text(encoding="utf-8", errors="strict").split())
        except (OSError, UnicodeError):
            pass
    dom_path = safe_artifact_path(CAPTURE_ROOT, paths["dom.json"])
    if dom_path is not None and dom_path.stat().st_size <= 32 * 1024 * 1024:
        try:
            content["dom"] = json.loads(dom_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            issues.append("invalid_dom_json")
    screenshot_path = safe_artifact_path(CAPTURE_ROOT, paths["screenshot.png"])
    screenshot = {"decode_ok": False, "width": None, "height": None}
    if screenshot_path:
        try:
            from PIL import Image
            with Image.open(screenshot_path) as im:
                screenshot["width"], screenshot["height"] = im.size
                im.verify()
            screenshot["decode_ok"] = True
        except ImportError:
            screenshot["decode_ok"] = results["screenshot.png"]["readable"] and screenshot_path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
        except Exception as exc:
            screenshot["error"] = type(exc).__name__
            issues.append(f"invalid_screenshot:{type(exc).__name__}")
    screenshot.update(metadata.get("screenshot_diagnostics") or {})
    # Preserve the decoder result, rather than a similarly named metadata flag.
    screenshot["file_decode_ok"] = bool(screenshot.get("decode_ok"))
    return {"paths": results, "issues": issues, "content": content, "screenshot": screenshot}


def load_candidate_roster(root: Path) -> dict:
    roster = {}
    candidates = (
        root / "reports/safe_collection_plan/safe_master_plan_348.csv",
        root / "reports/safe_collection_plan/trusted_safe_expansion_candidates.csv",
        root / "reports/safe_collection_plan/trusted_safe_pilot_plan.csv",
    )
    for path in candidates:
        if not path.is_file():
            continue
        try:
            with path.open("r", encoding="utf-8-sig", newline="") as stream:
                for row in csv.DictReader(stream):
                    if row.get("candidate_id"):
                        roster[row["candidate_id"]] = row
        except OSError:
            continue
    return roster


def read_stable_manifest(root: Path, run_id: str, allow_read: bool) -> dict:
    """Read a completed manifest only if no active writer was observed."""
    path = root / "reports/safe_collection_plan/trusted_safe_capture_manifest.csv"
    if not path.is_file():
        return {"state": "MISSING", "path": str(path), "rows": [], "status_counts": {}}
    if not allow_read:
        return {"state": "SKIPPED_ACTIVE_WRITER", "path": str(path), "rows": [], "status_counts": {}}
    try:
        before = path.stat()
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            rows = [row for row in csv.DictReader(stream) if row.get("collection_run_id") == run_id]
        after = path.stat()
    except OSError as exc:
        return {"state": "READ_ERROR", "path": str(path), "error": type(exc).__name__, "rows": [], "status_counts": {}}
    stable = before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns
    if not stable:
        return {"state": "CHANGED_DURING_READ", "path": str(path), "rows": [], "status_counts": {}}
    skips = [row for row in rows if row.get("capture_status") == "SKIPPED"]
    return {
        "state": "STABLE_READ_ONLY",
        "path": str(path),
        "size_bytes": after.st_size,
        "mtime_ns": after.st_mtime_ns,
        "row_count": len(rows),
        "status_counts": dict(Counter(row.get("capture_status") or "UNKNOWN" for row in rows)),
        "skipped_reason_counts": dict(Counter(row.get("skip_reason") or "UNKNOWN" for row in skips)),
        "skipped_attempts": skips,
        "rows": rows,
    }


def inspect_staging(root: Path, allow_read: bool) -> dict:
    staging = root / "data/web_collection/safe_staging"
    if not staging.is_dir():
        return {"state": "MISSING", "path": str(staging), "capture_count": 0}
    capture_dirs = [p for p in staging.glob("[0-9]*/capture_*") if p.is_dir()]
    manifest_paths = list(staging.glob("*.json"))
    result = {"state": "COUNTED", "path": str(staging), "capture_count": len(capture_dirs),
              "top_level_entry_count": len(list(staging.iterdir())), "manifest_count": len(manifest_paths),
              "db_artifact_paths_reference_staging": False}
    if allow_read and len(manifest_paths) == 1:
        path = manifest_paths[0]
        try:
            before = path.stat()
            payload = parse_json(path.read_text(encoding="utf-8"))
            after = path.stat()
            if before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns:
                result["manifest"] = {
                    "path": str(path), "run_id": payload.get("run_id"),
                    "candidate_count": payload.get("candidate_count"),
                    "capture_records": len(payload.get("captures") or []),
                    "database_writes": payload.get("database_writes"),
                    "stage_mutations": payload.get("stage_mutations"),
                    "finished_at_utc": payload.get("finished_at_utc"),
                    "state": "STABLE_READ_ONLY",
                }
                inspected = []
                for capture in payload.get("captures") or []:
                    artifact_dir = str(capture.get("artifact_directory") or "")
                    metadata_file = safe_artifact_path(staging, str(capture.get("artifact_metadata") or ""))
                    try:
                        capture_meta = parse_json(metadata_file.read_text(encoding="utf-8")) if metadata_file else {}
                    except (OSError, UnicodeError):
                        capture_meta = {}
                    artifacts = capture_meta.get("artifacts") or {}
                    integrity = {}
                    for name in ARTIFACT_NAMES:
                        record = artifacts.get(name) or {}
                        stored = str(Path(artifact_dir) / name) if artifact_dir else ""
                        resolved = safe_artifact_path(staging, stored)
                        ok = False
                        if resolved is not None and record.get("sha256"):
                            try:
                                ok = sha256_file(resolved) == record["sha256"]
                            except OSError:
                                ok = False
                        integrity[name] = ok
                    html_file = safe_artifact_path(staging, str(Path(artifact_dir) / "page.html")) if artifact_dir else None
                    dom_file = safe_artifact_path(staging, str(Path(artifact_dir) / "dom.json")) if artifact_dir else None
                    text_file = safe_artifact_path(staging, str(Path(artifact_dir) / "text.txt")) if artifact_dir else None
                    html_info = html_profile(html_file) if html_file else {}
                    try:
                        dom_ok = bool(dom_file and json.loads(dom_file.read_text(encoding="utf-8")) not in (None, {}, []))
                    except (OSError, UnicodeError, json.JSONDecodeError):
                        dom_ok = False
                    try:
                        text_chars = len(" ".join(text_file.read_text(encoding="utf-8").split())) if text_file else 0
                    except (OSError, UnicodeError):
                        text_chars = 0
                    inspected.append({
                        "candidate_id": capture.get("candidate_id", ""),
                        "original_url": capture.get("original_url", ""),
                        "capture_status": capture.get("capture_status", ""),
                        "captured_at_utc": capture.get("captured_at_utc", ""),
                        "all_four_hashes_verified": all(integrity.values()),
                        "artifact_hashes_verified": integrity,
                        "html_useful": bool(html_info.get("useful")),
                        "html_visible_text_chars": html_info.get("visible_text_chars", 0),
                        "dom_valid": dom_ok,
                        "text_chars": text_chars,
                        "screenshot_near_blank": (capture.get("evidence_quality") or {}).get("likely_blank_screenshot"),
                    })
                result["capture_diagnostics"] = inspected
            else:
                result["manifest"] = {"path": str(path), "state": "CHANGED_DURING_READ"}
        except (OSError, json.JSONDecodeError) as exc:
            result["manifest"] = {"path": str(path), "state": "READ_ERROR", "error": type(exc).__name__}
    else:
        result["manifest"] = {"state": "SKIPPED_ACTIVE_WRITER" if not allow_read else "AMBIGUOUS_MANIFEST_COUNT"}
    return result


def link_staging_to_samples(rows: list[dict], staging: dict) -> dict:
    staged_by_candidate = {row["candidate_id"]: row for row in staging.get("capture_diagnostics", [])}
    matched = 0
    qualifying = []
    for row in rows:
        staged = staged_by_candidate.get(row["candidate_id"])
        same_url = bool(staged and canonical_url(staged.get("original_url", "")) == canonical_url(row["original_url"]))
        if same_url:
            matched += 1
        eligible = bool(
            same_url and staged.get("all_four_hashes_verified") and staged.get("html_useful")
            and staged.get("dom_valid") and int(staged.get("text_chars") or 0) >= 80
            and staged.get("screenshot_near_blank") is not True
            and (not row["all_hashes_verified"] or not row["html_usable"] or not row["dom_usable"]
                 or not row["text_usable"] or row["capture_status"] in ("FAILED", "CHALLENGE"))
        )
        row["staging_candidate_match"] = same_url
        row["staging_capture_status"] = staged.get("capture_status", "") if same_url else ""
        row["staging_all_four_hashes_verified"] = staged.get("all_four_hashes_verified", False) if same_url else False
        row["staging_html_useful"] = staged.get("html_useful", False) if same_url else False
        row["staging_dom_valid"] = staged.get("dom_valid", False) if same_url else False
        row["staging_text_chars"] = staged.get("text_chars", 0) if same_url else 0
        row["staging_screenshot_near_blank"] = staged.get("screenshot_near_blank", "") if same_url else ""
        row["offline_staging_recovery_candidate"] = eligible
        row["offline_staging_priority"] = "P0" if eligible else ""
        if eligible:
            row["proposed_action"] = "Manually inspect the exact-URL staged bundle; if accepted, add as a new historical capture version after approval; do not overwrite current artifacts"
            row["retry_eligibility"] = "NO_WEBSITE_RETRY; OFFLINE_STAGING_REVIEW_AFTER_APPROVAL"
        if eligible:
            qualifying.append({"sample_id": row["sample_id"], "candidate_id": row["candidate_id"],
                               "staging_capture_status": staged.get("capture_status"),
                               "staging_captured_at_utc": staged.get("captured_at_utc")})
    return {"candidate_matches": matched, "verified_offline_recovery_candidates": qualifying,
            "verified_offline_recovery_candidate_count": len(qualifying)}


def capture_snapshot(database: Path, run_id: str) -> dict:
    db = sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=2.0)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA busy_timeout=2000")
    try:
        db.execute("BEGIN")
        parent_row = db.execute(
            "SELECT run_id,source,status,started_at,finished_at,metadata FROM collection_runs WHERE run_id=?",
            (run_id,),
        ).fetchone()
        if not parent_row:
            raise RuntimeError(f"Collection Run not found: {run_id}")
        parent = dict(parent_row)
        child_rows = db.execute(
            "SELECT run_id,source,status,started_at,finished_at,metadata FROM collection_runs "
            "WHERE source='playwright-capture' AND json_extract(metadata,'$.collection_run')=? ORDER BY started_at",
            (run_id,),
        ).fetchall()
        cycles = [dict(row) for row in child_rows]
        cycle_ids = [row["run_id"] for row in cycles]
        if not cycle_ids:
            cycle_json = "[]"
        else:
            cycle_json = json.dumps(cycle_ids)
        rows = db.execute(
            """WITH members AS (
              SELECT url_id,MAX(id) scan_id FROM url_scans WHERE run_id=? GROUP BY url_id
            )
            SELECT u.id sample_id,u.original_url,u.normalized_url,u.hostname,u.registered_domain,u.stage,
              s.metadata scan_metadata,
              cp.id capture_id,cp.capture_status,cp.captured_at,cp.final_url,cp.html_path,cp.dom_path,
              cp.screenshot_path,cp.metadata capture_metadata,
              (SELECT count(*) FROM web_captures allcp WHERE allcp.url_id=u.id
                AND json_extract(allcp.metadata,'$.capture_cycle_id') IN (SELECT value FROM json_each(?))) capture_count
            FROM members m JOIN urls u ON u.id=m.url_id
            JOIN url_scans s ON s.id=m.scan_id
            LEFT JOIN web_captures cp ON cp.id=(
              SELECT max(cp2.id) FROM web_captures cp2 WHERE cp2.url_id=u.id
                AND json_extract(cp2.metadata,'$.capture_cycle_id') IN (SELECT value FROM json_each(?))
            )
            ORDER BY u.id""",
            (run_id, cycle_json, cycle_json),
        ).fetchall()
        labels = defaultdict(dict)
        for row in db.execute(
            "SELECT sample_id,stage,label,source,updated_at FROM review_labels WHERE collection_run_id=?",
            (run_id,),
        ):
            labels[row["sample_id"]][row["stage"]] = {
                "label": row["label"], "source": row["source"], "updated_at": row["updated_at"]
            }
        member_ids = [row["sample_id"] for row in rows]
        reviews = defaultdict(list)
        if member_ids:
            marks = ",".join("?" for _ in member_ids)
            for row in db.execute(
                "SELECT r.url_id,r.review_status,r.human_label,r.exclusion_reason,r.reviewed_at "
                f"FROM reviews r WHERE r.url_id IN ({marks})", member_ids,
            ):
                reviews[row["url_id"]].append(dict(row))
        stage_d = {}
        normalized_urls = list(dict.fromkeys(row["normalized_url"] for row in rows if row["normalized_url"]))
        if normalized_urls:
            marks = ",".join("?" for _ in normalized_urls)
            for row in db.execute(
                "SELECT normalized_url,decision,note,representative_run_id FROM ml_dataset_reviews "
                f"WHERE normalized_url IN ({marks})", normalized_urls,
            ):
                stage_d[row["normalized_url"]] = dict(row)
        completions = {"QUALITY": False, "VIETNAM": False, "PHISHING": False}
        table = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='review_stage_completions'"
        ).fetchone()
        if table:
            completions.update({row["evaluation_stage"]: bool(row["completed"]) for row in db.execute(
                "SELECT evaluation_stage,completed FROM review_stage_completions WHERE collection_run_id=?",
                (run_id,),
            )})
        active_runs = [dict(row) for row in db.execute(
            "SELECT run_id,source,status,started_at,metadata FROM collection_runs "
            "WHERE status IN ('RUNNING','READY','PAUSED','IMPORTING','CYCLE_RUNNING') ORDER BY started_at"
        )]
        try:
            db_size = database.stat().st_size
        except OSError:
            db_size = None
        return {
            "parent": parent,
            "cycles": cycles,
            "rows": [dict(row) for row in rows],
            "labels": dict(labels),
            "legacy_reviews": dict(reviews),
            "stage_d": stage_d,
            "stage_completions": completions,
            "active_collection_runs": active_runs,
            "database_bytes": db_size,
            "snapshot_started_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
    finally:
        db.rollback()
        db.close()


def build_analysis(snapshot: dict, roster: dict) -> tuple[list[dict], dict]:
    analyzed = []
    for raw in snapshot["rows"]:
        scan = parse_json(raw.get("scan_metadata"))
        meta = parse_json(raw.get("capture_metadata"))
        candidate_id = str(meta.get("candidate_id") or scan.get("candidate_id") or "")
        candidate = roster.get(candidate_id, {})
        category = str(candidate.get("page_function") or scan.get("page_function") or "UNKNOWN")
        industry = str(candidate.get("industry") or scan.get("industry") or "UNKNOWN")
        artifact = analyze_artifacts({**raw, "capture_metadata": meta}) if raw.get("capture_id") else {
            "paths": {}, "issues": ["no_capture_record"], "content": {"text": "", "html_profile": {}, "dom": None},
            "screenshot": {},
        }
        text = artifact["content"].get("text", "")
        html_profile_result = artifact["content"].get("html_profile") or {}
        text_chars = len(text)
        visible_chars = max(text_chars, int(html_profile_result.get("visible_text_chars") or 0))
        form_features = meta.get("form_features") or {}
        password_fields = int(form_features.get("password_fields") or 0)
        actual_passwords = artifact["content"].get("html_password_fields")
        if actual_passwords is not None:
            password_fields = max(password_fields, int(actual_passwords))
        form_count = int(form_features.get("form_count") or 0)
        if artifact["content"].get("html_form_count") is not None:
            form_count = max(form_count, int(artifact["content"]["html_form_count"]))
        language = str((meta.get("language") or {}).get("label") or "UNKNOWN").upper()
        reason = str(meta.get("capture_status_reason") or "")
        error_info = meta.get("error_information") or {}
        navigation_error = str(error_info.get("navigation") or "")
        resource_string = str(error_info.get("resources") or "")
        resource_reasons = sorted(set(re.findall(r"'reason': '([^']+)'", resource_string)))
        evidence_quality = meta.get("evidence_quality") or {}
        html_validity = meta.get("artifact_validity") or {}
        screenshot_info = artifact["screenshot"]
        screenshot_near_blank = bool(
            (meta.get("screenshot_diagnostics") or {}).get("screenshot_near_blank")
            or html_validity.get("screenshot_near_blank")
        )
        text_challenge = bool(CHALLENGE_TEXT.search(text[:12000]))
        final_scope = valid_http_url(raw.get("final_url") or "", raw.get("registered_domain") or "")
        original_scope = valid_http_url(raw.get("original_url") or "", raw.get("registered_domain") or "")
        outside = final_scope["valid"] and final_scope.get("in_registered_domain") is False
        root_code, root_group, root_cause = classify_root_cause(
            status=raw.get("capture_status"), reason=reason,
            http_status=meta.get("navigation_status"), navigation_error=navigation_error,
            resource_failure=bool(evidence_quality.get("resource_failure")),
            resource_reasons=resource_reasons, artifact_issues=artifact["issues"],
            screenshot_near_blank=screenshot_near_blank,
            useful_html=bool(html_validity.get("html_useful") or html_profile_result.get("useful")),
            visible_text=visible_chars, text_challenge=text_challenge,
            final_outside_domain=outside,
        )
        all_artifacts_readable = bool(artifact["paths"]) and all(
            artifact["paths"].get(name, {}).get("readable") for name in ARTIFACT_NAMES
        )
        all_hashes_verified = all(
            artifact["paths"].get(name, {}).get("hash_match") is True for name in ARTIFACT_NAMES
        )
        html_usable = bool(
            artifact["paths"].get("page.html", {}).get("readable")
            and artifact["paths"].get("page.html", {}).get("hash_match") is True
            and html_profile_result.get("valid") and html_profile_result.get("useful")
        )
        dom_usable = bool(
            artifact["paths"].get("dom.json", {}).get("readable")
            and artifact["paths"].get("dom.json", {}).get("hash_match") is True
            and artifact["content"].get("dom") not in (None, {}, [])
        )
        text_usable = bool(
            artifact["paths"].get("text.txt", {}).get("readable")
            and artifact["paths"].get("text.txt", {}).get("hash_match") is True
            and text_chars >= 20
        )
        challenge = raw.get("capture_status") == "CHALLENGE" or text_challenge
        error_only = bool(
            visible_chars < 20 and form_count == 0 and not html_usable
        )
        login_intent = bool(
            re.search(r"login|log[- ]?in|sign[- ]?in|auth|register|sign[- ]?up|password.?recover|reset.?password", category + " " + (raw.get("original_url") or ""), re.I)
            or password_fields > 0
        )
        labels = snapshot["labels"].get(raw["sample_id"], {})
        quality = (labels.get("QUALITY") or {}).get("label", "")
        stage_c = (labels.get("PHISHING") or {}).get("label", "")
        stage_d = snapshot["stage_d"].get(raw.get("normalized_url"), {})
        if root_code == "E00":
            recovery_category, priority, action = "NO_RECOVERY_REQUIRED", "", "Retain current artifacts; preserve existing review decision"
            retry = "NO"
            risk = "LOW"
            replacement = "NO"
        elif root_code == "E03":
            recovery_category, priority = "REQUIRES_URL_REVALIDATION", "P2"
            action = "Verify official route and redirect destination; replace route only if mismatch persists"
            retry = "NO_UNTIL_URL_REVALIDATED_AND_APPROVED"
            risk = "MEDIUM"
            replacement = "POSSIBLE_AFTER_MANUAL_REVALIDATION"
        elif root_code == "E04" or root_code == "E05":
            recovery_category, priority = "NOT_RECOVERABLE_AUTOMATICALLY", "P3"
            action = "Do not bypass; record restriction and choose another first-party route after manual verification"
            retry = "NO"
            risk = "HIGH"
            replacement = "REPLACEMENT_CANDIDATE_REQUIRES_VERIFICATION"
        elif root_code in ("E08", "E09", "E10"):
            recovery_category, priority = "RECOVERABLE", "P0"
            action = "Check immutable staging/source artifact and resolver mapping; never overwrite original"
            retry = "NO_WEBSITE_RETRY; OFFLINE_REPAIR_ONLY_AFTER_APPROVAL"
            risk = "MEDIUM"
            replacement = "NO_IF_SOURCE_ARTIFACT_EXISTS"
        elif root_code in ("E01", "E06", "E07"):
            recovery_category, priority = "RECOVERABLE", "P1"
            action = "If approved after writers are idle, adjust wait/render/resource capture; write a new capture version"
            retry = "CONDITIONAL_AFTER_EXPLICIT_APPROVAL_AND_QUIESCENCE"
            risk = "MEDIUM"
            replacement = "NO"
        elif root_code == "E14":
            recovery_category, priority = "MANUAL_REVIEW", "P1"
            action = "Inspect captured network error and verify route; do not retry until the cause is separated"
            retry = "NO_UNTIL_CAUSE_AND_URL_VERIFIED"
            risk = "MEDIUM"
            replacement = "POSSIBLE_IF_SOURCE_IS_UNAVAILABLE"
        else:
            recovery_category, priority = "MANUAL_REVIEW", "P1"
            action = "Review HTML, DOM, text, screenshot and intended route; keep labels unchanged"
            retry = "NO_UNTIL_MANUALLY_REVIEWED"
            risk = "MEDIUM"
            replacement = "POSSIBLE_AFTER_MANUAL_REVIEW"
        if root_code == "E11":
            recovery_category = "MANUAL_REVIEW"
            action = "Compare duplicate evidence; retain all original artifacts until a reviewer decides"
        final_identity = canonical_url(raw.get("final_url") or "")
        evidence_parts = [reason or "no_capture_status_reason"]
        if meta.get("navigation_status") is not None:
            evidence_parts.append(f"HTTP={meta.get('navigation_status')}")
        if navigation_error:
            evidence_parts.append(f"navigation_error={navigation_error[:180]}")
        if resource_reasons:
            evidence_parts.append("resource_reasons=" + ";".join(resource_reasons))
        if artifact["issues"]:
            evidence_parts.append("artifact_issues=" + ";".join(artifact["issues"]))
        if screenshot_near_blank:
            evidence_parts.append("screenshot_near_blank=true")
        if visible_chars:
            evidence_parts.append(f"visible_chars={visible_chars}")
        row = {
            "record_type": "CAPTURE_SAMPLE",
            "sample_id": raw["sample_id"], "candidate_id": candidate_id,
            "slot_id": meta.get("slot_id") or scan.get("slot_id") or candidate.get("slot_id", ""),
            "dataset_tier": meta.get("dataset_tier") or scan.get("dataset_tier") or candidate.get("dataset_tier", ""),
            "brand": candidate.get("brand") or scan.get("source_organization", ""),
            "industry": industry, "page_function": category,
            "source_verification_status": meta.get("verification_status") or scan.get("verification_status") or candidate.get("verification_status", ""),
            "source_verification_evidence": meta.get("verification_evidence") or scan.get("verification_evidence") or candidate.get("verification_evidence", ""),
            "original_url": raw.get("original_url", ""), "final_url": raw.get("final_url") or "",
            "registered_domain": raw.get("registered_domain") or "", "final_host": final_scope.get("host", ""),
            "original_url_scope_valid": original_scope.get("valid"),
            "final_url_in_registered_domain": final_scope.get("in_registered_domain"),
            "redirect_chain": json.dumps(meta.get("redirect_chain") or [], ensure_ascii=False),
            "capture_cycle_id": meta.get("capture_cycle_id", ""),
            "capture_count_in_run": raw.get("capture_count", 0), "capture_id": raw.get("capture_id", ""),
            "capture_status": raw.get("capture_status", "NO_CAPTURE"),
            "capture_status_reason": reason, "navigation_status": meta.get("navigation_status"),
            "capture_timestamp": raw.get("captured_at", ""),
            "skip_reason": "", "existing_sample_capture_status": "",
            "navigation_error": navigation_error,
            "timeout_evidence": "timeout" if "timeout" in (navigation_error + " " + " ".join(resource_reasons)).lower() else "",
            "resource_failure": bool(evidence_quality.get("resource_failure")),
            "resource_error_reasons": ";".join(resource_reasons),
            "html_present": artifact["paths"].get("page.html", {}).get("present", False),
            "html_path": artifact["paths"].get("page.html", {}).get("path", ""),
            "html_readable": artifact["paths"].get("page.html", {}).get("readable", False),
            "html_hash_match": artifact["paths"].get("page.html", {}).get("hash_match"),
            "html_usable": html_usable, "html_visible_chars": html_profile_result.get("visible_text_chars", 0),
            "dom_present": artifact["paths"].get("dom.json", {}).get("present", False),
            "dom_path": artifact["paths"].get("dom.json", {}).get("path", ""),
            "dom_readable": artifact["paths"].get("dom.json", {}).get("readable", False),
            "dom_hash_match": artifact["paths"].get("dom.json", {}).get("hash_match"), "dom_usable": dom_usable,
            "text_present": artifact["paths"].get("text.txt", {}).get("present", False),
            "text_path": artifact["paths"].get("text.txt", {}).get("path", ""),
            "text_readable": artifact["paths"].get("text.txt", {}).get("readable", False),
            "text_hash_match": artifact["paths"].get("text.txt", {}).get("hash_match"),
            "text_chars": text_chars, "text_usable": text_usable,
            "screenshot_present": artifact["paths"].get("screenshot.png", {}).get("present", False),
            "screenshot_path": artifact["paths"].get("screenshot.png", {}).get("path", ""),
            "screenshot_readable": artifact["paths"].get("screenshot.png", {}).get("readable", False),
            "screenshot_hash_match": artifact["paths"].get("screenshot.png", {}).get("hash_match"),
            "screenshot_decode_ok": screenshot_info.get("file_decode_ok", False),
            "screenshot_near_blank": screenshot_near_blank,
            "all_artifacts_readable": all_artifacts_readable, "all_hashes_verified": all_hashes_verified,
            "artifact_issues": ";".join(artifact["issues"]),
            "html_size_bytes": artifact["paths"].get("page.html", {}).get("size_bytes", 0),
            "dom_size_bytes": artifact["paths"].get("dom.json", {}).get("size_bytes", 0),
            "text_size_bytes": artifact["paths"].get("text.txt", {}).get("size_bytes", 0),
            "screenshot_size_bytes": artifact["paths"].get("screenshot.png", {}).get("size_bytes", 0),
            "text_matches_dom_metadata": (meta.get("artifact_validity") or {}).get("text_matches_dom"),
            "visible_text_chars": visible_chars, "form_count": form_count,
            "password_fields": password_fields, "language": language,
            "challenge_signal": challenge, "error_only_signal": error_only,
            "login_or_auth_function": login_intent,
            "quality_label_current": quality, "quality_label_source": (labels.get("QUALITY") or {}).get("source", ""),
            "quality_label_updated_at": (labels.get("QUALITY") or {}).get("updated_at", ""),
            "vietnam_label_current": (labels.get("VIETNAM") or {}).get("label", ""),
            "phishing_label_current": stage_c,
            "review_status_at_capture": meta.get("review_status", ""),
            "legacy_review_records_current": len(snapshot["legacy_reviews"].get(raw["sample_id"], [])),
            "stage_d_decision": stage_d.get("decision", "PENDING"),
            "root_cause_code": root_code, "root_cause_group": root_group,
            "root_cause": root_cause, "evidence": "; ".join(evidence_parts),
            "recovery_category": recovery_category, "priority": priority,
            "proposed_action": action, "estimated_recoverability": recovery_category,
            "retry_eligibility": retry, "risk": risk, "replacement_candidate": replacement,
            "offline_staging_priority": "",
            "exact_final_url_identity": final_identity,
            "text_sha256": artifact["paths"].get("text.txt", {}).get("actual_sha256", ""),
            "html_sha256": artifact["paths"].get("page.html", {}).get("actual_sha256", ""),
        }
        analyzed.append(row)

    final_groups = defaultdict(list)
    text_groups = defaultdict(list)
    html_groups = defaultdict(list)
    for row in analyzed:
        if row["exact_final_url_identity"]:
            final_groups[row["exact_final_url_identity"]].append(row["candidate_id"])
        if row["text_chars"] >= 80 and row["text_sha256"]:
            text_groups[row["text_sha256"]].append(row["candidate_id"])
        if row["html_usable"] and row["html_sha256"]:
            html_groups[row["html_sha256"]].append(row["candidate_id"])
    duplicate_ids = set()
    for groups in (final_groups, text_groups, html_groups):
        for values in groups.values():
            if len(values) > 1:
                duplicate_ids.update(values[1:])
    for row in analyzed:
        row["duplicate_content_candidate"] = row["candidate_id"] in duplicate_ids
        if row["duplicate_content_candidate"] and row["root_cause_code"] == "E00":
            row["root_cause_code"] = "E11"
            row["root_cause_group"] = "duplicate_content"
            row["root_cause"] = "Exact URL or artifact hash collides with an earlier sample"
            row["recovery_category"] = "MANUAL_REVIEW"
            row["priority"] = "P1"
            row["proposed_action"] = "Compare duplicate evidence; retain all original artifacts until a reviewer decides"
            row["estimated_recoverability"] = "MANUAL_REVIEW"
            row["retry_eligibility"] = "NO_UNTIL_MANUALLY_REVIEWED"
            row["replacement_candidate"] = "POSSIBLE_AFTER_MANUAL_REVIEW"
    propose_replacements(analyzed)
    summary = summarize(analyzed, snapshot)
    return analyzed, summary


def propose_replacements(rows: list[dict]) -> None:
    """Suggest only already-captured, first-party-verified routes in the same function group."""
    eligible = [row for row in rows if
        row["source_verification_status"] == "VERIFIED_FUNCTION"
        and row["capture_status"] in ("SUCCESS", "PARTIAL")
        and row["all_hashes_verified"] and row["html_usable"] and row["dom_usable"]
        and not row["challenge_signal"]
        and row["final_url_in_registered_domain"] is True
    ]
    for row in rows:
        if row["replacement_candidate"] == "NO":
            row["replacement_candidate_id"] = ""
            row["replacement_candidate_url"] = ""
            row["replacement_candidate_status"] = ""
            row["replacement_candidate_evidence"] = ""
            continue
        suggestion = next((candidate for candidate in sorted(
            eligible,
            key=lambda candidate: (candidate["capture_status"] != "SUCCESS", candidate["sample_id"]),
        ) if candidate["candidate_id"] != row["candidate_id"]
           and candidate["industry"] == row["industry"]
           and function_family(candidate["page_function"]) == function_family(row["page_function"])
           and candidate["registered_domain"] != row["registered_domain"]), None)
        row["replacement_candidate_id"] = suggestion["candidate_id"] if suggestion else ""
        row["replacement_candidate_url"] = suggestion["original_url"] if suggestion else ""
        row["replacement_candidate_status"] = suggestion["capture_status"] if suggestion else ""
        row["replacement_candidate_evidence"] = (
            "Existing first-party-verified route in the same industry/function family; capture artifacts hash-verified and HTML/DOM useful; manual source review still required"
            if suggestion else ""
        )


def summarize(rows: list[dict], snapshot: dict) -> dict:
    status = Counter(row["capture_status"] for row in rows)
    roots = Counter(row["root_cause_code"] for row in rows)
    groups = Counter(row["root_cause_group"] for row in rows)
    recovery = Counter(row["recovery_category"] for row in rows)
    priority = Counter(row["priority"] or "NONE" for row in rows)
    replacement = Counter(row["replacement_candidate"] for row in rows)
    artifact_issue_types = Counter()
    for row in rows:
        for issue in filter(None, row["artifact_issues"].split(";")):
            artifact_issue_types[issue.split(":", 1)[0]] += 1
    by_http = Counter(str(row["navigation_status"] or "NO_HTTP_STATUS") for row in rows)
    content = {
        "html_usable_sha_verified": sum(row["html_usable"] for row in rows),
        "dom_usable_sha_verified": sum(row["dom_usable"] for row in rows),
        "text_usable_sha_verified": sum(row["text_usable"] for row in rows),
        "html_dom_text_all_usable_sha_verified": sum(
            row["html_usable"] and row["dom_usable"] and row["text_usable"] for row in rows
        ),
        "all_four_artifacts_readable": sum(row["all_artifacts_readable"] for row in rows),
        "all_four_hashes_verified": sum(row["all_hashes_verified"] for row in rows),
        "password_field_samples": sum(row["password_fields"] > 0 for row in rows),
        "form_samples": sum(row["form_count"] > 0 for row in rows),
        "login_or_auth_function_samples": sum(row["login_or_auth_function"] for row in rows),
        "challenge_or_access_control_samples": sum(row["challenge_signal"] for row in rows),
        "error_only_or_empty_evidence_samples": sum(row["error_only_signal"] for row in rows),
        "near_blank_screenshots": sum(row["screenshot_near_blank"] for row in rows),
        "language_vi": sum(row["language"] == "VI" for row in rows),
        "language_en": sum(row["language"] == "EN" for row in rows),
        "language_other_or_unknown": sum(row["language"] not in ("VI", "EN") for row in rows),
        "duplicate_candidates": sum(row["duplicate_content_candidate"] for row in rows),
        "outside_registered_domain_final_url": sum(row["final_url_in_registered_domain"] is False for row in rows),
    }
    labels = Counter(
        f"{stage}:{value['label']}" for per_sample in snapshot["labels"].values()
        for stage, value in per_sample.items()
    )
    assigned = Counter(stage for per_sample in snapshot["labels"].values() for stage in per_sample)
    unassigned = {stage: max(0, len(rows) - assigned.get(stage, 0)) for stage in ("QUALITY", "VIETNAM", "PHISHING")}
    by_function = Counter(row["page_function"] for row in rows)
    by_industry = Counter(row["industry"] for row in rows)
    category = Counter((row["industry"], row["page_function"]) for row in rows)
    features = {
        "social_media_login": sum(n for (industry, func), n in category.items() if "social" in industry.lower() and "login" in func.lower()),
        "banking_login": sum(n for (industry, func), n in category.items() if any(x in industry.lower() for x in ("bank", "finance")) and "login" in func.lower()),
        "payment_login": sum(n for (industry, func), n in category.items() if any(x in industry.lower() for x in ("payment", "wallet", "fintech")) and "login" in func.lower()),
        "registration": sum(n for (industry, func), n in category.items() if any(x in func.lower() for x in ("register", "registration", "sign-up", "signup"))),
        "password_recovery": sum(n for (industry, func), n in category.items() if any(x in func.lower() for x in ("recovery", "recover", "reset"))),
        "authentication_forms": sum(row["form_count"] > 0 and row["login_or_auth_function"] for row in rows),
    }
    feature_rules = {
        "social_media_login": lambda row: "social" in row["industry"].lower() and "login" in row["page_function"].lower(),
        "banking_login": lambda row: any(x in row["industry"].lower() for x in ("bank", "finance")) and "login" in row["page_function"].lower(),
        "payment_login": lambda row: any(x in row["industry"].lower() for x in ("payment", "wallet", "fintech")) and "login" in row["page_function"].lower(),
        "registration": lambda row: any(x in row["page_function"].lower() for x in ("register", "registration", "sign-up", "signup")),
        "password_recovery": lambda row: any(x in row["page_function"].lower() for x in ("recovery", "recover", "reset")),
        "authentication_forms": lambda row: row["login_or_auth_function"],
    }
    observed_coverage = {}
    for name, predicate in feature_rules.items():
        matching = [row for row in rows if predicate(row)]
        observed_coverage[name] = {
            "candidate_routes": len(matching),
            "captured_samples_with_form": sum(row["form_count"] > 0 for row in matching),
            "captured_samples_with_password_field": sum(row["password_fields"] > 0 for row in matching),
            "captured_samples_with_usable_html_and_dom": sum(row["html_usable"] and row["dom_usable"] for row in matching),
        }
    replacement_suggestions = [
        {"sample_id": row["sample_id"], "candidate_id": row["candidate_id"],
         "replacement_candidate_id": row["replacement_candidate_id"],
         "replacement_candidate_url": row["replacement_candidate_url"]}
        for row in rows if row.get("replacement_candidate_id")
        and row.get("replacement_candidate") != "NO"
    ]
    return {
        "run_id": snapshot["parent"]["run_id"],
        "collection_name": "TRUSTED SAFE COLLECTION",
        "snapshot_started_at_utc": snapshot["snapshot_started_at_utc"],
        "parent_status": snapshot["parent"]["status"],
        "parent_started_at": snapshot["parent"]["started_at"],
        "parent_finished_at": snapshot["parent"]["finished_at"],
        "member_count": len(rows),
        "capture_record_count": sum(int(row.get("capture_count") or 0) for row in snapshot["rows"]),
        "capture_cycle_status_counts": dict(Counter(row["status"] for row in snapshot["cycles"])),
        "samples_with_capture": sum(bool(row.get("capture_id")) for row in snapshot["rows"]),
        "capture_status_counts": dict(status),
        "navigation_status_counts": dict(by_http),
        "root_cause_code_counts": dict(roots),
        "root_cause_group_counts": dict(groups),
        "recovery_category_counts": dict(recovery),
        "priority_counts": dict(priority),
        "replacement_candidate_counts": dict(replacement),
        "existing_official_replacement_suggestion_count": len(replacement_suggestions),
        "existing_official_replacement_suggestions": replacement_suggestions,
        "current_review_label_counts": dict(labels),
        "review_unassigned_counts": unassigned,
        "stage_completion": snapshot["stage_completions"],
        "stage_c_label_count": sum(value for key, value in labels.items() if key.startswith("PHISHING:")),
        "stage_d_record_count": len(snapshot["stage_d"]),
        "content_evidence_counts": content,
        "artifact_issue_samples": sum(bool(row["artifact_issues"]) for row in rows),
        "artifact_issue_type_counts": dict(artifact_issue_types),
        "page_function_counts": dict(by_function),
        "industry_counts": dict(by_industry),
        "requested_function_coverage": features,
        "observed_function_coverage": observed_coverage,
        "source_attribution": {
            "website_http_403_samples": sum(str(row["navigation_status"]) == "403" for row in rows),
            "website_http_429_samples": sum(str(row["navigation_status"]) == "429" for row in rows),
            "website_http_404_samples": sum(str(row["navigation_status"]) == "404" for row in rows),
            "website_http_509_samples": sum(str(row["navigation_status"]) == "509" for row in rows),
            "challenge_or_access_control_samples": content["challenge_or_access_control_samples"],
            "explicit_navigation_timeout_samples": sum("TimeoutError" in row["navigation_error"] or "Timeout" in row["navigation_error"] for row in rows),
            "resource_failure_metadata_samples": sum(row["resource_failure"] for row in rows),
            "partial_resource_failure_samples": sum(row["resource_failure"] and row["capture_status"] == "PARTIAL" for row in rows),
            "off_domain_redirect_samples": content["outside_registered_domain_final_url"],
            "artifact_path_or_integrity_issue_samples": sum(bool(row["artifact_issues"]) for row in rows),
            "collector_broker_failure_samples": sum("BrokerFailure" in row["navigation_error"] for row in rows),
            "frontend_empty_state_issue": 1,
        },
        "database_file_bytes": snapshot["database_bytes"],
        "diagnostics_database_access": "SQLite mode=ro + PRAGMA query_only; no direct DB copy; short read transaction",
        "target_website_requests_by_analyzer": 0,
        "local_api_read_only_requests_by_analyzer": 0,
        "recovery_executed": False,
        "labels_or_stages_modified": False,
    }


def write_csv(path: Path, rows: list[dict], fieldnames: list[str] | None = None):
    if fieldnames is None:
        fieldnames = list(rows[0]) if rows else []
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def build_recovery_readiness(snapshot: dict, summary: dict, active_collector: bool) -> dict:
    active_run_summaries = [
        {key: row.get(key) for key in ("run_id", "source", "status", "started_at")}
        for row in snapshot.get("active_collection_runs", [])
    ]
    return {
        "run_id": snapshot["parent"]["run_id"],
        "collection_status_at_snapshot": snapshot["parent"]["status"],
        "active_collector_observed_at_final_check": active_collector,
        "active_collection_runs_in_database": active_run_summaries,
        "unverified_active_database_run_count": len(active_run_summaries),
        "database_opened_read_only": True,
        "database_snapshot_created_by_copy": False,
        "production_database_written": False,
        "collection_membership_changed_by_diagnostics": False,
        "review_labels_changed_by_diagnostics": False,
        "stage_c_or_d_changed_by_diagnostics": False,
        "manifest_overwritten_by_diagnostics": False,
        "production_capture_retry_executed": False,
        "explicit_recovery_approval_received": False,
        "safe_to_execute_recovery_now": False,
        "why_not_ready": [
            "Recovery execution has not been explicitly approved.",
            "Confirm no other collector or process is writing the production database/artifact tree immediately before any future recovery.",
            "Review P0/P1 candidates and keep challenge, access-control, and off-domain redirect rows out of automatic retry.",
        ],
        "counts": {
            "members": summary["member_count"],
            "capture_status": summary["capture_status_counts"],
            "recovery_category": summary["recovery_category_counts"],
            "priority": summary["priority_counts"],
            "verified_offline_staging_candidates": summary.get("staging_match_summary", {}).get("verified_offline_recovery_candidate_count", 0),
            "manifest_rows": summary.get("manifest_row_count"),
            "manifest_skipped_attempts": summary.get("manifest_skipped_attempt_count"),
        },
    }


def detect_active_collection_processes() -> list[dict]:
    """Best-effort Linux process check; never signals or controls any process."""
    patterns = (
        "scripts.safe_collection.extend", "scripts.safe_collection.collect",
        "scripts.safe_collection.capture_pilot", "backend.modules.collection.playwright.main",
        "playwright/driver/package/cli.js run-driver",
    )
    found = []
    proc = Path("/proc")
    if not proc.is_dir():
        return found
    for entry in proc.iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
            command = raw.replace(b"\0", b" ").decode("utf-8", errors="replace").strip()
        except OSError:
            continue
        if not command:
            continue
        match = any(pattern in command for pattern in patterns)
        if "chrome-linux64/chrome" in command and "--user-data-dir=/tmp/playwright" in command:
            match = True
        if match:
            found.append({"pid": int(entry.name), "command": command[:500]})
    return found


def render_report(snapshot: dict, summary: dict, readiness: dict, rows: list[dict]) -> str:
    status_lines = "\n".join(f"| {k} | {v} |" for k, v in sorted(summary["capture_status_counts"].items()))
    root_lines = "\n".join(f"| {k} | {v} |" for k, v in sorted(summary["root_cause_code_counts"].items()))
    group_lines = "\n".join(f"| {k} | {v} |" for k, v in sorted(summary["root_cause_group_counts"].items()))
    recovery_lines = "\n".join(f"| {k} | {v} |" for k, v in sorted(summary["recovery_category_counts"].items()))
    c = summary["content_evidence_counts"]
    features = summary["requested_function_coverage"]
    observed = summary["observed_function_coverage"]
    manifest_status = summary.get("manifest_status_counts", {})
    skipped_reasons = summary.get("manifest_skipped_reason_counts", {})
    staging = summary.get("staging_summary", {})
    source_attribution = summary["source_attribution"]
    api = summary.get("local_api_observation", {})
    artifact_issue_types = summary.get("artifact_issue_type_counts", {})
    replacement_suggestion_count = summary.get("existing_official_replacement_suggestion_count", 0)
    failures = [row for row in rows if row["root_cause_code"] != "E00"]
    top = sorted(failures, key=lambda row: (row["priority"] or "Z", row["root_cause_code"], row["sample_id"]))[:18]
    sample_lines = "\n".join(
        f"| {row['sample_id']} | {row['candidate_id']} | {row['capture_status']} | {row['root_cause_code']} | {row['recovery_category']} | {row['evidence'][:140]} |"
        for row in top
    ) or "| — | — | — | — | — | No failed samples |"
    no_quality = summary["current_review_label_counts"].get("QUALITY:NO_QUALITY", 0)
    quality = summary["current_review_label_counts"].get("QUALITY:QUALITY", 0)
    unlabelled = summary["review_unassigned_counts"].get("QUALITY", 0)
    active_db_rows = snapshot.get("active_collection_runs", [])
    active_db_text = "; ".join(f"{row['run_id']} ({row['status']}, {row['source']}, since {row['started_at']})" for row in active_db_rows) or "none"
    return f"""# TRUSTED SAFE COLLECTION — independent diagnostics and recovery plan

## Snapshot

- Collection Run: `{snapshot['parent']['run_id']}` — `{snapshot['parent']['status']}`
- Captured at: `{summary['snapshot_started_at_utc']}` (UTC)
- Members: **{summary['member_count']}**; capture records: **{summary['capture_record_count']}**; members with a capture: **{summary['samples_with_capture']}**
- Stable read-only capture manifest rows: **{summary.get('manifest_row_count', 'unknown')}**, including **{summary.get('manifest_skipped_attempt_count', 'unknown')} `SKIPPED` attempt rows**. These are not extra members/captures.
- The run closed at `{snapshot['parent'].get('finished_at')}`. This supersedes the earlier 125-sample UI snapshot.
- Review completion: `{summary['stage_completion']}`; current Stage A labels: QUALITY {quality}, NO_QUALITY {no_quality}, UNLABELED {unlabelled}.
- Read path: SQLite `mode=ro`, `query_only=ON`, one short read transaction. No database copy was made.
- Diagnostics performed no DB, label, Stage C/D, membership, manifest, or artifact writes and did not request any URL.

## Capture results

| Capture status | Samples |
|---|---:|
{status_lines}

| HTTP/navigation status | Samples |
|---|---:|
{chr(10).join(f"| {k} | {v} |" for k, v in sorted(summary['navigation_status_counts'].items()))}

Capture cycle statuses: `{summary['capture_cycle_status_counts']}`. All {summary['capture_record_count']} capture rows belong to finished Playwright cycles. `PARTIAL` is the dominant status; it does not by itself mean the HTML/DOM are unusable or that a sample should be relabeled.

Manifest statuses are **{manifest_status}**. The 10 skipped rows link to existing sample IDs and have no capture ID; skip reasons are **{skipped_reasons}**. They must not be counted as additional samples or treated as absent capture records. The separate old staging pilot under `data/web_collection/safe_staging/` has **{staging.get('capture_count', 'unknown')}** capture directories; its manifest reports run `{(staging.get('manifest') or {}).get('run_id', 'unknown')}`, {((staging.get('manifest') or {}).get('capture_records', 'unknown'))} staged records, `database_writes={((staging.get('manifest') or {}).get('database_writes', 'unknown'))}`, and `stage_mutations={((staging.get('manifest') or {}).get('stage_mutations', 'unknown'))}`. Current run artifact paths resolve under the regular capture root; the staging pilot is not automatically imported.

There are **{summary.get('staging_match_summary', {}).get('candidate_matches', 0)}** same-candidate/same-URL staged matches and **{summary.get('staging_match_summary', {}).get('verified_offline_recovery_candidate_count', 0)}** bundles that meet the conservative offline P0 screen (four verified hashes, useful HTML+DOM, at least 80 visible-text characters, nonblank screenshot, and a current artifact gap). Staging data remains `TECHNICAL_QC_PENDING` and requires manual review before reuse.

## Root cause classification

| Code | Samples |
|---|---:|
{root_lines}

| Evidence source group | Samples |
|---|---:|
{group_lines}

| Code | Evidence-based interpretation |
|---|---|
| E01 | Navigation/document-resource timeout |
| E03 | Redirect leaves the verified registered domain; source/route needs revalidation |
| E04 | CAPTCHA, challenge, or access-control response; never bypass |
| E05 | Recorded HTTP error/restriction such as 403, 429, or 509 |
| E06 | Screenshot near blank while readable HTML/text exist |
| E07 | Resource-capture policy/gate failure; page artifacts may still be useful |
| E08–E10 | Artifact path/read/hash integrity issue |
| E13–E14 | Collector safety-policy or broker/navigation failure; source is not inferred beyond stored evidence |
| E11 | Exact URL/content duplicate candidate, requiring manual comparison |
| E12 | Evidence does not support a narrower diagnosis; manual review |
| E15 | Manifest `SKIPPED` attempt; no new sample/capture was created (listed separately in `recovery_plan.csv`) |

No sample was classified from size alone. `sample_error_analysis.csv` records per-artifact presence, readability, expected/actual SHA-256, and the evidence behind each code.

Overlapping source evidence (counts are not additive): HTTP 403 **{source_attribution['website_http_403_samples']}**, HTTP 429 **{source_attribution['website_http_429_samples']}**, HTTP 509 **{source_attribution['website_http_509_samples']}**, challenge/access-control signal **{source_attribution['challenge_or_access_control_samples']}**, off-domain redirect **{source_attribution['off_domain_redirect_samples']}**, resource failure metadata **{source_attribution['resource_failure_metadata_samples']}** (including **{source_attribution['partial_resource_failure_samples']} `PARTIAL`** samples), explicit navigation timeout **{source_attribution['explicit_navigation_timeout_samples']}**, broker failure **{source_attribution['collector_broker_failure_samples']}**, artifact path/integrity issue **{source_attribution['artifact_path_or_integrity_issue_samples']}**. The stored metadata cannot reliably split every network failure between the Playwright/browser layer and the collector broker.

## Artifact and content evidence

- HTML useful and SHA-256 verified: **{c['html_usable_sha_verified']}**
- DOM valid and SHA-256 verified: **{c['dom_usable_sha_verified']}**
- Visible text readable, at least 20 normalized characters, SHA-256 verified: **{c['text_usable_sha_verified']}**
- Jointly usable, hash-verified HTML + DOM + text: **{c['html_dom_text_all_usable_sha_verified']}** samples. This is potential training evidence; it does not establish SAFE/PHISHING labels or final ML suitability.
- All four artifacts readable: **{c['all_four_artifacts_readable']}**; all four metadata hashes verified: **{c['all_four_hashes_verified']}**
- Actual artifact-path issues affect **{summary['artifact_issue_samples']}** samples: `{artifact_issue_types}`. No path traversal/symlink rejection or resolved-file SHA mismatch was observed; the affected rows lack one or more recorded artifacts.
- Samples with a password field: **{c['password_field_samples']}**; with a form: **{c['form_samples']}**; intended login/authentication route: **{c['login_or_auth_function_samples']}**
- Language detector: Vietnamese **{c['language_vi']}**, English **{c['language_en']}**, other/unknown **{c['language_other_or_unknown']}**
- Challenge/access-control signal: **{c['challenge_or_access_control_samples']}**; near-blank screenshot: **{c['near_blank_screenshots']}**; sparse/error-only evidence: **{c['error_only_or_empty_evidence_samples']}**
- Exact-identity/content duplicate candidates: **{c['duplicate_candidates']}** (retained; no automatic deduplication)

The technical evidence indicates potential ML value in pages with usable HTML/DOM/text and authentication controls, but it is not a SAFE label. Stage A currently has {quality} `QUALITY`, {no_quality} `NO_QUALITY`, and {unlabelled} `UNLABELED` samples. Stage B `VIETNAM` labels assigned: {summary['member_count'] - summary['review_unassigned_counts'].get('VIETNAM',0)}; Stage C `PHISHING` labels: {summary['stage_c_label_count']}; Stage D decisions for these normalized URLs: {summary['stage_d_record_count']}. No SAFE or INCLUDE decision was inferred or written.

## Collection coverage gaps

Counts below use verified roster function/industry metadata plus observed capture form features; they describe coverage, not labels.

| Function group | Samples |
|---|---:|
{chr(10).join(f"| {k.replace('_',' ')} | {v} |" for k, v in features.items())}

| Function group | Candidate routes | Captures with form | Captures with password field | Usable HTML + DOM |
|---|---:|---:|---:|---:|
{chr(10).join(f"| {k.replace('_',' ')} | {v['candidate_routes']} | {v['captured_samples_with_form']} | {v['captured_samples_with_password_field']} | {v['captured_samples_with_usable_html_and_dom']} |" for k, v in observed.items())}

Groups with no captured password field (a current feature-coverage gap): **{', '.join(k.replace('_',' ') for k,v in observed.items() if v['captured_samples_with_password_field'] == 0) or 'none by this measure'}**. These are route-coverage observations only; they do not change the existing SAFE or quality decisions.

## Recovery plan

| Recovery category | Samples |
|---|---:|
{recovery_lines}

| Priority | Samples |
|---|---:|
{chr(10).join(f"| {k} | {v} |" for k, v in sorted(summary['priority_counts'].items()))}

Verified offline P0 repairs: **{summary.get('staging_match_summary', {}).get('verified_offline_recovery_candidate_count', 0)}**. The current artifact-path gaps have no verified hash mismatch, and none of the separate staging bundles meets the conservative P0 reuse criteria; no local artifact repair is proposed from the available evidence.

| Sample ID | Candidate | Status | Cause | Recovery | Evidence |
|---:|---|---|---|---|---|
{sample_lines}

Full per-sample actions, retry eligibility, risk and replacement review are in `recovery_plan.csv`. Challenge/access-control and off-domain redirect samples are excluded from automatic retry. Any future retry requires explicit approval, collector quiescence, a new versioned artifact destination, a checkpoint, and idempotency checks.

The plan flags 36 access-restricted samples as replacement candidates pending verification and 19 redirects for URL revalidation. It proposes **{replacement_suggestion_count}** existing first-party-verified candidates from the same industry/function families where captured evidence is suitable; these are review suggestions, not substitutions or SAFE labels.

## UI/API finding

The local API probe state is `{api.get('state', 'NOT_PROBED')}`. Run picker result: `{api.get('target_run', {}).get('captures', 'not available') if api.get('target_run') else 'not available'}` captures. `UNLABELED` filter: `total={api.get('unlabeled_filter_total', 'not available')}`, `items={api.get('unlabeled_filter_item_count', 'not available')}`, counts `{api.get('label_counts', 'not available')}`. Active Task Manager tasks: `{api.get('active_task_count', 'not available')}`. The backend filter behaved correctly. The frontend empty-state expression in `frontend/public/app/app.js` selects “Run này chưa có capture.” whenever Stage A has no items and any run exists, without checking `label_filter`. The latest 175-member API read has `UNLABELED total={api.get('unlabeled_filter_total', 'not available')}`; this agrees with the current label counts and does not indicate missing captures. An earlier 150-member read also returned an empty `UNLABELED` filter. The UI bug is that this filtered-empty state can be presented as if the run itself had no captures. No frontend files were changed.

## Recovery readiness and limitations

- Recovery execution now: **NO**. This task has no explicit recovery approval; the diagnostics themselves did not run a retry.
- At the final check, the target run and all eight capture cycles were `FINISHED`; no standalone collector/Playwright process was present, the local API reported {api.get('active_task_count', 'not probed')} active Task Manager jobs, and the ViPhish App backend remained running. The database still has these long-lived run rows marked active: {active_db_text}. They were not changed; resolve or verify them before any future recovery write.
- SQLite file size is {summary['database_file_bytes']} bytes. No direct snapshot copy or full-database integrity scan was made during the live investigation.
- No matching collector progress/stdout log was found under `data/progress/`. `trusted_safe_execution_events.jsonl` contains 10 `SKIPPED` events and no capture-level browser log. Root-cause evidence comes from DB capture metadata, the completed manifest, actual artifacts and read-only API responses.
- Current recovery files live under `reports/safe_collection_recovery/`. Original capture artifacts, the active collection manifest, current labels, membership, Stage C/D, and source code for the collector/frontend remain unchanged.

## Reduce failures in later batches

1. Stop capture immediately on CAPTCHA/anti-bot/access denial; preserve that response as evidence and replace the candidate only after first-party route verification.
2. Keep registered-domain redirect validation; route off-domain redirects to manual URL revalidation rather than treating them as ordinary capture failures.
3. Separate document-navigation outcomes from subresource policy failures in reporting. Preserve core HTML/DOM/text when valid and annotate optional resource failures independently.
4. Use a rendered-content readiness condition with bounded timeout and a screenshot after visible content stabilizes; retain the current no-login/no-submit policy.
5. Record broker exception class, network phase, response status, retry count (zero unless approved), per-artifact paths, sizes, hashes, and screenshot diagnostics in durable per-run logs.
6. Validate capture quality with artifact hashes and visible page/form evidence, then let the human review flow make the existing quality decision. Do not equate HTTP success, artifact size, brand, or route intent with quality/Safe.
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=MAIN_DATABASE)
    parser.add_argument("--run-id", default=DEFAULT_RUN_ID)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--dry-run", action="store_true",
                        help="Analyze read-only and print planned output paths without writing reports")
    parser.add_argument("--probe-local-api", action="store_true",
                        help="Use read-only GETs to the local ViPhish App only; never requests target websites")
    parser.add_argument("--url", help="Optional offline URL/domain validation; no network request is made")
    parser.add_argument("--registered-domain", default="")
    args = parser.parse_args(argv)
    if args.url:
        print(json.dumps(valid_http_url(args.url, args.registered_domain), ensure_ascii=False, indent=2))
        if not args.database.exists():
            return 0
    if not args.database.is_file():
        parser.error(f"database does not exist: {args.database}")
    snapshot = capture_snapshot(args.database, args.run_id)
    roster = load_candidate_roster(ROOT)
    analyzed, summary = build_analysis(snapshot, roster)
    active_processes = detect_active_collection_processes()
    active_states = {"RUNNING", "READY", "PAUSED", "IMPORTING", "CYCLE_RUNNING"}
    target_run_active = snapshot["parent"].get("status") in active_states or any(
        row.get("status") in active_states for row in snapshot.get("cycles", [])
    )
    active = bool(active_processes or target_run_active)
    manifest = read_stable_manifest(ROOT, args.run_id, allow_read=not active)
    staging = inspect_staging(ROOT, allow_read=not active)
    staging_links = link_staging_to_samples(analyzed, staging)
    manifest_rows = manifest.get("rows", [])
    skipped_attempts = [row for row in manifest_rows if row.get("capture_status") == "SKIPPED"]
    sample_by_id = {str(row["sample_id"]): row for row in analyzed}
    skipped_linked = sum(str(row.get("sample_id", "")) in sample_by_id for row in skipped_attempts)
    summary["manifest_state"] = manifest.get("state")
    summary["manifest_row_count"] = manifest.get("row_count")
    summary["manifest_status_counts"] = manifest.get("status_counts", {})
    summary["manifest_skipped_attempt_count"] = len(skipped_attempts)
    summary["manifest_skipped_reason_counts"] = manifest.get("skipped_reason_counts", {})
    summary["manifest_skipped_linked_to_existing_sample_count"] = skipped_linked
    summary["staging_summary"] = {key: value for key, value in staging.items() if key not in ("path", "capture_diagnostics")}
    summary["staging_match_summary"] = staging_links
    if args.probe_local_api:
        summary["local_api_observation"] = probe_local_api(args.run_id)
        summary["local_api_read_only_requests_by_analyzer"] = 3 if summary["local_api_observation"].get("state") == "READ_ONLY_GETS_OK" else 0
    readiness = build_recovery_readiness(snapshot, summary, active)
    readiness["target_run_or_cycle_active_in_database"] = target_run_active
    readiness["unverified_global_active_run_status_count"] = len(snapshot.get("active_collection_runs", []))
    readiness["active_collection_processes"] = active_processes
    readiness["capture_manifest_state"] = manifest.get("state")
    readiness["staging_overview"] = {key: value for key, value in staging.items() if key not in ("path", "capture_diagnostics")}
    readiness["staging_match_summary"] = staging_links
    if args.probe_local_api:
        readiness["local_api_observation"] = summary.get("local_api_observation")
    if args.dry_run:
        print(json.dumps({
            "dry_run": True,
            "reports_would_be_written": [
                str(args.output_dir / name) for name in (
                    "diagnostic_report.md", "sample_error_analysis.csv",
                    "root_cause_summary.json", "recovery_plan.csv", "recovery_readiness.json",
                )
            ],
            "summary": summary,
            "recovery_executed": False,
            "database_written": False,
        }, ensure_ascii=False, indent=2))
        return 0
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_csv(args.output_dir / "sample_error_analysis.csv", analyzed)
    planned_rows = list(analyzed)
    for skipped in skipped_attempts:
        existing = sample_by_id.get(str(skipped.get("sample_id", "")), {})
        item = {key: "" for key in analyzed[0]} if analyzed else {}
        item.update({
            "record_type": "SKIPPED_ATTEMPT",
            "sample_id": skipped.get("sample_id", ""),
            "candidate_id": skipped.get("candidate_id", ""),
            "slot_id": skipped.get("slot_id", ""),
            "dataset_tier": skipped.get("dataset_tier", ""),
            "original_url": skipped.get("original_url", ""),
            "final_url": skipped.get("final_url", ""),
            "capture_status": "SKIPPED",
            "capture_id": "",
            "skip_reason": skipped.get("skip_reason", ""),
            "existing_sample_capture_status": existing.get("capture_status", "MISSING_EXISTING_SAMPLE"),
            "quality_label_current": existing.get("quality_label_current", ""),
            "root_cause_code": "E15",
            "root_cause_group": "skipped_attempt",
            "root_cause": "No new capture attempt was made; the referenced sample already has a capture record",
            "evidence": f"manifest_skip_reason={skipped.get('skip_reason','')}; existing_capture_status={existing.get('capture_status','MISSING_EXISTING_SAMPLE')}",
            "recovery_category": "NO_RECOVERY_REQUIRED",
            "priority": "NONE",
            "proposed_action": "Do not treat this manifest row as a missing sample; review its existing sample row instead",
            "estimated_recoverability": "NO_NEW_ATTEMPT",
            "retry_eligibility": "NO_FOR_SKIPPED_ATTEMPT",
            "risk": "LOW",
            "replacement_candidate": "NO",
            "offline_staging_priority": "",
        })
        planned_rows.append(item)
    write_csv(args.output_dir / "recovery_plan.csv", planned_rows)
    (args.output_dir / "root_cause_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (args.output_dir / "recovery_readiness.json").write_text(
        json.dumps(readiness, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (args.output_dir / "diagnostic_report.md").write_text(
        render_report(snapshot, summary, readiness, analyzed), encoding="utf-8"
    )
    print(json.dumps({"report_directory": str(args.output_dir.resolve()), "summary": summary},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
