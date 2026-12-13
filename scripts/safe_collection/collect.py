#!/usr/bin/env python3
"""Capture verified official SAFE candidates and add them as an unreviewed ViPhish run.

No action is taken without --execute and --owner-approved. The script reuses the
isolated PlaywrightCollector, existing URL/capture/run tables, and review workflow.
It never writes review labels, URL processing stages, or Stage D decisions.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import fcntl
import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parents[2]
PLAN_DIR = ROOT / "reports/safe_collection_plan"
DEFAULT_MASTER = PLAN_DIR / "safe_master_plan_348.csv"
DEFAULT_PILOT = PLAN_DIR / "trusted_safe_pilot_plan.csv"
DEFAULT_CANDIDATES = PLAN_DIR / "safe_verified_candidates.csv"
DEFAULT_CONFIG = PLAN_DIR / "trusted_safe_collection_config.json"
ACTUAL_MANIFEST = PLAN_DIR / "trusted_safe_capture_manifest.csv"
EXECUTION_EVENTS = PLAN_DIR / "trusted_safe_execution_events.jsonl"
REPORT_PATH = PLAN_DIR / "ViPhish_Trusted_SAFE_Collection_Report.md"
sys.path.insert(0, str(ROOT / "scripts" / "safe_collection"))
sys.path.insert(0, str(ROOT))

import plan  # noqa: E402
from backend.core.database.db import Database, now  # noqa: E402
from backend.paths import CAPTURE_ROOT, MAIN_DATABASE, MANAGER_DATABASE  # noqa: E402
from backend.repositories.ml_artifacts import html_profile  # noqa: E402
from backend.modules.collection.playwright.quality import screenshot_diagnostics  # noqa: E402
from backend.modules.collection.playwright.safe_storage import (  # noqa: E402
    _atomic_json,
    publish_safe_bundle,
    redact_text,
    redact_url,
    sanitize_artifact,
)
from backend.modules.collection.urlscan.tools.url_processor.processor import URLProcessor  # noqa: E402

COLLECTION_SOURCE = "trusted_safe"
COLLECTION_NAME = "TRUSTED SAFE COLLECTION"
CHALLENGE_TEXT = re.compile(
    r"captcha|recaptcha|hcaptcha|verify you are human|are you human|robot check|"
    r"security challenge|unusual traffic|access denied|browser verification",
    re.IGNORECASE,
)
MANIFEST_COLUMNS = [
    "collection_run_id", "candidate_id", "slot_id", "dataset_tier", "sample_id",
    "attempt_number", "capture_id", "capture_cycle_id", "capture_status",
    "navigation_status", "original_url", "final_url", "redirect_chain",
    "registered_domain", "hostname", "source_organization", "verification_status",
    "verification_evidence", "verification_checked_at", "capture_timestamp_utc",
    "browser_version", "viewport", "locale", "timezone_id", "capture_duration_ms",
    "language_detected", "language_evidence", "url_features", "form_features",
    "capture_status_reason", "artifact_validity", "artifact_completeness",
    "html_path", "dom_path", "text_path", "screenshot_path",
    "capture_metadata_path", "sha256_html", "sha256_dom", "sha256_text",
    "sha256_screenshot", "error_fields", "error_information", "skip_reason", "review_status",
    "stage_a_label", "stage_b_label", "stage_c_label", "stage_d_decision",
]


class CollectionError(RuntimeError):
    pass


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _read_csv(path: Path):
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def _load_scope(master_path: Path, pilot_path: Path, config_path: Path):
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if config.get("collection_name") != COLLECTION_NAME or config.get("collection_source") != COLLECTION_SOURCE:
        raise CollectionError("collection identity does not match trusted_safe")
    if config.get("capture_enabled") is not True:
        raise CollectionError("capture_enabled is false")
    if config.get("collection_database_writes") is not True:
        raise CollectionError("collection database writes are disabled")
    if config.get("review_label_writes") is not False or config.get("stage_mutations") is not False:
        raise CollectionError("review-label and processing-stage writes must remain disabled")
    if config.get("stage_d_include_automatic") is not False:
        raise CollectionError("automatic Stage D INCLUDE must remain disabled")
    browser = config.get("browser", {})
    viewport = browser.get("viewport", {})
    if browser.get("engine") != "chromium" or browser.get("javascript_enabled") is not True:
        raise CollectionError("Chromium with JavaScript enabled is required by the existing collector")
    if browser.get("ignore_https_errors") is not False or browser.get("accept_downloads") is not False:
        raise CollectionError("TLS verification and download blocking must stay enabled")
    if browser.get("custom_user_agent") is not False or browser.get("service_workers") != "block":
        raise CollectionError("custom user-agent and service workers are not allowed")
    if not (1 <= int(viewport.get("width", 0)) <= 1920 and 1 <= int(viewport.get("height", 0)) <= 1080):
        raise CollectionError("viewport exceeds the capture bound")
    network = config.get("network_policy", {})
    for key in ("reject_private_loopback_link_local_and_metadata_addresses",
                "validate_dns_and_every_redirect_hop", "stop_on_captcha_or_anti_bot"):
        if network.get(key) is not True:
            raise CollectionError(f"network policy must enable {key}")
    for key in ("allow_login_or_form_submission", "allow_downloads", "proxy_rotation"):
        if network.get(key) is not False:
            raise CollectionError(f"network policy must disable {key}")
    if int(network.get("max_concurrent_pages", 0)) != 1:
        raise CollectionError("only one page may be captured at a time")
    if float(network.get("minimum_delay_per_registered_domain_seconds", 0)) < 3:
        raise CollectionError("registered-domain request delay must be at least three seconds")
    privacy = config.get("privacy_policy", {})
    if any(privacy.get(key) is not False for key in ("store_cookies", "store_auth_headers", "store_dom_visible_values")):
        raise CollectionError("cookies, auth headers and DOM values must not be persisted")
    if privacy.get("redact_sensitive_url_query_values_before_persist") is not True:
        raise CollectionError("sensitive URL query values must be redacted")
    if config.get("quality_gates", {}).get("stage_d_include_automatic") is not False:
        raise CollectionError("Stage D must remain a manual decision")

    dry_config = plan.read_config(PLAN_DIR / "safe_collection_config.example.json")
    validated = plan.validate_manifest(master_path, dry_config)
    if not validated.get("valid"):
        raise CollectionError("master plan offline validation failed")
    master = _read_csv(master_path)
    assigned = [row for row in master if row.get("candidate_id")]
    eligible = [row for row in assigned if row.get("verification_status") == "VERIFIED_FUNCTION"]
    if len(eligible) != len(assigned):
        raise CollectionError("only VERIFIED_FUNCTION candidates can enter direct collection")
    for row in eligible:
        if row.get("slot_status") != "CANDIDATE_ASSIGNED" or row.get("collection_status") != "PLANNED_NOT_CAPTURED":
            raise CollectionError("master candidate is no longer in its planned state")
        if not row.get("verification_evidence") or not row.get("verification_checked_at"):
            raise CollectionError("candidate is missing source verification provenance")
        _, host = plan.parse_http_url(row["proposed_url"])
        if host != row["hostname"].strip().lower():
            raise CollectionError(f"{row['candidate_id']}: hostname mismatch")
        domain = row["registered_domain"].strip().lower()
        if not domain or not (host == domain or host.endswith("." + domain)):
            raise CollectionError(f"{row['candidate_id']}: official registered-domain mismatch")
    if len({row["candidate_id"] for row in eligible}) != len(eligible):
        raise CollectionError("duplicate candidate IDs")
    pilot = _read_csv(pilot_path)
    master_by_id = {row["candidate_id"]: row for row in eligible}
    if not 8 <= len(pilot) <= 12:
        raise CollectionError("pilot must contain 8 to 12 rows")
    pilot_rows = []
    seen = set()
    for entry in pilot:
        candidate = master_by_id.get(entry.get("candidate_id", ""))
        if candidate is None or entry.get("candidate_id") in seen:
            raise CollectionError("pilot contains an unverified or duplicate candidate")
        if candidate["proposed_url"] != entry.get("proposed_url"):
            raise CollectionError("pilot URL differs from master plan")
        seen.add(entry["candidate_id"])
        pilot_rows.append(candidate)
    canonical = [{key: row[key] for key in (
        "candidate_id", "slot_id", "dataset_tier", "proposed_url", "registered_domain",
        "verification_evidence", "verification_checked_at")} for row in eligible]
    digest = hashlib.sha256(json.dumps(canonical, sort_keys=True, ensure_ascii=False,
                                      separators=(",", ":")).encode("utf-8")).hexdigest()
    return config, master, eligible, pilot_rows, digest


def _normalized_candidates(rows):
    processed = URLProcessor().process_batch([redact_url(row["proposed_url"]) for row in rows])
    result = {}
    seen = set()
    for row, normalized in zip(rows, processed):
        if normalized.get("error_reason"):
            raise CollectionError(f"{row['candidate_id']}: URL normalization failed")
        if normalized.get("hostname") != row["hostname"] or normalized.get("registered_domain") != row["registered_domain"]:
            raise CollectionError(f"{row['candidate_id']}: URL processor disagrees with master domain")
        identity = normalized["normalized_url"]
        if identity in seen:
            raise CollectionError("two assigned candidates normalize to the same URL")
        seen.add(identity)
        result[row["candidate_id"]] = {**row, **normalized}
    return result


def _run_id(manifest_sha256):
    return "trusted-safe-" + manifest_sha256[:24]


def collector_config(config, collection_run_id, capture_cycle_id):
    base = json.loads((ROOT / "backend/modules/collection/playwright/config.json").read_text(encoding="utf-8"))
    browser = config["browser"]
    base.update({
        "concurrent_contexts": 1,
        "navigation_timeout": int(browser["navigation_timeout_seconds"]),
        "capture_timeout": int(browser["capture_timeout_seconds"]),
        "render_wait": float(browser["render_wait_seconds"]),
        "attempt_total_timeout": int(browser["navigation_timeout_seconds"] + browser["capture_timeout_seconds"] + browser["render_wait_seconds"] + 10),
        "total_timeout": int(browser["navigation_timeout_seconds"] + browser["capture_timeout_seconds"] + browser["render_wait_seconds"] + 20),
        "navigation_retry_limit": 0,
        "retry": 0,
        "thfr_enabled": False,
        "thfr_max_concurrency": 1,
        "viewport_width": int(browser["viewport"]["width"]),
        "viewport_height": int(browser["viewport"]["height"]),
        "device_scale_factor": float(browser.get("device_scale_factor", 1)),
        "locale": browser["locale"],
        "timezone_id": browser["timezone_id"],
        "collection_run_id": collection_run_id,
        "check_id": capture_cycle_id,
    })
    return base


def _config_record(config, browser_version):
    browser = config["browser"]
    return {
        "engine": "chromium", "browser_version": browser_version,
        "viewport": dict(browser["viewport"]),
        "device_scale_factor": browser.get("device_scale_factor", 1),
        "locale": browser["locale"], "timezone_id": browser["timezone_id"],
        "javascript_enabled": True, "ignore_https_errors": False,
        "accept_downloads": False, "service_workers": "block",
        "custom_user_agent": False, "wait_strategy": browser["wait_strategy"],
        "navigation_timeout_seconds": browser["navigation_timeout_seconds"],
        "capture_timeout_seconds": browser["capture_timeout_seconds"],
        "render_wait_seconds": browser["render_wait_seconds"],
    }


def _active_runs(database_path, this_run=""):
    active_states = ("RUNNING", "READY", "PAUSED", "IMPORTING", "CYCLE_RUNNING")
    with sqlite3.connect(Path(database_path).resolve().as_uri() + "?mode=ro", uri=True, timeout=5) as c:
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA query_only=ON")
        marks = ",".join("?" for _ in active_states)
        rows = c.execute(f"SELECT run_id,source,status,metadata FROM collection_runs WHERE status IN ({marks})", active_states).fetchall()
    result = []
    for row in rows:
        try:
            metadata = json.loads(row["metadata"] or "{}")
        except (TypeError, ValueError):
            metadata = {}
        if row["source"] == COLLECTION_SOURCE and row["run_id"] == this_run:
            continue
        if row["source"] == "playwright-capture" and metadata.get("collection_run") == this_run:
            continue
        result.append({"run_id": row["run_id"], "source": row["source"], "status": row["status"]})
    return result


def _active_task_rows(manager_database=MANAGER_DATABASE):
    path = Path(manager_database)
    if not path.is_file():
        raise CollectionError("cannot verify ViPhish task state; manager database is missing")
    try:
        with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5) as c:
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA query_only=ON")
            rows = c.execute("""SELECT id,kind,status FROM tasks
                WHERE status IN ('PENDING','RUNNING','PAUSING','STOPPING','PAUSED') ORDER BY started_at""").fetchall()
    except sqlite3.Error as exc:
        raise CollectionError("cannot verify ViPhish task state") from exc
    return [dict(row) for row in rows]


def _active_collection_processes():
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    found = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            args = (entry / "cmdline").read_bytes().decode("utf-8", errors="replace").split("\0")
            args = [arg for arg in args if arg]
            cwd = (entry / "cwd").resolve()
        except (OSError, PermissionError):
            continue
        if cwd != ROOT:
            continue
        joined = " ".join(args)
        is_vi_phish_cli = any(arg == "backend.cli" for arg in args)
        is_safe_executor = any("scripts/safe_collection/collect.py" in arg for arg in args)
        if is_vi_phish_cli or is_safe_executor:
            found.append({"pid": int(entry.name), "command": joined[:500]})
    return found


def _execution_lock():
    key = hashlib.sha256(str(ROOT.resolve()).encode("utf-8")).hexdigest()[:16]
    path = Path(tempfile.gettempdir()) / f"viphish-trusted-safe-{key}.lock"
    handle = path.open("a+")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        handle.close()
        raise CollectionError("another trusted_safe executor already holds the collection lock") from exc
    return handle


def _readonly_existing(database_path, run_id):
    with sqlite3.connect(Path(database_path).resolve().as_uri() + "?mode=ro", uri=True, timeout=5) as c:
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA query_only=ON")
        parent = c.execute("SELECT source,metadata,status FROM collection_runs WHERE run_id=?", (run_id,)).fetchone()
        if parent and parent["source"] != COLLECTION_SOURCE:
            raise CollectionError("deterministic collection run ID is already owned by another source")
        members = c.execute("SELECT count(*) FROM url_scans WHERE run_id=?", (run_id,)).fetchone()[0]
        captures = c.execute("""SELECT count(*) FROM web_captures cp JOIN collection_runs cycle
            ON cycle.run_id=json_extract(cp.metadata,'$.capture_cycle')
            WHERE cycle.source='playwright-capture' AND json_extract(cycle.metadata,'$.collection_run')=?""", (run_id,)).fetchone()[0]
        labels = c.execute("SELECT count(*) FROM review_labels WHERE collection_run_id=?", (run_id,)).fetchone()[0]
        stages = c.execute("SELECT count(*) FROM review_stage_completions WHERE collection_run_id=? AND completed=1", (run_id,)).fetchone()[0]
        return {"exists": bool(parent), "status": parent["status"] if parent else None,
                "members": members, "captures": captures, "review_labels": labels,
                "completed_stages": stages}


def _assert_main_database(path):
    if Path(path).resolve() != MAIN_DATABASE.resolve():
        raise CollectionError("trusted_safe must use the existing ViPhish main database")
    if not Path(path).is_file():
        raise CollectionError("main ViPhish database does not exist")


def _ensure_run(database, run_id, manifest_sha256, config, total_candidates):
    metadata = {
        "collection_name": COLLECTION_NAME,
        "collection_source": COLLECTION_SOURCE,
        "collection_type": "direct_official_site_capture",
        "manifest_path": str(Path("reports/safe_collection_plan/safe_master_plan_348.csv")),
        "manifest_sha256": manifest_sha256,
        "planned_verified_function_candidates": total_candidates,
        "planned_target_slots": {"A": 116, "B": 116, "C": 116, "total": 348},
        "review_status": "NOT_REVIEWED",
        "stage_label_writes": False,
        "stage_mutations": False,
        "stage_d_include_automatic": False,
        "browser_policy": config["browser"],
        "network_policy": config["network_policy"],
        "privacy_policy": config["privacy_policy"],
    }
    with Database(database) as db:
        db.check_schema()
        db.connection.execute("BEGIN IMMEDIATE")
        try:
            existing = db.connection.execute("SELECT source,metadata FROM collection_runs WHERE run_id=?", (run_id,)).fetchone()
            if existing:
                if existing["source"] != COLLECTION_SOURCE:
                    raise CollectionError("collection run ID belongs to another source")
                try:
                    old = json.loads(existing["metadata"] or "{}")
                except (TypeError, ValueError):
                    old = {}
                if old.get("manifest_sha256") != manifest_sha256:
                    raise CollectionError("stored collection run uses a different master manifest")
                old.update(metadata)
                extension = config.get("_manifest_extension")
                if extension:
                    extensions = old.setdefault("manifest_extensions", [])
                    if not any(item.get("sha256") == extension.get("sha256")
                               for item in extensions if isinstance(item, dict)):
                        extensions.append({**extension, "registered_at": utc_now()})
                    old["candidate_pool_size"] = int(extension.get("combined_candidate_count", total_candidates))
                old["finished_at"] = None
                db.update_collection_run(run_id, status="RUNNING", finished_at=None, metadata=old)
            else:
                db.create_collection_run(run_id, COLLECTION_SOURCE, status="RUNNING", metadata=metadata)
            db.connection.commit()
        except BaseException:
            if db.connection.in_transaction:
                db.connection.rollback()
            raise


def _create_capture_cycle(database, collection_run_id, phase, config, capture_cycle_id):
    browser = config["browser"]
    metadata = {
        "version": 1, "collection_run": collection_run_id,
        "safe_batch": phase, "collection_source": COLLECTION_SOURCE,
        "collection_name": COLLECTION_NAME,
        "browser_config": _config_record(config, "RECORDED_AFTER_BROWSER_START"),
        "network_policy": config["network_policy"],
    }
    with Database(database) as db:
        db.connection.execute("BEGIN IMMEDIATE")
        try:
            db.create_collection_run(capture_cycle_id, "playwright-capture", status="RUNNING", metadata=metadata)
            parent_row = db.connection.execute("SELECT metadata FROM collection_runs WHERE run_id=?", (collection_run_id,)).fetchone()
            parent = json.loads(parent_row[0] or "{}")
            batches = parent.setdefault("capture_batches", [])
            batches.append({"capture_cycle_id": capture_cycle_id, "phase": phase, "started_at": utc_now(), "status": "RUNNING"})
            db.update_collection_run(collection_run_id, status="RUNNING", finished_at=None, metadata=parent)
            db.connection.commit()
        except BaseException:
            if db.connection.in_transaction:
                db.connection.rollback()
            raise


def _ensure_membership(database, collection_run_id, candidate):
    safe_url = redact_url(candidate["proposed_url"])
    metadata = {
        "source_collection": COLLECTION_SOURCE,
        "collection_name": COLLECTION_NAME,
        "candidate_id": candidate["candidate_id"],
        "slot_id": candidate["slot_id"],
        "dataset_tier": candidate["dataset_tier"],
        "registered_domain": candidate["registered_domain"],
        "hostname": candidate["hostname"],
        "source_organization": candidate.get("brand") or "",
        "verification_status": candidate["verification_status"],
        "verification_evidence": redact_text(candidate["verification_evidence"]),
        "verification_checked_at": candidate["verification_checked_at"],
        "review_status": "NOT_REVIEWED",
    }
    with Database(MAIN_DATABASE) as db:
        db.connection.execute("BEGIN IMMEDIATE")
        try:
            url_id = db.add_url(safe_url, candidate["normalized_url"], candidate["hostname"], candidate["registered_domain"])
            existing = db.connection.execute("""SELECT id,url_id FROM url_scans
                WHERE run_id=? AND json_extract(metadata,'$.candidate_id')=? ORDER BY id LIMIT 1""",
                (collection_run_id, candidate["candidate_id"])).fetchone()
            if existing:
                if int(existing["url_id"]) != int(url_id):
                    raise CollectionError("existing candidate membership points to a different URL identity")
                db.connection.commit()
                return int(url_id), int(existing["id"]), False
            scan_id = db.add_scan(int(url_id), collection_run_id,
                scan_uuid=f"trusted-safe:{candidate['candidate_id']}", scan_time=now(),
                task_url=safe_url, page_url=safe_url, metadata=metadata)
            db.connection.commit()
            return int(url_id), int(scan_id), True
        except BaseException:
            if db.connection.in_transaction:
                db.connection.rollback()
            raise


def _set_parent_status(database, collection_run_id, status, error=None):
    with Database(database) as db:
        db.connection.execute("BEGIN IMMEDIATE")
        try:
            row = db.connection.execute("SELECT source,metadata FROM collection_runs WHERE run_id=?",
                                        (collection_run_id,)).fetchone()
            if not row:
                db.connection.rollback()
                return
            if row["source"] != COLLECTION_SOURCE:
                raise CollectionError("refusing to update a run owned by another collection source")
            metadata = json.loads(row["metadata"] or "{}")
            metadata["updated_at"] = utc_now()
            if status == "FINISHED":
                metadata["finished_at"] = utc_now()
            elif error:
                metadata.pop("finished_at", None)
                metadata["last_execution_error"] = str(error)[:240]
                metadata["interrupted_at"] = utc_now()
            db.update_collection_run(collection_run_id, status=status,
                                     finished_at=metadata.get("finished_at") if status == "FINISHED" else None,
                                     metadata=metadata)
            db.connection.commit()
        except BaseException:
            if db.connection.in_transaction:
                db.connection.rollback()
            raise


def _latest_candidate_state(database, collection_run_id, candidate_id):
    with sqlite3.connect(MAIN_DATABASE.resolve().as_uri() + "?mode=ro", uri=True, timeout=5) as c:
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA query_only=ON")
        rows = c.execute("""SELECT cp.id,cp.capture_status,cp.metadata FROM web_captures cp
            JOIN collection_runs cycle ON cycle.run_id=json_extract(cp.metadata,'$.capture_cycle')
            WHERE cycle.source='playwright-capture'
              AND json_extract(cycle.metadata,'$.collection_run')=?
              AND json_extract(cp.metadata,'$.candidate_id')=? ORDER BY cp.id""",
            (collection_run_id, candidate_id)).fetchall()
    decoded = []
    for row in rows:
        try:
            metadata = json.loads(row["metadata"] or "{}")
        except (TypeError, ValueError):
            metadata = {}
        decoded.append({"capture_id": int(row["id"]), "capture_status": row["capture_status"], "metadata": metadata})
    return decoded


def _candidate_attempt_action(database, collection_run_id, candidate_id, retry_failed):
    rows = _latest_candidate_state(database, collection_run_id, candidate_id)
    if not rows:
        return "CAPTURE", ""
    latest = rows[-1]
    status = latest["capture_status"]
    if status in ("SUCCESS", "CHALLENGE"):
        return "SKIPPED", "already_captured" if status == "SUCCESS" else "challenge_stop_no_bypass"
    if status in ("FAILED", "PARTIAL"):
        if retry_failed and len(rows) < 2:
            return "CAPTURE", "one_bounded_retry"
        return "SKIPPED", "retry_not_requested_or_limit_reached"
    return "CAPTURE", "resume_incomplete_candidate"


def _domain_delay_remaining(database, registered_domain, minimum_delay):
    with sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True, timeout=5) as c:
        c.execute("PRAGMA query_only=ON")
        row = c.execute("""SELECT cp.captured_at FROM web_captures cp
            JOIN collection_runs cycle ON cycle.run_id=json_extract(cp.metadata,'$.capture_cycle')
            WHERE cycle.source='playwright-capture'
              AND json_extract(cp.metadata,'$.source_collection')=?
              AND lower(json_extract(cp.metadata,'$.registered_domain'))=?
            ORDER BY cp.id DESC LIMIT 1""", (COLLECTION_SOURCE, registered_domain.lower())).fetchone()
    if not row or not row[0]:
        return 0.0
    try:
        captured = datetime.fromisoformat(str(row[0]).replace("Z", "+00:00"))
        elapsed = max(0.0, (datetime.now(timezone.utc) - captured.astimezone(timezone.utc)).total_seconds())
    except (TypeError, ValueError):
        return minimum_delay
    return max(0.0, minimum_delay - elapsed)


def _extract_forms(dom):
    inputs = dom.get("inputs", [])
    types = Counter()
    for control in inputs:
        tag = str(control.get("tag", "")).lower()
        kind = str(control.get("type", "text") if tag == "input" else tag).lower()
        types[kind] += 1
    forms = []
    for item in dom.get("forms", []):
        forms.append({
            "method": str(item.get("method") or "GET").upper()[:20],
            "action": redact_url(item["action"]) if item.get("action") else "",
        })
    return {
        "form_count": len(dom.get("forms", [])),
        "input_count": len(inputs),
        "input_type_counts": dict(sorted(types.items())),
        "password_fields": types.get("password", 0),
        "email_fields": types.get("email", 0),
        "phone_fields": types.get("tel", 0),
        "hidden_fields": types.get("hidden", 0),
        "form_methods": dict(sorted(Counter(item["method"] for item in forms).items())),
        "forms": forms,
    }


def _url_features(value):
    parsed = urlsplit(value)
    host = parsed.hostname or ""
    return {
        "url_length": len(value), "hostname_length": len(host),
        "path_length": len(parsed.path),
        "path_depth": sum(bool(part) for part in parsed.path.split("/")),
        "query_parameter_count": len(parse_qsl(parsed.query, keep_blank_values=True)),
        "https": parsed.scheme.lower() == "https",
    }


def _domain_in_scope(final_url, registered_domain):
    if not final_url:
        return False
    try:
        _, host = plan.parse_http_url(final_url)
    except plan.PlanError:
        return False
    domain = registered_domain.lower().rstrip(".")
    return host == domain or host.endswith("." + domain)


def _validate_artifacts(bundle, result, config):
    raw = {}
    for name in ("page.html", "dom.json", "text.txt", "screenshot.png"):
        path = bundle.files.get(name)
        if path and Path(path).is_file():
            raw[name] = Path(path).read_bytes()
    clean_html = sanitize_artifact("page.html", raw["page.html"]) if "page.html" in raw else None
    clean_dom = sanitize_artifact("dom.json", raw["dom.json"]) if "dom.json" in raw else None
    clean_text = sanitize_artifact("text.txt", raw["text.txt"]) if "text.txt" in raw else None
    html_info = html_profile(Path(bundle.files["page.html"])) if "page.html" in raw else None
    dom = None
    if clean_dom:
        try:
            dom = json.loads(clean_dom.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            dom = None
    dom_valid = isinstance(dom, dict) and all(isinstance(dom.get(key), list) for key in ("forms", "inputs", "links", "buttons", "structure")) and isinstance(dom.get("visible_text"), str)
    text = None
    if clean_text is not None:
        try:
            text = clean_text.decode("utf-8")
        except UnicodeError:
            text = None
    text_aligned = bool(dom_valid and text is not None and " ".join(text.split()) == " ".join(dom["visible_text"].split()))
    image = result.get("evidence_quality", {}).get("screenshot_diagnostics", {})
    if "screenshot.png" in raw:
        image = screenshot_diagnostics(raw["screenshot.png"],
            int(config["browser"]["viewport"]["width"]), int(config["browser"]["viewport"]["height"]),
            expected_width=int(config["browser"]["viewport"]["width"]),
            expected_height=int(config["browser"]["viewport"]["height"]))
    image_valid = image.get("image_valid") is True
    image_blank = image.get("screenshot_near_blank") is True
    feature = _extract_forms(dom) if dom_valid else {
        "form_count": None, "input_count": None, "input_type_counts": {},
        "password_fields": None, "email_fields": None, "phone_fields": None,
        "hidden_fields": None, "form_methods": {}, "forms": [],
    }
    complete = {name: name in raw and len(raw[name]) > 0 for name in ("page.html", "dom.json", "text.txt", "screenshot.png")}
    valid = {
        "html_valid": bool(html_info and html_info["valid"]),
        "html_useful": bool(html_info and html_info["useful"]),
        "html_challenge_only": bool(html_info and html_info["partial_challenge"]),
        "dom_valid": bool(dom_valid), "text_utf8": text is not None,
        "text_matches_dom": bool(text_aligned), "screenshot_valid": bool(image_valid),
        "screenshot_near_blank": bool(image_blank),
    }
    return raw, feature, (text or ""), image, valid, complete


def _capture_status(result, bundle, final_url, candidate, artifacts):
    raw, _forms, text, image, checks, complete = artifacts
    if final_url and not _domain_in_scope(final_url, candidate["registered_domain"]):
        return "FAILED", "redirect_outside_verified_registered_domain"
    if checks.get("html_challenge_only") or (
        (result.get("navigation_status") in (401, 403, 429, 503)) and
        (CHALLENGE_TEXT.search(text) or len(text.strip()) < 240)
    ):
        return "CHALLENGE", "challenge_or_access_block_detected"
    if not result.get("navigation_success") or result.get("capture_status") in ("FAILED", "TIMEOUT"):
        return "FAILED", "navigation_or_collector_failure"
    required = all(complete.values()) and all((
        checks.get("html_useful"), checks.get("dom_valid"), checks.get("text_utf8"),
        checks.get("text_matches_dom"), checks.get("screenshot_valid"),
    ))
    if result.get("capture_status") == "SUCCESS" and required and not checks.get("screenshot_near_blank"):
        return "SUCCESS", "all_artifacts_valid_and_aligned"
    if bundle.files:
        return "PARTIAL", "artifact_or_evidence_quality_gate_failed"
    return "FAILED", "no_artifacts_available"


def _relative_paths(paths):
    result = {}
    for kind, raw in paths.items():
        if not raw:
            result[kind] = None
            continue
        path = Path(raw).resolve()
        if not path.is_relative_to(CAPTURE_ROOT.resolve()):
            raise CollectionError("published artifact escaped CAPTURE_ROOT")
        result[kind] = path.relative_to(CAPTURE_ROOT.resolve()).as_posix()
    return result


def _save_capture(database, candidate, url_id, collection_run_id, capture_cycle_id,
                  status, result, metadata, paths):
    captured_at = utc_now()
    final_url = redact_url(result.get("final_url")) if result.get("final_url") else None
    safe_metadata = {
        **metadata,
        "collection_run": collection_run_id,
        "capture_cycle": capture_cycle_id,
        "candidate_id": candidate["candidate_id"],
        "slot_id": candidate["slot_id"],
        "dataset_tier": candidate["dataset_tier"],
        "source_collection": COLLECTION_SOURCE,
        "collection_name": COLLECTION_NAME,
        "capture_status": status,
        "captured_at_utc": captured_at,
        "final_url": final_url,
        "redirect_chain": [redact_url(url) for url in result.get("redirect_chain", [])],
        "artifact_paths": paths,
        "review_status": "NOT_REVIEWED",
        "stage_labels": {},
        "stage_d_include_automatic": False,
    }
    with Database(database) as db:
        db.connection.execute("BEGIN IMMEDIATE")
        try:
            capture_id = db.save_capture(url_id, capture_status=status, captured_at=captured_at,
                final_url=final_url, html_path=paths.get("page.html"), dom_path=paths.get("dom.json"),
                screenshot_path=paths.get("screenshot.png"),
                metadata=json.dumps(safe_metadata, ensure_ascii=False, allow_nan=False))
            db.connection.commit()
            return int(capture_id), captured_at
        except BaseException:
            if db.connection.in_transaction:
                db.connection.rollback()
            raise


def _finalize_cycle(database, parent_run, cycle_id, phase, status, counts, browser_record=None):
    with Database(database) as db:
        db.connection.execute("BEGIN IMMEDIATE")
        try:
            child = db.connection.execute("SELECT metadata FROM collection_runs WHERE run_id=?", (cycle_id,)).fetchone()
            child_meta = json.loads(child[0] or "{}") if child else {}
            child_meta.update({"capture_status_counts": dict(counts), "finished_at": utc_now(),
                               "browser_config": browser_record or child_meta.get("browser_config")})
            db.update_collection_run(cycle_id, status=status, finished_at=utc_now(), metadata=child_meta)
            row = db.connection.execute("SELECT metadata FROM collection_runs WHERE run_id=?", (parent_run,)).fetchone()
            parent_meta = json.loads(row[0] or "{}") if row else {}
            for batch in parent_meta.get("capture_batches", []):
                if batch.get("capture_cycle_id") == cycle_id:
                    batch["status"] = status
                    batch["finished_at"] = utc_now()
                    batch["capture_status_counts"] = dict(counts)
                    break
            parent_meta["latest_batch"] = phase
            parent_meta["updated_at"] = utc_now()
            db.update_collection_run(parent_run, status="FINISHED" if status == "FINISHED" else "INTERRUPTED",
                                     finished_at=utc_now() if status == "FINISHED" else None,
                                     metadata=parent_meta)
            db.connection.commit()
        except BaseException:
            if db.connection.in_transaction:
                db.connection.rollback()
            raise


def _write_execution_event(event):
    EXECUTION_EVENTS.parent.mkdir(parents=True, exist_ok=True)
    with EXECUTION_EVENTS.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(event, ensure_ascii=False, allow_nan=False) + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def _read_jsonl(path):
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            rows.append(item)
    return rows


def _current_capture_rows(database, collection_run_id):
    with sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True, timeout=5) as c:
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA query_only=ON")
        rows = c.execute("""SELECT cp.id capture_id,cp.url_id sample_id,cp.capture_status,
            cp.captured_at,cp.final_url,cp.html_path,cp.dom_path,cp.screenshot_path,cp.metadata
            FROM web_captures cp JOIN collection_runs cycle
              ON cycle.run_id=json_extract(cp.metadata,'$.capture_cycle')
            WHERE cycle.source='playwright-capture'
              AND json_extract(cycle.metadata,'$.collection_run')=? ORDER BY cp.id""", (collection_run_id,)).fetchall()
    result = []
    for row in rows:
        try:
            metadata = json.loads(row["metadata"] or "{}")
        except (TypeError, ValueError):
            metadata = {}
        result.append({**dict(row), "metadata": metadata})
    return result


def _artifact_integrity(metadata):
    paths = metadata.get("artifact_paths", {}) if isinstance(metadata, dict) else {}
    expected_hashes = metadata.get("artifact_hashes", {}) if isinstance(metadata, dict) else {}
    root = CAPTURE_ROOT.resolve()
    complete = {}
    hash_checks = {}
    for name in ("page.html", "dom.json", "text.txt", "screenshot.png"):
        relative = paths.get(name)
        expected = expected_hashes.get(name)
        if not relative or not expected:
            complete[name] = False
            hash_checks[name] = "MISSING"
            continue
        try:
            artifact = (root / str(relative)).resolve()
            if not artifact.is_relative_to(root) or not artifact.is_file():
                complete[name] = False
                hash_checks[name] = "MISSING"
                continue
            actual = hashlib.sha256(artifact.read_bytes()).hexdigest()
            ok = actual == expected
            complete[name] = bool(ok and artifact.stat().st_size > 0)
            hash_checks[name] = "OK" if ok else "MISMATCH"
        except OSError:
            complete[name] = False
            hash_checks[name] = "MISSING"
    return complete, hash_checks


def _write_actual_manifest(database, collection_run_id, candidates):
    by_id = {row["candidate_id"]: row for row in candidates}
    captures = _current_capture_rows(database, collection_run_id)
    with sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True, timeout=5) as c:
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA query_only=ON")
        stage_rows = c.execute(
            "SELECT sample_id,stage,label FROM review_labels WHERE collection_run_id=?",
            (collection_run_id,),
        ).fetchall()
        stage_d_rows = c.execute("""SELECT u.id sample_id,d.decision FROM url_scans s
            JOIN urls u ON u.id=s.url_id
            LEFT JOIN ml_dataset_reviews d ON d.normalized_url=u.normalized_url
            WHERE s.run_id=?""", (collection_run_id,)).fetchall()
    labels_by_sample = {}
    for item in stage_rows:
        labels_by_sample.setdefault(int(item["sample_id"]), {})[item["stage"]] = item["label"]
    stage_d_by_sample = {int(item["sample_id"]): (item["decision"] or "PENDING") for item in stage_d_rows}
    def review_fields(sample_id):
        labels = labels_by_sample.get(int(sample_id), {}) if str(sample_id or "").isdigit() else {}
        stage_d = stage_d_by_sample.get(int(sample_id), "PENDING") if str(sample_id or "").isdigit() else "PENDING"
        complete = all(stage in labels for stage in ("QUALITY", "VIETNAM", "PHISHING")) and stage_d != "PENDING"
        reviewed = bool(labels) or stage_d != "PENDING"
        status = "REVIEWED" if complete else "PARTIALLY_REVIEWED" if reviewed else "NOT_REVIEWED"
        return {
            "review_status": status,
            "stage_a_label": labels.get("QUALITY", ""),
            "stage_b_label": labels.get("VIETNAM", ""),
            "stage_c_label": labels.get("PHISHING", ""),
            "stage_d_decision": stage_d,
        }
    rows = []
    by_candidate = {}
    for capture in captures:
        metadata = capture["metadata"]
        candidate_id = metadata.get("candidate_id", "")
        candidate = by_id.get(candidate_id, {})
        hashes = metadata.get("artifact_hashes", {})
        paths = metadata.get("artifact_paths", {})
        evidence = metadata.get("evidence_quality", {})
        forms = metadata.get("form_features", {})
        language = metadata.get("language", {})
        completeness, hash_checks = _artifact_integrity(metadata)
        completeness["sha256_checks"] = hash_checks
        attempt_number = len(by_candidate.get(candidate_id, [])) + 1
        row = {
            "collection_run_id": collection_run_id,
            "candidate_id": candidate_id,
            "slot_id": metadata.get("slot_id", candidate.get("slot_id", "")),
            "dataset_tier": metadata.get("dataset_tier", candidate.get("dataset_tier", "")),
            "sample_id": capture["sample_id"],
            "attempt_number": attempt_number,
            "capture_id": capture["capture_id"],
            "capture_cycle_id": metadata.get("capture_cycle"),
            "capture_status": capture["capture_status"],
            "navigation_status": metadata.get("navigation_status"),
            "original_url": metadata.get("original_url", redact_url(candidate.get("proposed_url", ""))),
            "final_url": capture.get("final_url") or "",
            "redirect_chain": json.dumps(metadata.get("redirect_chain", []), ensure_ascii=False),
            "registered_domain": metadata.get("registered_domain", candidate.get("registered_domain", "")),
            "hostname": metadata.get("hostname", candidate.get("hostname", "")),
            "source_organization": metadata.get("source_organization", candidate.get("brand", "")),
            "verification_status": metadata.get("verification_status", candidate.get("verification_status", "")),
            "verification_evidence": metadata.get("verification_evidence", ""),
            "verification_checked_at": metadata.get("verification_checked_at", candidate.get("verification_checked_at", "")),
            "capture_timestamp_utc": capture["captured_at"],
            "browser_version": metadata.get("browser_version", ""),
            "viewport": json.dumps(metadata.get("browser_config", {}).get("viewport", {}), ensure_ascii=False),
            "locale": metadata.get("browser_config", {}).get("locale", ""),
            "timezone_id": metadata.get("browser_config", {}).get("timezone_id", ""),
            "capture_duration_ms": metadata.get("capture_duration_ms"),
            "language_detected": language.get("label", "UNKNOWN"),
            "language_evidence": json.dumps(language.get("evidence", {}), ensure_ascii=False),
            "url_features": json.dumps(metadata.get("url_features", {}), ensure_ascii=False),
            "form_features": json.dumps(forms, ensure_ascii=False),
            "capture_status_reason": metadata.get("capture_status_reason", ""),
            "artifact_validity": json.dumps(metadata.get("artifact_validity", {}), sort_keys=True),
            "artifact_completeness": json.dumps(completeness, sort_keys=True),
            "html_path": paths.get("page.html") or "",
            "dom_path": paths.get("dom.json") or "",
            "text_path": paths.get("text.txt") or "",
            "screenshot_path": paths.get("screenshot.png") or "",
            "capture_metadata_path": metadata.get("capture_metadata_path", ""),
            "sha256_html": hashes.get("page.html", ""),
            "sha256_dom": hashes.get("dom.json", ""),
            "sha256_text": hashes.get("text.txt", ""),
            "sha256_screenshot": hashes.get("screenshot.png", ""),
            "error_fields": ",".join(metadata.get("error_fields", [])),
            "error_information": json.dumps(metadata.get("error_information", {}), ensure_ascii=False, sort_keys=True),
            "skip_reason": "",
            **review_fields(capture["sample_id"]),
        }
        rows.append(row)
        by_candidate.setdefault(candidate_id, []).append(row)
    for candidate_id, candidate in by_id.items():
        if candidate_id not in by_candidate:
            rows.append({
                "collection_run_id": collection_run_id, "candidate_id": candidate_id,
                "slot_id": candidate.get("slot_id", ""), "dataset_tier": candidate.get("dataset_tier", ""),
                "sample_id": "", "attempt_number": 0, "capture_id": "", "capture_cycle_id": "",
                "capture_status": "NOT_ATTEMPTED", "navigation_status": "",
                "original_url": redact_url(candidate.get("proposed_url", "")), "final_url": "",
                "redirect_chain": "[]", "registered_domain": candidate.get("registered_domain", ""),
                "hostname": candidate.get("hostname", ""), "source_organization": candidate.get("brand", ""),
                "verification_status": candidate.get("verification_status", ""),
                "verification_evidence": redact_text(candidate.get("verification_evidence", "")),
                "verification_checked_at": candidate.get("verification_checked_at", ""),
                "capture_timestamp_utc": "", "browser_version": "", "viewport": "{}", "locale": "",
                "timezone_id": "", "capture_duration_ms": "", "language_detected": "UNKNOWN",
                "language_evidence": "{}", "url_features": "{}", "form_features": "{}",
                "capture_status_reason": "", "artifact_validity": "{}", "artifact_completeness": "{}",
                "html_path": "", "dom_path": "", "text_path": "",
                "screenshot_path": "", "capture_metadata_path": "", "sha256_html": "", "sha256_dom": "",
                "sha256_text": "", "sha256_screenshot": "", "error_fields": "",
                "error_information": "{}", "skip_reason": "",
                **review_fields(""),
            })
    for event in _read_jsonl(EXECUTION_EVENTS):
        if event.get("collection_run_id") != collection_run_id or event.get("status") != "SKIPPED":
            continue
        candidate = by_id.get(event.get("candidate_id"), {})
        rows.append({
            "collection_run_id": collection_run_id, "candidate_id": event.get("candidate_id", ""),
            "slot_id": candidate.get("slot_id", ""), "dataset_tier": candidate.get("dataset_tier", ""),
            "sample_id": event.get("sample_id", ""), "attempt_number": "", "capture_id": "",
            "capture_cycle_id": event.get("capture_cycle_id", ""), "capture_status": "SKIPPED",
            "navigation_status": "", "original_url": redact_url(candidate.get("proposed_url", "")),
            "final_url": "", "redirect_chain": "[]", "registered_domain": candidate.get("registered_domain", ""),
            "hostname": candidate.get("hostname", ""), "source_organization": candidate.get("brand", ""),
            "verification_status": candidate.get("verification_status", ""),
            "verification_evidence": redact_text(candidate.get("verification_evidence", "")),
            "verification_checked_at": candidate.get("verification_checked_at", ""),
            "capture_timestamp_utc": event.get("timestamp", ""), "browser_version": "", "viewport": "{}",
            "locale": "", "timezone_id": "", "capture_duration_ms": "", "language_detected": "UNKNOWN",
            "language_evidence": "{}", "url_features": "{}", "form_features": "{}",
            "capture_status_reason": "", "artifact_validity": "{}",
            "artifact_completeness": "{}", "html_path": "", "dom_path": "", "text_path": "",
            "screenshot_path": "", "capture_metadata_path": "", "sha256_html": "", "sha256_dom": "",
            "sha256_text": "", "sha256_screenshot": "", "error_fields": "",
            "error_information": "{}",
            "skip_reason": event.get("reason", ""), **review_fields(event.get("sample_id", "")),
        })
    rows.sort(key=lambda row: (row.get("dataset_tier", ""), row.get("slot_id", ""),
                              row.get("candidate_id", ""), int(row.get("attempt_number") or 0), row.get("capture_status", "")))
    ACTUAL_MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".trusted_safe_manifest_", suffix=".tmp", dir=ACTUAL_MANIFEST.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=MANIFEST_COLUMNS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, ACTUAL_MANIFEST)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise
    return rows


def _build_report(database, collection_run_id, master, eligible, manifest_rows):
    capture_rows = _current_capture_rows(database, collection_run_id)
    skipped = [row for row in _read_jsonl(EXECUTION_EVENTS)
               if row.get("collection_run_id") == collection_run_id and row.get("status") == "SKIPPED"]
    latest = {}
    for row in capture_rows:
        candidate_id = row["metadata"].get("candidate_id")
        if candidate_id:
            latest[candidate_id] = row
    candidate_statuses = Counter(row["capture_status"] for row in latest.values())
    latest_ids = set(latest)
    candidate_statuses["SKIPPED"] = len({
        row.get("candidate_id") for row in skipped
        if row.get("candidate_id") and row.get("candidate_id") not in latest_ids
    })
    pilot_ids = {row["candidate_id"] for row in _read_csv(DEFAULT_PILOT)}
    pilot_statuses = Counter(latest[cid]["capture_status"] for cid in pilot_ids if cid in latest)
    pilot_not_started = len(pilot_ids - set(latest))
    manifest_by_capture = {str(row["capture_id"]): row for row in manifest_rows if row.get("capture_id")}
    complete = 0
    valid_artifact_counts = Counter()
    hash_mismatch_count = 0
    missing_artifact_count = 0
    forms_total = Counter()
    form_present = 0
    form_count_dist = Counter()
    input_count_dist = Counter()
    languages = Counter()
    domain_counts = Counter()
    hash_counts = {kind: Counter() for kind in ("page.html", "dom.json", "text.txt", "screenshot.png")}
    duplicate_rows = Counter()
    url_lengths = []; path_depths = []; query_counts = []
    for row in latest.values():
        meta = row["metadata"]
        manifest = manifest_by_capture.get(str(row["capture_id"]), {})
        try:
            integrity = json.loads(manifest.get("artifact_completeness") or "{}")
        except (TypeError, json.JSONDecodeError):
            integrity = {}
        hash_checks = integrity.get("sha256_checks", {})
        if all(integrity.get(name) is True for name in ("page.html", "dom.json", "text.txt", "screenshot.png")):
            complete += 1
        for name in ("page.html", "dom.json", "text.txt", "screenshot.png"):
            if integrity.get(name) is True:
                valid_artifact_counts[name] += 1
            if hash_checks.get(name) == "MISMATCH":
                hash_mismatch_count += 1
            elif hash_checks.get(name) == "MISSING":
                missing_artifact_count += 1
        features = meta.get("form_features", {})
        form_count_dist[str(features.get("form_count")) if features.get("form_count") is not None else "UNKNOWN"] += 1
        input_count_dist[str(features.get("input_count")) if features.get("input_count") is not None else "UNKNOWN"] += 1
        if features.get("form_count") is not None:
            form_present += int(features.get("form_count", 0) > 0)
            for key, value in features.get("input_type_counts", {}).items():
                forms_total[key] += value
        languages[meta.get("language", {}).get("label", "UNKNOWN")] += 1
        domain_counts[meta.get("registered_domain", "UNKNOWN")] += 1
        url_features = meta.get("url_features", {})
        if isinstance(url_features.get("url_length"), int): url_lengths.append(url_features["url_length"])
        if isinstance(url_features.get("path_depth"), int): path_depths.append(url_features["path_depth"])
        if isinstance(url_features.get("query_parameter_count"), int): query_counts.append(url_features["query_parameter_count"])
        for kind, digest in meta.get("artifact_hashes", {}).items():
            if digest and hash_checks.get(kind) == "OK":
                hash_counts[kind][digest] += 1
    for kind, counts in hash_counts.items():
        duplicate_rows[kind] = sum(n - 1 for n in counts.values() if n > 1)
    candidate_rows = _read_csv(DEFAULT_CANDIDATES)
    disposition_counts = Counter(row.get("candidate_disposition", "UNVERIFIED") for row in candidate_rows)
    tier_captured = Counter(row["metadata"].get("dataset_tier", "UNKNOWN") for row in latest.values())
    with sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True, timeout=5) as c:
        c.execute("PRAGMA query_only=ON")
        run_row = c.execute("SELECT metadata FROM collection_runs WHERE run_id=?", (collection_run_id,)).fetchone()
    try:
        run_metadata = json.loads(run_row[0] or "{}") if run_row else {}
    except (TypeError, ValueError):
        run_metadata = {}
    batch_statuses = []
    for batch in run_metadata.get("capture_batches", []):
        counts = batch.get("capture_status_counts", {})
        rendered = ", ".join(
            f"{name} {counts[name]}" for name in ("SUCCESS", "PARTIAL", "CHALLENGE", "FAILED", "SKIPPED")
            if counts.get(name)
        ) or "no candidate attempts"
        batch_statuses.append(f"- {batch.get('phase', 'UNKNOWN')}: {rendered}.")
    exception_groups = {}
    for candidate_id, row in latest.items():
        metadata = row["metadata"]
        status = row["capture_status"]
        reason = metadata.get("capture_status_reason", "unknown")
        if status in ("CHALLENGE", "FAILED"):
            exception_groups.setdefault((status, reason), []).append(candidate_id)
    exception_lines = []
    for (status, reason), candidate_ids in sorted(exception_groups.items()):
        reason_label = {
            "challenge_or_access_block_detected": "stopped at challenge/access block; no bypass",
            "redirect_outside_verified_registered_domain": "redirect outside the verified registered domain; no artifacts published",
            "navigation_or_collector_failure": "navigation or collector failure",
        }.get(reason, reason)
        exception_lines.append(f"- {status} ({reason_label}): {', '.join(sorted(candidate_ids))}.")
    tier_missing = {tier: 116 - sum(1 for row in master if row.get("dataset_tier") == tier and row.get("candidate_id"))
                    for tier in "ABC"}
    legacy_report = {}
    if (PLAN_DIR / "safe_pilot_quality_report.json").is_file():
        try:
            legacy_report = json.loads((PLAN_DIR / "safe_pilot_quality_report.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            legacy_report = {}
    db_state = _readonly_existing(database, collection_run_id)
    with sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True, timeout=5) as c:
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA query_only=ON")
        review_rows = c.execute(
            "SELECT sample_id,stage,label FROM review_labels WHERE collection_run_id=?",
            (collection_run_id,),
        ).fetchall()
        member_rows = c.execute("""SELECT DISTINCT u.id sample_id,u.normalized_url FROM url_scans s
            JOIN urls u ON u.id=s.url_id WHERE s.run_id=?""", (collection_run_id,)).fetchall()
        stage_d_rows = c.execute("""SELECT u.id sample_id,d.decision FROM url_scans s
            JOIN urls u ON u.id=s.url_id
            LEFT JOIN ml_dataset_reviews d ON d.normalized_url=u.normalized_url
            WHERE s.run_id=?""", (collection_run_id,)).fetchall()
    review_by_sample = {}
    stage_label_counts = {stage: Counter() for stage in ("QUALITY", "VIETNAM", "PHISHING")}
    for item in review_rows:
        review_by_sample.setdefault(int(item["sample_id"]), {})[item["stage"]] = item["label"]
        stage_label_counts.setdefault(item["stage"], Counter())[item["label"]] += 1
    stage_d_by_sample = {int(item["sample_id"]): (item["decision"] or "PENDING") for item in stage_d_rows}
    stage_d_counts = Counter(stage_d_by_sample.get(int(item["sample_id"]), "PENDING") for item in member_rows)
    samples_awaiting_review = sum(
        not all(stage in review_by_sample.get(int(item["sample_id"]), {})
                for stage in ("QUALITY", "VIETNAM", "PHISHING"))
        or stage_d_by_sample.get(int(item["sample_id"]), "PENDING") == "PENDING"
        for item in member_rows
    )
    filled = sum(bool(row.get("candidate_id")) for row in master)
    blank = len(master) - filled
    status_lines = [f"- {name}: {candidate_statuses.get(name, 0)}" for name in ("SUCCESS", "PARTIAL", "CHALLENGE", "FAILED", "SKIPPED")]
    lines = [
        "# ViPhish Trusted SAFE Collection Report", "",
        f"Generated: {utc_now()}", f"Collection ID: `{collection_run_id}`",
        f"Collection name: **{COLLECTION_NAME}**", "",
        "## Source plan", "",
        f"- Master plan: {len(master)} slots (A/B/C 116 each).",
        f"- Assigned, verified-function candidates: {len(eligible)} across {len({r['registered_domain'] for r in eligible})} registered domains.",
        f"- Candidate research dispositions: {dict(disposition_counts)} across {len(candidate_rows)} route records.",
        f"- Unfilled slots: {blank} (A {tier_missing['A']}, B {tier_missing['B']}, C {tier_missing['C']}); blocked/deferred research routes stay outside the collection.",
        f"- Captured or otherwise attempted unique candidates: {len(latest)} / {len(eligible)}.",
        f"- Captured candidates by addition tier: {dict(tier_captured)}.",
        "", "## Capture status (latest result per candidate)", "", *status_lines,
        f"- Actual capture records: {len(capture_rows)}; idempotency/resume skip events: {len(skipped)} (these do not add a second candidate result).",
        f"- Pilot statuses: {dict(pilot_statuses)}; not started: {pilot_not_started}.",
        "", "## Batch outcomes", "", *batch_statuses,
        "- SKIPPED counts are resume/idempotency events and do not represent new captures." if batch_statuses else "",
        "", "## Candidate exceptions for review", "", *exception_lines,
        f"- PARTIAL: {candidate_statuses.get('PARTIAL', 0)} candidates; see `artifact_validity`, `artifact_completeness`, and `error_information` in the manifest.",
        f"- Complete HTML/DOM/text/screenshot bundles with verified SHA-256: {complete}/{len(latest)} latest candidate records.",
        f"- Verified artifact files by modality: {dict(valid_artifact_counts)}; SHA-256 mismatches: {hash_mismatch_count}; missing/unverifiable artifacts: {missing_artifact_count}.",
        f"- Form counts per candidate: {dict(form_count_dist)}; input counts: {dict(input_count_dist)}; input types: {dict(forms_total)}; candidates with an observed form: {form_present}.",
        f"- Detected language labels: {dict(languages)}.",
        f"- Registered-domain distribution: {dict(domain_counts)}.",
        f"- Exact artifact duplicates across latest candidate captures (extra rows): {dict(duplicate_rows)}; duplicate rates use {len(latest)} unique candidate captures as denominator.",
        f"- URL length min/max: {(min(url_lengths), max(url_lengths)) if url_lengths else None}; path depth min/max: {(min(path_depths), max(path_depths)) if path_depths else None}; query-count min/max: {(min(query_counts), max(query_counts)) if query_counts else None}.",
        "", "## ViPhish integration", "",
        f"- Source code: `{COLLECTION_SOURCE}`; run status: `{db_state['status']}`.",
        f"- Run membership rows: {db_state['members']}; capture records: {db_state['captures']}; review labels written: {db_state['review_labels']}; completed review stages: {db_state['completed_stages']}.",
        f"- Samples still needing one or more review stages: {samples_awaiting_review} of {len(member_rows)}.",
        f"- Stage A labels: {dict(stage_label_counts['QUALITY'])}; Stage B labels: {dict(stage_label_counts['VIETNAM'])}; Stage C labels: {dict(stage_label_counts['PHISHING'])}; Stage D decisions: {dict(stage_d_counts)}.",
        "- Existing Stage A labels are preserved; Stage B/C labels remain pending. No Stage D INCLUDE was written.",
        "- Only Stage D INCLUDE records from the existing review workflow can enter the ML training page.",
        "", "## Artifact and provenance files", "",
        f"- Actual capture manifest: `{ACTUAL_MANIFEST.relative_to(ROOT)}`.",
        f"- Execution skip/resume events: `{EXECUTION_EVENTS.relative_to(ROOT)}`.",
        f"- Artifacts are stored below `{CAPTURE_ROOT.relative_to(ROOT)}` and linked through `web_captures`.",
        *([f"- Earlier DB-free pilot retained separately: {legacy_report.get('capture_count', 0)} captures; statuses {legacy_report.get('capture_status_counts', {})}; report `{(PLAN_DIR / 'safe_pilot_quality_report.json').relative_to(ROOT)}`. This historical run is not counted in the integrated collection or its manifest."] if legacy_report else []),
        "", "## Follow-up and gaps", "",
        f"- Candidate pool has {len(eligible)} verified routes; {blank} of 348 plan slots are still unfilled.",
        "- CHALLENGE, PARTIAL and FAILED captures must be checked in Stage A and may be excluded; no bypass or repeated challenge retry is allowed.",
        "- Form, language and URL distributions describe captured content only. Expected-language values in the master plan remain hypotheses.",
        "- Candidate membership never implies a SAFE Stage C label or a Stage D INCLUDE decision.",
    ]
    REPORT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"capture_status_counts": dict(candidate_statuses), "capture_attempts": len(capture_rows),
            "resume_skip_events": len(skipped),
            "candidate_ids_attempted": len(latest), "pilot_statuses": dict(pilot_statuses),
            "batch_statuses": {batch.get("phase", "UNKNOWN"): batch.get("capture_status_counts", {})
                               for batch in run_metadata.get("capture_batches", [])},
            "candidate_exceptions": {f"{status}:{reason}": sorted(candidate_ids)
                                     for (status, reason), candidate_ids in exception_groups.items()},
            "artifact_completeness": {"all_four_sha256_verified": complete, "candidates": len(latest),
                "valid_by_modality": dict(valid_artifact_counts), "sha256_mismatches": hash_mismatch_count,
                "missing_or_unverifiable": missing_artifact_count},
            "candidate_research_dispositions": dict(disposition_counts),
            "review_progress": {"stage_a": dict(stage_label_counts["QUALITY"]),
                "stage_b": dict(stage_label_counts["VIETNAM"]),
                "stage_c": dict(stage_label_counts["PHISHING"]),
                "stage_d": dict(stage_d_counts), "samples_awaiting_review": samples_awaiting_review},
            "unfilled_slots_by_tier": tier_missing,
            "exact_duplicate_artifact_rows": dict(duplicate_rows),
            "database": db_state}


def _active_capture_check(database, run_id):
    active_tasks = _active_task_rows()
    active_processes = _active_collection_processes()
    if active_tasks or active_processes:
        raise CollectionError("another ViPhish collection is active; leave it running and retry later")


def _skip_event(collection_run_id, capture_cycle_id, candidate, reason, sample_id=None):
    event = {"timestamp": utc_now(), "collection_run_id": collection_run_id,
             "capture_cycle_id": capture_cycle_id, "candidate_id": candidate["candidate_id"],
             "sample_id": sample_id, "status": "SKIPPED", "reason": reason}
    _write_execution_event(event)
    print(json.dumps({"candidate_id": candidate["candidate_id"], "status": "SKIPPED", "reason": reason}), flush=True)


async def _capture_phase(database, config, rows, collection_run_id, phase, *, retry_failed=False):
    from backend.modules.collection.playwright.collector import PlaywrightCollector
    from backend.modules.collection.playwright.artifacts import Bundle

    capture_cycle_id = "capture-" + uuid.uuid4().hex
    policy = config["network_policy"]
    delay = float(policy["minimum_delay_per_registered_domain_seconds"])
    counts = Counter()
    _active_capture_check(database, collection_run_id)
    pending = []
    for candidate in rows:
        action, reason = _candidate_attempt_action(database, collection_run_id,
            candidate["candidate_id"], retry_failed)
        if action == "SKIPPED":
            existing = _latest_candidate_state(database, collection_run_id, candidate["candidate_id"])
            sample_id = existing[-1]["metadata"].get("sample_id") if existing else None
            _skip_event(collection_run_id, "", candidate, reason, sample_id)
            counts["SKIPPED"] += 1
        else:
            pending.append(candidate)
    if not pending:
        return dict(counts)
    base_config = collector_config(config, collection_run_id, capture_cycle_id)
    async with PlaywrightCollector(base_config, CAPTURE_ROOT) as collector:
        browser_version = str(getattr(collector.browser, "version", "UNKNOWN"))
        browser_record = _config_record(config, browser_version)
        _ensure_run(database, collection_run_id, config["_manifest_sha256"], config, config["_candidate_count"])
        _create_capture_cycle(database, collection_run_id, phase, config, capture_cycle_id)
        cycle_created = True
        try:
            for index, candidate in enumerate(pending, start=1):
                _active_capture_check(database, collection_run_id)
                action, reason = _candidate_attempt_action(database, collection_run_id,
                    candidate["candidate_id"], retry_failed)
                existing = _latest_candidate_state(database, collection_run_id, candidate["candidate_id"])
                sample_id = existing[-1]["metadata"].get("sample_id") if existing else None
                if action == "SKIPPED":
                    _skip_event(collection_run_id, capture_cycle_id, candidate, reason, sample_id)
                    counts["SKIPPED"] += 1
                    continue
                url_id, _membership_id, _created = _ensure_membership(database, collection_run_id, candidate)
                wait = _domain_delay_remaining(database, candidate["registered_domain"], delay)
                if wait > 0:
                    await asyncio.sleep(wait)
                started_at = utc_now()
                started = time.monotonic()
                result = None
                bundle = None
                capture_session_id = f"{collection_run_id}-{candidate['candidate_id']}-{uuid.uuid4().hex[:12]}"
                try:
                    result = await collector.capture({"id": url_id, "capture_url": candidate["proposed_url"]})
                    bundle = result.get("bundle")
                    if bundle is None:
                        raise CollectionError("collector returned no artifact bundle")
                except asyncio.CancelledError:
                    if bundle and bundle.files:
                        try: bundle.discard()
                        except Exception: pass
                    raise
                except Exception as exc:
                    result = {"final_url": None, "redirect_chain": [], "navigation_status": None,
                        "navigation_success": False, "capture_status": "FAILED", "errors": {"collector": type(exc).__name__},
                        "elapsed": time.monotonic() - started, "evidence_quality": {}, "timings_ms": {}}
                    bundle = Bundle(CAPTURE_ROOT, url_id)
                final_url = redact_url(result["final_url"]) if result.get("final_url") else None
                artifacts = _validate_artifacts(bundle, result, config)
                status, status_reason = _capture_status(result, bundle, final_url, candidate, artifacts)
                if status == "FAILED" and status_reason == "redirect_outside_verified_registered_domain":
                    if bundle.files:
                        bundle.discard()
                    artifacts = _validate_artifacts(bundle, {**result, "evidence_quality": {}}, config)
                raw, form_features, visible_text, image_diag, checks, complete = artifacts
                safe_text = sanitize_artifact("text.txt", raw["text.txt"]).decode("utf-8", errors="replace") if "text.txt" in raw else ""
                from profile_phishing import language_from_visible_text
                language, language_evidence = language_from_visible_text(safe_text)
                url_features = _url_features(redact_url(candidate["proposed_url"]))
                clean_evidence = {
                    "candidate_id": candidate["candidate_id"], "slot_id": candidate["slot_id"],
                    "dataset_tier": candidate["dataset_tier"], "sample_id": url_id,
                    "collection_run_id": collection_run_id, "capture_cycle_id": capture_cycle_id,
                    "source_collection": COLLECTION_SOURCE, "collection_name": COLLECTION_NAME,
                    "source_organization": candidate.get("brand") or "",
                    "original_url": redact_url(candidate["proposed_url"]), "final_url": final_url,
                    "redirect_chain": [redact_url(url) for url in result.get("redirect_chain", [])],
                    "registered_domain": candidate["registered_domain"], "hostname": candidate["hostname"],
                    "verification_status": candidate["verification_status"],
                    "verification_evidence": redact_text(candidate["verification_evidence"]),
                    "verification_checked_at": candidate["verification_checked_at"],
                    "capture_timestamp_utc": utc_now(), "browser_config": browser_record,
                    "navigation_status": result.get("navigation_status"), "capture_status": status,
                    "capture_status_reason": status_reason,
                    "capture_duration_ms": round((time.monotonic() - started) * 1000, 3),
                    "url_features": url_features, "form_features": form_features,
                    "language": {"label": language, "evidence": language_evidence},
                    "evidence_quality": result.get("evidence_quality", {}),
                    "artifact_validity": checks, "artifact_completeness": complete,
                    "screenshot_diagnostics": image_diag,
                    "error_fields": sorted((result.get("errors") or {}).keys()),
                    "review_status": "NOT_REVIEWED", "stage_labels": {},
                    "stage_d_include_automatic": False,
                }
                published = {"directory": None, "metadata": None, "artifacts": {}}
                if bundle.files:
                    published = publish_safe_bundle(bundle, capture_session_id, clean_evidence)
                    safe_paths = _relative_paths(published["artifacts"])
                    sidecar_rel = _relative_paths({"metadata": published["metadata"]})["metadata"]
                    sidecar = json.loads(Path(published["metadata"]).read_text(encoding="utf-8"))
                    artifact_hashes = {name: entry["sha256"] for name, entry in sidecar.get("artifacts", {}).items()}
                else:
                    safe_paths = {"page.html": None, "dom.json": None, "text.txt": None, "screenshot.png": None}
                    sidecar_rel = None
                    artifact_hashes = {}
                    try: bundle.discard_empty()
                    except Exception: pass
                errors = result.get("errors") or {}
                safe_errors = {str(key)[:60]: redact_text(str(value))[:240] for key, value in errors.items()}
                database_metadata = {
                    **clean_evidence,
                    "browser_version": browser_version,
                    "error_fields": sorted(safe_errors), "error_information": safe_errors,
                    "artifact_paths": safe_paths, "capture_metadata_path": sidecar_rel,
                "text_path": safe_paths.get("text.txt"),
                    "artifact_hashes": artifact_hashes,
                    "artifact_sizes": {name: len(raw.get(name, b"")) for name in ("page.html", "dom.json", "text.txt", "screenshot.png")},
                    "elapsed_seconds": round(time.monotonic() - started, 3),
                }
                capture_id, captured_at = _save_capture(database, candidate, url_id,
                    collection_run_id, capture_cycle_id, status, result, database_metadata, safe_paths)
                if sidecar_rel:
                    sidecar_path = CAPTURE_ROOT / sidecar_rel
                    sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
                    sidecar["database_capture_id"] = capture_id
                    sidecar["database_sample_id"] = url_id
                    _atomic_json(sidecar_path, sidecar)
                counts[status] += 1
                print(json.dumps({"phase": phase, "candidate_id": candidate["candidate_id"],
                    "capture_id": capture_id, "status": status, "reason": status_reason,
                    "artifact_count": len(artifact_hashes)}, ensure_ascii=False), flush=True)
            _finalize_cycle(database, collection_run_id, capture_cycle_id, phase, "FINISHED", counts, browser_record)
            cycle_created = False
        except BaseException:
            if cycle_created:
                try:
                    _finalize_cycle(database, collection_run_id, capture_cycle_id, phase, "INTERRUPTED", counts, browser_record)
                except Exception:
                    pass
            raise
    return dict(counts)


def _write_summary(database_path, collection_run_id, master, eligible):
    rows = _write_actual_manifest(database_path, collection_run_id, eligible)
    return _build_report(database_path, collection_run_id, master, eligible, rows)


def _dry_run(database_path, run_id, scope_rows, eligible):
    _assert_main_database(database_path)
    existing = _readonly_existing(database_path, run_id)
    database_active_rows = _active_runs(database_path, run_id)
    active_tasks = _active_task_rows()
    active_processes = _active_collection_processes()
    return {
        "mode": "OFFLINE_DRY_RUN", "collection_name": COLLECTION_NAME,
        "collection_source": COLLECTION_SOURCE, "run_id": run_id,
        "scope_candidates": len(scope_rows), "verified_function_candidates": len(eligible),
        "assigned_slots": len(eligible), "unfilled_slots": 348 - len(eligible),
        "existing_run": existing,
        "live_task_manager_tasks": active_tasks,
        "live_collection_processes": active_processes,
        "stale_database_run_rows_without_live_owner": database_active_rows if not active_tasks and not active_processes else [],
        "other_active_collections": database_active_rows if active_tasks or active_processes else [],
        "collection_started": False, "database_opened_read_only": True,
        "browser_started": False, "network_used": False, "artifacts_created": False,
        "manager_database_opened_read_only": True,
        "review_labels_written": False, "stage_mutations": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--dry-run", action="store_true")
    action.add_argument("--execute", action="store_true")
    parser.add_argument("--owner-approved", action="store_true", help="user explicitly authorized live SAFE collection in the active session")
    parser.add_argument("--scope", choices=("pilot", "A", "B", "C", "all"), default="pilot")
    parser.add_argument("--retry-failed", action="store_true", help="allow one retry for a prior FAILED or PARTIAL candidate")
    parser.add_argument("--master", type=Path, default=DEFAULT_MASTER)
    parser.add_argument("--pilot", type=Path, default=DEFAULT_PILOT)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--database", type=Path, default=MAIN_DATABASE)
    args = parser.parse_args(argv)
    lock_handle = None
    try:
        config, master, eligible, pilot, manifest_sha256 = _load_scope(args.master, args.pilot, args.config)
        _assert_main_database(args.database)
        run_id = _run_id(manifest_sha256)
        normalized = _normalized_candidates(eligible)
        eligible = [normalized[row["candidate_id"]] for row in eligible]
        pilot = [normalized[row["candidate_id"]] for row in pilot]
        if args.scope == "pilot":
            selected = pilot
        elif args.scope in ("A", "B", "C"):
            selected = [row for row in eligible if row["dataset_tier"] == args.scope]
        else:
            selected = eligible
        if args.dry_run:
            report = _dry_run(args.database, run_id, selected, eligible)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0
        if not args.owner_approved:
            raise CollectionError("live capture requires --owner-approved after explicit user approval")
        lock_handle = _execution_lock()
        if not config.get("capture_enabled"):
            raise CollectionError("capture is disabled in the trusted SAFE runtime config")
        disk = shutil.disk_usage(CAPTURE_ROOT.parent if CAPTURE_ROOT.parent.exists() else ROOT)
        if disk.free < 512 * 1024 * 1024:
            raise CollectionError("less than 512 MiB free space; no capture started")
        _active_capture_check(args.database, run_id)
        # Recheck the fail-closed namespace gate before any DB mutation.
        from backend.modules.collection.playwright.network import verify_isolation
        asyncio.run(verify_isolation())
        config["_manifest_sha256"] = manifest_sha256
        config["_candidate_count"] = len(eligible)
        totals = Counter()
        if args.scope == "all":
            groups = [(tier, [row for row in eligible if row["dataset_tier"] == tier]) for tier in "ABC"]
        elif args.scope == "pilot":
            groups = [("PILOT", selected)]
        else:
            groups = [(args.scope, selected)]
        try:
            _ensure_run(args.database, run_id, manifest_sha256, config, len(eligible))
            for phase, rows in groups:
                counts = asyncio.run(_capture_phase(args.database, config, rows, run_id,
                                                    phase, retry_failed=args.retry_failed))
                totals.update(counts)
                _write_summary(args.database, run_id, master, eligible)
            _set_parent_status(args.database, run_id, "FINISHED")
        except BaseException:
            try:
                _set_parent_status(args.database, run_id, "INTERRUPTED", "collection execution did not finish")
            except Exception:
                pass
            try:
                _write_summary(args.database, run_id, master, eligible)
            except Exception:
                pass
            raise
        report = _write_summary(args.database, run_id, master, eligible)
        print(json.dumps({"started": True, "collection_run_id": run_id,
            "collection_name": COLLECTION_NAME, "scope": args.scope,
            "phase_counts": dict(totals), "report": str(REPORT_PATH),
            "actual_manifest": str(ACTUAL_MANIFEST), "database_writes": True,
            "review_label_writes": False, "stage_mutations": False,
            "stage_d_include_automatic": False, "summary": report}, ensure_ascii=False, indent=2))
        return 0
    except (CollectionError, plan.PlanError, OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        print(json.dumps({"started": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    finally:
        if lock_handle is not None:
            try:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
            finally:
                lock_handle.close()


if __name__ == "__main__":
    raise SystemExit(main())
