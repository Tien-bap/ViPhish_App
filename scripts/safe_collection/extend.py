#!/usr/bin/env python3
"""Append researched official-site candidates to the existing trusted_safe run."""
from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import json
import shutil
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts" / "safe_collection"))

import collect as capture  # noqa: E402
from backend.paths import CAPTURE_ROOT, MAIN_DATABASE  # noqa: E402

DEFAULT_EXTENSION = capture.PLAN_DIR / "trusted_safe_expansion_candidates.csv"
OUTCOMES = capture.PLAN_DIR / "trusted_safe_expansion_outcomes.csv"
REPORT = capture.PLAN_DIR / "ViPhish_Trusted_SAFE_Expansion_Report.md"
OUTCOME_FIELDS = [
    "candidate_id", "brand", "industry", "page_function", "capture_priority",
    "original_url", "final_url", "registered_domain", "verification_evidence",
    "verification_checked_at", "capture_status", "collection_outcome",
    "content_ready_for_review", "visible_text_chars", "form_count",
    "password_fields", "language_detected", "capture_timestamp_utc",
    "sample_id", "capture_id", "duplicate_of_candidate_id", "artifact_completeness",
    "html_path", "dom_path", "text_path", "screenshot_path", "error_information",
]


def _load_csv(path: Path):
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def _hash_file(path: Path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_extension(path: Path):
    rows = _load_csv(path)
    if not rows:
        raise capture.CollectionError("expansion manifest is empty")
    candidates = []
    seen_ids = set()
    for index, source in enumerate(rows, start=1):
        row = dict(source)
        required = ("candidate_id", "proposed_url", "registered_domain", "hostname", "brand",
                    "industry", "page_function", "verification_evidence", "verification_checked_at")
        if any(not str(row.get(field, "")).strip() for field in required):
            raise capture.CollectionError(f"expansion row {index} is missing required provenance")
        candidate_id = row["candidate_id"].strip()
        if candidate_id in seen_ids:
            raise capture.CollectionError(f"duplicate expansion candidate ID: {candidate_id}")
        seen_ids.add(candidate_id)
        if row.get("verification_status") != "VERIFIED_FUNCTION" or row.get("candidate_disposition") != "VERIFIED":
            raise capture.CollectionError(f"{candidate_id}: only source-verified routes can be captured")
        if "http" not in row["verification_evidence"].lower() or "first-party" not in row["verification_evidence"].lower():
            raise capture.CollectionError(f"{candidate_id}: first-party source evidence is missing")
        scheme, host = capture.plan.parse_http_url(row["proposed_url"])
        if host != row["hostname"].strip().lower():
            raise capture.CollectionError(f"{candidate_id}: hostname does not match proposed URL")
        domain = row["registered_domain"].strip().lower()
        if not domain or not (host == domain or host.endswith("." + domain)):
            raise capture.CollectionError(f"{candidate_id}: URL is outside its registered domain")
        row.update({
            "candidate_id": candidate_id,
            "slot_id": row.get("slot_id") or f"EXP-{index:04d}",
            "dataset_tier": "EXPANSION",
            "verification_status": "VERIFIED_FUNCTION",
            "verification_evidence": row["verification_evidence"].strip(),
            "verification_checked_at": row["verification_checked_at"].strip(),
            "expected_language": row.get("expected_language") or "UNKNOWN",
            "candidate_disposition": "VERIFIED",
        })
        candidates.append(row)
    return candidates


def _existing_url_index(database_path, run_id):
    with sqlite3.connect(Path(database_path).resolve().as_uri() + "?mode=ro", uri=True, timeout=5) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        rows = db.execute("""SELECT DISTINCT u.normalized_url,
            json_extract(s.metadata,'$.candidate_id') candidate_id
            FROM url_scans s JOIN urls u ON u.id=s.url_id WHERE s.run_id=?""", (run_id,)).fetchall()
    return {row["normalized_url"]: row["candidate_id"] for row in rows if row["normalized_url"]}


def _split_research_duplicates(database_path, run_id, candidates):
    normalized = capture._normalized_candidates(candidates)
    index = _existing_url_index(database_path, run_id)
    accepted, duplicates = [], {}
    current = set(index)
    for source in candidates:
        row = normalized[source["candidate_id"]]
        identity = row["normalized_url"]
        if identity in current:
            duplicates[source["candidate_id"]] = index.get(identity) or "earlier_expansion_candidate"
            continue
        current.add(identity)
        index[identity] = source["candidate_id"]
        accepted.append(row)
    return accepted, duplicates


def _manifest_rows(path: Path):
    return _load_csv(path) if path.is_file() else []


def _final_identity(value):
    if not value:
        return ""
    parsed = urlsplit(value)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return ""
    host = (parsed.hostname or "").lower()
    port = parsed.port
    netloc = host if not port or (parsed.scheme == "https" and port == 443) or (parsed.scheme == "http" and port == 80) else f"{host}:{port}"
    path = parsed.path or "/"
    return urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))


def _quality_rows(manifest_rows, candidate_functions=None):
    candidate_functions = candidate_functions or {}
    first_by_identity = {}
    first_by_content = {}
    outcomes = {}
    for row in manifest_rows:
        candidate_id = row.get("candidate_id", "")
        try:
            completeness = json.loads(row.get("artifact_completeness") or "{}")
        except (TypeError, json.JSONDecodeError):
            completeness = {}
        try:
            form = json.loads(row.get("form_features") or "{}")
        except (TypeError, json.JSONDecodeError):
            form = {}
        try:
            language = json.loads(row.get("language_evidence") or "{}")
        except (TypeError, json.JSONDecodeError):
            language = {}
        text_content = ""
        if row.get("text_path"):
            path = (CAPTURE_ROOT / row["text_path"]).resolve()
            if path.is_relative_to(CAPTURE_ROOT.resolve()) and path.is_file():
                text_content = " ".join(path.read_text(encoding="utf-8", errors="replace").split())
        text_chars = len(text_content)
        text_normalized = text_content.casefold()
        status = row.get("capture_status", "")
        all_four = all(completeness.get(name) is True for name in ("page.html", "dom.json", "text.txt", "screenshot.png"))
        duplicate_of = ""
        final_identity = _final_identity(row.get("final_url", ""))
        if final_identity and final_identity in first_by_identity:
            duplicate_of = first_by_identity[final_identity]
        content_key = None
        if text_chars >= 80:
            html_hash = row.get("sha256_html", "")
            dom_hash = row.get("sha256_dom", "")
            text_hash = row.get("sha256_text", "")
            if text_hash and (html_hash or dom_hash):
                content_key = (html_hash or dom_hash, text_hash)
        if not duplicate_of and content_key and content_key in first_by_content:
            duplicate_of = first_by_content[content_key]
        challenge_markers = (
            "checking your browser", "is verifying your browser", "verifying your browser",
            "enter the characters seen in the image below", "detecting humanity",
            "verify you are human", "verify you're human", "security verification",
            "thực hiện xác minh bảo mật", "xác minh yêu cầu của bạn",
        )
        visible_challenge = any(marker in text_normalized for marker in challenge_markers)
        visible_challenge = visible_challenge or (
            "dịch vụ bảo mật để chống bot" in text_normalized
            and "xác minh" in text_normalized
        )
        generic_error_markers = (
            "something went wrong", "we ran into a problem", "not a functioning page on our site",
            "http error 502", "page isn’t working", "page isn't working",
            "currently unable to handle this request",
        )
        generic_error = any(marker in text_normalized for marker in generic_error_markers)
        password_fields = int(form.get("password_fields") or 0)
        credential_fields = sum(int(form.get(key) or 0) for key in ("email_fields", "phone_fields")) + password_fields
        consent_only = (
            any(marker in text_normalized for marker in ("you can close this banner to continue", "có thể đóng biểu ngữ này"))
            and credential_fields == 0
        )
        page_function = str(candidate_functions.get(candidate_id) or row.get("page_function") or "").casefold()
        final_url = str(row.get("final_url") or "").casefold()
        route_function_mismatch = "personal" in page_function and any(
            marker in final_url for marker in ("/corp/", "/corporate/", "/business/")
        )
        placeholder_page = text_chars < 80 and credential_fields == 0 and (
            text_normalized.startswith("loading ") or text_normalized == "accessibility overview"
        )
        if status == "CHALLENGE" or visible_challenge:
            outcome = "CHALLENGE"
        elif status == "FAILED" or generic_error or placeholder_page:
            outcome = "FAILED"
        elif duplicate_of:
            outcome = "DUPLICATE"
        elif consent_only or route_function_mismatch:
            outcome = "CAPTURED_PARTIAL"
        elif status in ("SUCCESS", "PARTIAL") and all_four and text_chars >= 80:
            outcome = "CAPTURED_USABLE"
        elif text_chars > 0:
            outcome = "CAPTURED_PARTIAL"
        else:
            outcome = "FAILED"
        if final_identity and not duplicate_of:
            first_by_identity.setdefault(final_identity, candidate_id)
        if content_key and not duplicate_of:
            first_by_content.setdefault(content_key, candidate_id)
        outcomes[candidate_id] = {
            "collection_outcome": outcome,
            "content_ready_for_review": "YES" if outcome == "CAPTURED_USABLE" else "NO",
            "visible_text_chars": text_chars,
            "form_count": form.get("form_count", ""),
            "password_fields": form.get("password_fields", ""),
            "language_detected": row.get("language_detected", "UNKNOWN"),
            "duplicate_of_candidate_id": duplicate_of,
            "all_four_artifacts_hash_verified": all_four,
        }
    return outcomes


def _write_outcomes(extension_rows, manifest_rows, preduplicates, output_path=OUTCOMES):
    candidate_functions = {row["candidate_id"]: row.get("page_function", "") for row in extension_rows}
    outcome_by_id = _quality_rows(manifest_rows, candidate_functions)
    latest_capture = {}
    for row in manifest_rows:
        if row.get("candidate_id"):
            latest_capture[row["candidate_id"]] = row
    written = []
    for candidate in extension_rows:
        candidate_id = candidate["candidate_id"]
        captured = latest_capture.get(candidate_id, {})
        fields = outcome_by_id.get(candidate_id, {})
        if candidate_id in preduplicates and not captured:
            fields = {"collection_outcome": "DUPLICATE", "content_ready_for_review": "NO",
                      "visible_text_chars": 0, "duplicate_of_candidate_id": preduplicates[candidate_id]}
        elif not captured:
            fields = {"collection_outcome": "PENDING", "content_ready_for_review": "NO",
                      "visible_text_chars": 0}
        row = {
            "candidate_id": candidate_id, "brand": candidate.get("brand", ""),
            "industry": candidate.get("industry", ""), "page_function": candidate.get("page_function", ""),
            "capture_priority": candidate.get("capture_priority", ""),
            "original_url": candidate.get("proposed_url", ""),
            "final_url": captured.get("final_url", ""),
            "registered_domain": candidate.get("registered_domain", ""),
            "verification_evidence": candidate.get("verification_evidence", ""),
            "verification_checked_at": candidate.get("verification_checked_at", ""),
            "capture_status": captured.get("capture_status", ""),
            "collection_outcome": fields.get("collection_outcome", "PENDING"),
            "content_ready_for_review": fields.get("content_ready_for_review", "NO"),
            "visible_text_chars": fields.get("visible_text_chars", 0),
            "form_count": fields.get("form_count", ""),
            "password_fields": fields.get("password_fields", ""),
            "language_detected": fields.get("language_detected", "UNKNOWN"),
            "capture_timestamp_utc": captured.get("capture_timestamp_utc", ""),
            "sample_id": captured.get("sample_id", ""),
            "capture_id": captured.get("capture_id", ""),
            "duplicate_of_candidate_id": fields.get("duplicate_of_candidate_id", ""),
            "artifact_completeness": captured.get("artifact_completeness", ""),
            "html_path": captured.get("html_path", ""), "dom_path": captured.get("dom_path", ""),
            "text_path": captured.get("text_path", ""), "screenshot_path": captured.get("screenshot_path", ""),
            "error_information": captured.get("error_information", ""),
        }
        written.append(row)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=OUTCOME_FIELDS)
        writer.writeheader()
        writer.writerows(written)
    return written


def _write_report(extension_path, run_id, original_count, extension_rows, result_rows, batch_index, batch_size):
    counts = Counter(row["collection_outcome"] for row in result_rows)
    captured = [row for row in result_rows if row.get("capture_id")]
    login = sum("login" in row.get("page_function", "").lower() or "auth" in row.get("page_function", "").lower() for row in captured)
    passwords = sum(int(row.get("password_fields") or 0) > 0 for row in captured)
    domains = {row.get("registered_domain") for row in captured if row.get("registered_domain")}
    languages = Counter(row.get("language_detected", "UNKNOWN") for row in captured)
    _base_config, _master, base_candidates, _pilot, _base_hash = capture._load_scope(
        capture.DEFAULT_MASTER, capture.DEFAULT_PILOT, capture.DEFAULT_CONFIG)
    candidate_functions = {
        row["candidate_id"]: row.get("page_function", "")
        for row in [*base_candidates, *extension_rows]
    }
    combined_manifest = _manifest_rows(capture.ACTUAL_MANIFEST)
    combined_outcomes = _quality_rows(combined_manifest, candidate_functions)
    combined_counts = Counter(row["collection_outcome"] for row in combined_outcomes.values())
    combined_content_bearing = (
        combined_counts.get("CAPTURED_USABLE", 0)
        + combined_counts.get("CAPTURED_PARTIAL", 0)
    )
    batch_start = batch_index * batch_size
    batch_rows = extension_rows[batch_start:batch_start + batch_size]
    batch_ids = {row.get("candidate_id") for row in batch_rows}
    batch_outcomes = [row for row in result_rows if row.get("candidate_id") in batch_ids]
    batch_status_counts = Counter(row.get("capture_status") or "PENDING" for row in batch_outcomes)
    batch_outcome_counts = Counter(row.get("collection_outcome") or "PENDING" for row in batch_outcomes)
    with sqlite3.connect(MAIN_DATABASE.resolve().as_uri() + "?mode=ro", uri=True, timeout=5) as db:
        db.execute("PRAGMA query_only=ON")
        member_count = db.execute("SELECT count(*) FROM url_scans WHERE run_id=?", (run_id,)).fetchone()[0]
        labels = db.execute("SELECT count(*) FROM review_labels WHERE collection_run_id=?", (run_id,)).fetchone()[0]
        stages = db.execute("SELECT count(*) FROM review_stage_completions WHERE collection_run_id=? AND completed=1", (run_id,)).fetchone()[0]
        quality = db.execute("""SELECT count(DISTINCT rl.sample_id)
            FROM review_labels rl JOIN url_scans s
              ON s.run_id=rl.collection_run_id AND s.url_id=rl.sample_id
            WHERE rl.collection_run_id=? AND rl.stage='QUALITY' AND rl.label='QUALITY'
              AND coalesce(json_extract(s.metadata,'$.candidate_id'),'') NOT LIKE 'EX%'""", (run_id,)).fetchone()[0]
        expansion_quality_rows = db.execute("""SELECT rl.label,count(DISTINCT rl.sample_id)
            FROM review_labels rl JOIN url_scans s
              ON s.run_id=rl.collection_run_id AND s.url_id=rl.sample_id
            WHERE rl.collection_run_id=? AND rl.stage='QUALITY'
              AND json_extract(s.metadata,'$.candidate_id') LIKE 'EX%'
            GROUP BY rl.label""", (run_id,)).fetchall()
        expansion_quality = {row[0]: row[1] for row in expansion_quality_rows}
        expansion_reviewed = sum(expansion_quality.values())
        all_stage_labels = db.execute("""SELECT rl.stage,rl.label,count(DISTINCT rl.sample_id)
            FROM review_labels rl WHERE rl.collection_run_id=? GROUP BY rl.stage,rl.label""", (run_id,)).fetchall()
        stage_label_counts = {stage: {} for stage in ("QUALITY", "VIETNAM", "PHISHING")}
        for row in all_stage_labels:
            stage_label_counts.setdefault(row[0], {})[row[1]] = row[2]
        pending_review = db.execute("""SELECT count(*) FROM (
            SELECT u.id, count(DISTINCT rl.stage) stage_count,
              max(CASE WHEN m.decision IS NOT NULL AND m.decision!='PENDING' THEN 1 ELSE 0 END) d_done
            FROM url_scans s JOIN urls u ON u.id=s.url_id
            LEFT JOIN review_labels rl ON rl.collection_run_id=s.run_id AND rl.sample_id=u.id
            LEFT JOIN ml_dataset_reviews m ON m.normalized_url=u.normalized_url
            WHERE s.run_id=? GROUP BY u.id,u.normalized_url
        ) WHERE stage_count<3 OR d_done=0""", (run_id,)).fetchone()[0]
    pending = pending_review
    baseline_quality = int(quality or 0)
    usable_new = counts.get("CAPTURED_USABLE", 0)
    verified_total = sum(row.get("candidate_disposition") == "VERIFIED" for row in extension_rows)
    # As-of run-level counts include the verified 34 manually reviewed baseline only.
    lines = [
        "# ViPhish trusted_safe expansion report", "",
        f"Collection run: `{run_id}` (same existing trusted_safe run)",
        f"Generated: {capture.utc_now()}",
        f"Candidate roster: {len(extension_rows)} new researched routes; {original_count} previously planned verified routes; {original_count + len(extension_rows)} candidate URLs across the combined pool.",
        f"Verified new routes: {verified_total}; batch {batch_index + 1} contains candidates {batch_index * batch_size + 1}–{min((batch_index + 1) * batch_size, len(extension_rows))}.",
        f"New routes captured: {len(captured)}; outcome counts for the expansion roster to date: {dict(counts)}.",
        f"Batch {batch_index + 1} capture-status counts: {dict(batch_status_counts)}; technical content outcomes: {dict(batch_outcome_counts)}.",
        f"New CAPTURED_USABLE pages (all four SHA-256 verified artifacts and at least 80 visible-text characters): {usable_new}.",
        f"Original-roster Stage A QUALITY baseline retained: {baseline_quality}; expansion Stage A labels currently recorded: {expansion_quality} ({expansion_reviewed}/{len(extension_rows)} routes reviewed, {max(0, len(extension_rows)-expansion_reviewed)} unlabeled). The collector made no review-label writes; these counts include app review activity.",
        f"Current review-label counts by stage: {stage_label_counts}; completed review stages: {stages}.",
        f"Combined technical content-bearing pages across the collection: {combined_content_bearing} ({combined_counts.get('CAPTURED_USABLE', 0)} CAPTURED_USABLE + {combined_counts.get('CAPTURED_PARTIAL', 0)} CAPTURED_PARTIAL); target 300. CHALLENGE, FAILED, and DUPLICATE are excluded. This is not a SAFE or INCLUDE label.",
        f"Review-ready count using the retained original Stage A QUALITY baseline plus new CAPTURED_USABLE pages: {baseline_quality + usable_new}. This narrower measure excludes partial pages and does not assign SAFE.",
        f"Observed login/authentication routes captured: {login}; pages with password fields: {passwords}; unique captured registered domains: {len(domains)}; captured language labels: {dict(languages)}.",
        f"ViPhish membership rows: {member_count}; existing review-label rows: {labels}; completed review stages: {stages}; pending Stage D decisions: {pending}.",
        "", "## Technical outcome definitions", "",
        "- CAPTURED_USABLE: non-challenge, non-duplicate page with all four artifacts hash-verified and at least 80 visible-text characters, excluding generic errors and consent-only states.",
        "- CAPTURED_PARTIAL: some page content was captured, but the full usable gate or the verified route function was not met.",
        "- CHALLENGE / FAILED: includes visible browser/CAPTCHA gates and generic site errors; no access-control bypass and no challenge retries.",
        "- DUPLICATE: same normalized URL already in the run, or exact same final URL/content as an earlier capture; not counted toward 300.",
        "", "## Provenance and output", "",
        f"- Researched candidate manifest: `{extension_path.relative_to(ROOT)}` (SHA-256 `{_hash_file(extension_path)}`).",
        f"- Combined capture manifest: `{capture.ACTUAL_MANIFEST.relative_to(ROOT)}`.",
        f"- Expansion outcome ledger: `{OUTCOMES.relative_to(ROOT)}`.",
        "- Source organization and first-party evidence are recorded for each candidate; source pages were used to verify route and function.",
        "- No form was filled or submitted. Cookies/auth headers and form values are not persisted. Manual review activity is preserved and not changed by capture.",
    ]
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"roster": len(extension_rows), "verified": verified_total, "captured": len(captured),
            "outcomes": dict(counts), "usable_new": usable_new,
            "content_ready_with_stage_a_baseline": baseline_quality + usable_new,
            "combined_technical_outcomes": dict(combined_counts),
            "combined_content_bearing": combined_content_bearing,
            "login_routes": login, "password_fields": passwords, "unique_domains": len(domains),
            "languages": dict(languages), "members": member_count, "review_labels": labels,
            "completed_stages": stages, "pending_stage_d": pending}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--dry-run", action="store_true")
    action.add_argument("--execute", action="store_true")
    parser.add_argument("--owner-approved", action="store_true")
    parser.add_argument("--extension", type=Path, default=DEFAULT_EXTENSION)
    parser.add_argument("--batch-index", type=int, default=0, help="zero-based batch index")
    parser.add_argument("--batch-size", type=int, choices=(25, 50), default=25)
    parser.add_argument("--database", type=Path, default=MAIN_DATABASE)
    args = parser.parse_args(argv)
    lock_handle = None
    try:
        base_config, master, base_candidates, _pilot, base_hash = capture._load_scope(
            capture.DEFAULT_MASTER, capture.DEFAULT_PILOT, capture.DEFAULT_CONFIG)
        capture._assert_main_database(args.database)
        run_id = capture._run_id(base_hash)
        extension = _load_extension(args.extension)
        base_ids = {row["candidate_id"] for row in base_candidates}
        if base_ids.intersection(row["candidate_id"] for row in extension):
            raise capture.CollectionError("expansion candidate IDs must be unique across the existing run")
        accepted, duplicates = _split_research_duplicates(args.database, run_id, extension)
        start = args.batch_index * args.batch_size
        batch = extension[start:start + args.batch_size]
        if not batch:
            raise capture.CollectionError("requested batch index is outside the expansion roster")
        active_tasks = capture._active_task_rows()
        active_processes = capture._active_collection_processes()
        existing = capture._readonly_existing(args.database, run_id)
        current_rows = capture._active_runs(args.database, run_id)
        current_rows = [row for row in current_rows if row.get("source") != "trusted_safe"]
        if args.dry_run:
            summary = {
                "mode": "OFFLINE_DRY_RUN", "collection_source": "trusted_safe", "collection_run_id": run_id,
                "existing_run": existing, "new_candidate_roster": len(extension),
                "new_verified_candidates": len(extension), "batch_index": args.batch_index,
                "batch_size": args.batch_size, "batch_rows": len(batch),
                "pre_capture_duplicates": len(duplicates), "verified_candidates_in_batch": sum(row["candidate_id"] not in duplicates for row in batch),
                "live_task_manager_tasks": active_tasks, "live_collection_processes": active_processes,
                "other_active_database_rows_without_live_owner": current_rows,
                "network_used": False, "browser_started": False, "database_writes": False,
                "reviews_or_stage_labels_written": False,
            }
            print(json.dumps(summary, ensure_ascii=False, indent=2))
            return 0
        if not args.owner_approved:
            raise capture.CollectionError("live capture requires --owner-approved after explicit user authorization")
        if active_tasks or active_processes:
            raise capture.CollectionError("another live ViPhish task/process is present; no batch started")
        lock_handle = capture._execution_lock()
        capture._active_capture_check(args.database, run_id)
        disk = shutil.disk_usage(CAPTURE_ROOT.parent if CAPTURE_ROOT.parent.exists() else ROOT)
        if disk.free < 512 * 1024 * 1024:
            raise capture.CollectionError("less than 512 MiB free space; no capture started")
        from backend.modules.collection.playwright.network import verify_isolation
        asyncio.run(verify_isolation())
        extension_digest = _hash_file(args.extension)
        base_config["_manifest_sha256"] = base_hash
        base_config["_candidate_count"] = len(base_candidates)
        base_config["_manifest_extension"] = {
            "path": str(args.extension.relative_to(ROOT) if args.extension.is_relative_to(ROOT) else args.extension),
            "sha256": extension_digest, "candidate_count": len(extension),
            "combined_candidate_count": len(base_candidates) + len(extension),
            "first_candidate_id": extension[0]["candidate_id"],
            "last_candidate_id": extension[-1]["candidate_id"],
        }
        capture._ensure_run(args.database, run_id, base_hash, base_config, len(base_candidates))
        batch_ids = {row["candidate_id"] for row in batch}
        batch_candidates = [row for row in accepted if row["candidate_id"] in batch_ids]
        counts = asyncio.run(capture._capture_phase(args.database, base_config, batch_candidates,
            run_id, f"EXP-{args.batch_index + 1:03d}", retry_failed=False)) if batch_candidates else {}
        capture._set_parent_status(args.database, run_id, "FINISHED")
        all_candidates = base_candidates + accepted
        manifest_rows = capture._write_actual_manifest(args.database, run_id, all_candidates)
        result_rows = _write_outcomes(extension, manifest_rows, duplicates)
        report = _write_report(args.extension, run_id, len(base_candidates), extension, result_rows,
                               args.batch_index, args.batch_size)
        print(json.dumps({"started": True, "collection_run_id": run_id,
            "batch_index": args.batch_index, "batch_candidates": len(batch),
            "new_capture_status_counts": dict(counts), "expansion_summary": report,
            "manifest": str(capture.ACTUAL_MANIFEST), "outcomes": str(OUTCOMES),
            "report": str(REPORT), "review_labels_written": False,
            "stage_mutations": False, "stage_d_include_written": False},
            ensure_ascii=False, indent=2))
        return 0
    except (capture.CollectionError, OSError, sqlite3.Error, ValueError) as exc:
        print(json.dumps({"started": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    finally:
        if lock_handle is not None:
            lock_handle.close()


if __name__ == "__main__":
    raise SystemExit(main())
