#!/usr/bin/env python3
"""Approval-gated, DB-free SAFE pilot executor.

This is intentionally not used by --dry-run. Execution requires both the config
gate and explicit CLI confirmation; the reviewed plan has 15–20 capture-eligible
URLs plus blocked audit rows, which are validated and skipped. It uses the
hardened ViPhish Playwright collector without CaptureStore.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts" / "safe_collection"))
import plan


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _read_csv(path: Path):
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def pilot_candidates(pilot_path: Path, master_path: Path, candidates_path: Path):
    pilot = _read_csv(pilot_path)
    master = _read_csv(master_path)
    candidates = _read_csv(candidates_path)
    by_id = {row["candidate_id"]: row for row in master if row.get("candidate_id")}
    source_by_id = {row["candidate_id"]: row for row in candidates if row.get("candidate_id")}
    if not 15 <= len(pilot) <= 20:
        raise plan.PlanError("approved pilot plan must contain 15 to 20 reviewed URLs")
    result = []
    seen = set()
    for row in pilot:
        candidate_id = row.get("candidate_id", "")
        if candidate_id in seen:
            raise plan.PlanError(f"duplicate pilot candidate: {candidate_id}")
        seen.add(candidate_id)
        capture_state = row.get("capture_status")
        if capture_state == "BLOCKED_NO_RETRY":
            held = source_by_id.get(candidate_id)
            if (not held or held.get("verification_status") != "BLOCKED"
                    or held.get("candidate_disposition") != "BLOCKED"
                    or row.get("verification_status") != "BLOCKED"
                    or row.get("proposed_url") != held.get("proposed_url")):
                raise plan.PlanError(f"blocked pilot hold is not backed by blocked source evidence: {candidate_id}")
            continue
        candidate = by_id.get(candidate_id)
        if not candidate or candidate.get("verification_status") not in plan.ELIGIBLE_VERIFICATION:
            raise plan.PlanError(f"pilot candidate is not verified/assigned: {candidate_id}")
        if capture_state not in {"NOT_STARTED_REQUIRES_APPROVAL", "READY_USER_AUTHORIZED_IN_SESSION"}:
            raise plan.PlanError(f"pilot row has unexpected capture state: {candidate_id}")
        if row.get("proposed_url") != candidate.get("proposed_url"):
            raise plan.PlanError(f"pilot URL differs from master plan: {candidate_id}")
        result.append(candidate)
    if not 15 <= len(result) <= 20:
        raise plan.PlanError(f"pilot must have 15 to 20 capture-eligible URLs; found {len(result)}")
    return result


def collector_config(config: dict) -> dict:
    base_path = ROOT / "backend/modules/collection/playwright/config.json"
    base = json.loads(base_path.read_text(encoding="utf-8"))
    base.pop("collection_run_id", None)
    base.pop("check_id", None)
    browser = config["browser"]
    base.update({
        "concurrent_contexts": 1,
        "navigation_timeout": int(browser["navigation_timeout_seconds"]),
        "capture_timeout": int(browser["capture_timeout_seconds"]),
        "render_wait": float(browser["render_wait_seconds"]),
        "total_timeout": int(browser["navigation_timeout_seconds"] + browser["capture_timeout_seconds"] + browser["render_wait_seconds"] + 10),
        "attempt_total_timeout": int(browser["navigation_timeout_seconds"] + browser["capture_timeout_seconds"] + browser["render_wait_seconds"] + 10),
        "navigation_retry_limit": 0,
        "retry": 0,
        "thfr_enabled": False,
        "viewport_width": int(browser["viewport"]["width"]),
        "viewport_height": int(browser["viewport"]["height"]),
        "locale": browser.get("locale"),
        "timezone_id": browser.get("timezone_id"),
        "device_scale_factor": browser.get("device_scale_factor", 1),
    })
    return base


def output_root(config: dict) -> Path:
    declared = Path(config["artifact_root"])
    unresolved = ROOT / declared if not declared.is_absolute() else declared
    cursor = unresolved
    while cursor != ROOT and cursor != cursor.parent:
        if cursor.exists() and cursor.is_symlink():
            raise plan.PlanError("SAFE pilot artifact path must not cross a symlink")
        cursor = cursor.parent
    resolved = unresolved.resolve()
    expected = (ROOT / "data/web_collection/safe_staging").resolve()
    if resolved != expected:
        raise plan.PlanError("SAFE pilot artifact_root must be the dedicated data/web_collection/safe_staging directory")
    return resolved


def _slot_numeric(slot_id: str) -> int:
    match = re.fullmatch(r"SAFE-([ABC])-(\d{3})", slot_id)
    if not match:
        raise plan.PlanError("invalid slot ID")
    return ("ABC".index(match.group(1)) + 1) * 1000 + int(match.group(2))


async def execute(pilot_rows, root: Path, config: dict):
    # The browser module is imported only inside the explicitly approved path.
    from backend.modules.collection.playwright.collector import PlaywrightCollector
    from backend.modules.collection.playwright.safe_storage import _atomic_json, publish_safe_bundle, redact_url

    root.mkdir(parents=True, exist_ok=True)
    run_id = "safe-pilot-" + uuid.uuid4().hex
    browser_config = collector_config(config)
    safe_browser_record = {
        "engine": "chromium",
        "viewport": {"width": browser_config["viewport_width"], "height": browser_config["viewport_height"]},
        "device_scale_factor": browser_config["device_scale_factor"],
        "locale": browser_config["locale"],
        "timezone_id": browser_config["timezone_id"],
        "javascript_enabled": True,
        "ignore_https_errors": False,
        "accept_downloads": False,
        "service_workers": "block",
        "custom_user_agent": False,
        "wait_strategy": config["browser"]["wait_strategy"],
        "render_wait_seconds": browser_config["render_wait"],
    }
    records = []
    last_domain_time = {}
    async with PlaywrightCollector(browser_config, root) as collector:
        safe_browser_record["browser_version"] = str(getattr(collector.browser, "version", "UNKNOWN"))
        for index, row in enumerate(pilot_rows, start=1):
            domain = row["registered_domain"].lower()
            remaining = 3.0 - (time.monotonic() - last_domain_time.get(domain, -100.0))
            if remaining > 0:
                await asyncio.sleep(remaining)
            started = utc_now()
            result = await collector.capture({"id": _slot_numeric(row["slot_id"]), "capture_url": row["proposed_url"]})
            last_domain_time[domain] = time.monotonic()
            capture_id = f"{run_id}-{index:02d}"
            record = {
                "run_id": run_id,
                "candidate_id": row["candidate_id"],
                "slot_id": row["slot_id"],
                "captured_at_utc": utc_now(),
                "started_at_utc": started,
                "original_url": redact_url(row["proposed_url"]),
                "final_url": redact_url(result.get("final_url")) if result.get("final_url") else None,
                "redirect_chain": [redact_url(url) for url in result.get("redirect_chain", [])],
                "navigation_status": result.get("navigation_status"),
                "capture_status": result.get("capture_status"),
                "evidence_quality": result.get("evidence_quality", {}),
                "browser_config": safe_browser_record,
                "provenance": {
                    "verification_status": row["verification_status"],
                    "verification_evidence": row["verification_evidence"],
                    "verification_checked_at": row["verification_checked_at"],
                    "registered_domain": row["registered_domain"],
                },
                "error_fields": sorted((result.get("errors") or {}).keys()),
                "redirect_outside_candidate_domain": False,
                "database_writes": False,
                "stage_mutations": False,
            }
            final_url = result.get("final_url")
            if final_url:
                try:
                    _, final_host = plan.parse_http_url(final_url)
                    root_domain = row["registered_domain"].lower()
                    record["redirect_outside_candidate_domain"] = not (final_host == root_domain or final_host.endswith("." + root_domain))
                except plan.PlanError:
                    record["redirect_outside_candidate_domain"] = True
            bundle = result["bundle"]
            if bundle.files:
                published = publish_safe_bundle(bundle, capture_id, record)
                record["artifact_directory"] = str(Path(published["directory"]).relative_to(root))
                record["artifact_metadata"] = str(Path(published["metadata"]).relative_to(root))
                record["artifact_file_count"] = len(published["artifacts"])
            else:
                record["artifact_directory"] = None
                record["artifact_metadata"] = None
                record["artifact_file_count"] = 0
            record["acceptance"] = "REVIEW_REQUIRED" if record["redirect_outside_candidate_domain"] or result.get("capture_status") != "SUCCESS" else "TECHNICAL_QC_PENDING"
            records.append(record)
    run_record = {
        "schema_version": "1.0",
        "run_id": run_id,
        "started_at_utc": records[0]["started_at_utc"] if records else utc_now(),
        "finished_at_utc": utc_now(),
        "candidate_count": len(records),
        "database_writes": False,
        "stage_mutations": False,
        "browser_config": safe_browser_record,
        "captures": records,
    }
    _atomic_json(root / f"{run_id}.json", run_record)
    return run_record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "reports/safe_collection_plan/safe_collection_config.example.json")
    parser.add_argument("--master", type=Path, default=ROOT / "reports/safe_collection_plan/safe_master_plan_348.csv")
    parser.add_argument("--pilot", type=Path, default=ROOT / "reports/safe_collection_plan/safe_pilot_plan.csv")
    parser.add_argument("--candidates", type=Path, default=ROOT / "reports/safe_collection_plan/safe_verified_candidates.csv")
    parser.add_argument("--execute", action="store_true", help="required explicit action flag; no dry-run path in this script")
    parser.add_argument("--owner-approved", action="store_true", help="confirm the user explicitly approved this pilot in the active session")
    args = parser.parse_args(argv)
    if not args.execute or not args.owner_approved:
        parser.error("execution requires both --execute and --owner-approved after explicit user approval")
    try:
        config = plan.read_config(args.config)
        if config.get("capture_enabled") is not True:
            raise plan.PlanError("config.capture_enabled is false; no browser will start")
        plan.validate_manifest(args.master, config)
        candidates = pilot_candidates(args.pilot, args.master, args.candidates)
        root = output_root(config)
        result = asyncio.run(execute(candidates, root, config))
    except (plan.PlanError, OSError, ValueError) as exc:
        print(json.dumps({"started": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps({"started": True, "run_id": result["run_id"], "candidate_count": result["candidate_count"],
                      "pilot_plan_rows": sum(1 for _ in _read_csv(args.pilot)),
                      "blocked_rows_not_requested": sum(1 for row in _read_csv(args.pilot) if row.get("capture_status") == "BLOCKED_NO_RETRY"),
                      "artifact_root": str(root), "database_writes": False, "stage_mutations": False}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
