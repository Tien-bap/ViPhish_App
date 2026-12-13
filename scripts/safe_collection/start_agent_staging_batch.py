#!/usr/bin/env python3
"""Create and execute one staging-only agent capture batch from a vetted roster."""
from __future__ import annotations

import argparse
import asyncio
import fcntl
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import scripts.safe_collection.resume_agent_staging as resume  # noqa: E402
from backend.modules.collection.playwright.safe_storage import _atomic_json  # noqa: E402
from scripts.safe_collection.collect import _active_collection_processes, _active_task_rows  # noqa: E402


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--batch-number", required=True)
    parser.add_argument("--candidate-file", required=True, type=Path)
    parser.add_argument("--baseline-candidates", required=True, type=int)
    parser.add_argument("--baseline-useful", required=True, type=int)
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()
    if not args.run_id.startswith("agent-diversity-20261209-"):
        raise SystemExit("run ID must use the existing agent-diversity namespace")
    if args.baseline_candidates >= 500 or args.limit < 1:
        raise SystemExit("invalid candidate limit")
    candidates_doc = json.loads(args.candidate_file.read_text(encoding="utf-8"))
    candidates = candidates_doc.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise SystemExit("candidate file must contain a nonempty candidates array")
    if len(candidates) > 500 - args.baseline_candidates:
        raise SystemExit("candidate roster would exceed the authorized 500-candidate checkpoint")
    seen_keys = set()
    for candidate in candidates:
        key = candidate.get("candidate_key")
        if not key or key in seen_keys:
            raise SystemExit("candidate_key is missing or duplicated")
        seen_keys.add(key)
        candidate["sample_id"] = int(candidate.get("sample_id", 2200000 + int(key[-3:])))
    run_dir = resume.STAGING_ROOT / args.run_id
    if run_dir.exists():
        raise SystemExit(f"staging run already exists; refusing to overwrite: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)
    resume.RUN_ID = args.run_id
    resume.RUN_DIR = run_dir
    resume.CUMULATIVE_BASE_CANDIDATES = args.baseline_candidates
    resume.CUMULATIVE_BASE_USEFUL = args.baseline_useful
    candidates_doc["run_id"] = args.run_id
    candidates_doc["candidates"] = candidates
    manifest = {
        "schema_version": "1.1", "run_id": args.run_id,
        "collection_id_target": "trusted-safe-70139519d72b07b051950a37",
        "capture_group": "public_diversity_pages", "batch_number": args.batch_number,
        "started_at": now(), "finished_at": None,
        "staging_only": True, "database_writes": False, "stage_mutations": False,
        "candidate_count": len(candidates), "sample_count": len(candidates),
        "resume_base_attempt_count": 0,
        "cumulative_before": {"candidates": args.baseline_candidates, "useful": args.baseline_useful},
        "browser_config": {
            "engine": "ViPhish hardened Playwright Chromium", "viewport": {"width": 1280, "height": 720},
            "locale": "vi-VN", "timezone_id": "Asia/Ho_Chi_Minh", "fresh_context_per_candidate": True,
            "cookies_persisted": False, "custom_user_agent": False, "proxy_rotation": False,
            "downloads_blocked": True, "service_workers": "blocked", "navigation_timeout_seconds": 25,
            "capture_timeout_seconds": 15, "render_wait_seconds": 5, "navigation_retries": 0,
            "network_policy": "ViPhish pinned public-destination broker; GET/HEAD only; DNS/TLS validation; stop on restrictions",
        },
        "captures": [], "batch_state": "PLANNED_NOT_STARTED",
        "candidate_attempt_count": 0, "candidate_not_attempted_count": len(candidates),
        "completion_note": "Staging-only batch initialized; no target has been contacted yet.",
    }
    quality = {
        "run_id": args.run_id, "batch_state": manifest["batch_state"],
        "planned_candidates": len(candidates), "candidate_attempts": 0,
        "not_attempted": len(candidates), "status_counts": {},
        "content_bearing_count": 0, "new_domain_count": 0,
        "duplicate_count": 0, "artifact_capture_count": 0,
        "verified_artifact_bundle_count": 0, "website_results": [],
    }
    _atomic_json(run_dir / "candidates.json", candidates_doc)
    resume.atomic_state(manifest, quality)

    # The task manager and collection process tables are read only; this batch does
    # not start while an existing collector is operating on shared resources.
    active_tasks = [row for row in _active_task_rows() if row.get("status") in {"PENDING", "RUNNING", "PAUSING", "STOPPING", "PAUSED"}]
    active_collectors = _active_collection_processes()
    if active_tasks or active_collectors:
        raise SystemExit(f"active ViPhish work detected; batch remains staged and unstarted: tasks={active_tasks}, collectors={active_collectors}")

    lock_path = run_dir / ".capture.lock"
    with lock_path.open("x") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        asyncio.run(resume.main_async(args.limit))


if __name__ == "__main__":
    main()
