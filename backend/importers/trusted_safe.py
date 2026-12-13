"""Collect verified Trusted Safe plan members through the official RAM TaskService."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import time

from backend.core.database.research_core import CollectionCoordinator, ResearchCoreDatabase
from backend.paths import CAPTURE_ROOT, MAIN_DATABASE, PROJECT_ROOT
from backend.viphish_app.services.tasks import TaskService
from scripts.safe_collection import plan


PLAN_DIR = PROJECT_ROOT / "reports" / "safe_collection_plan"
MASTER = PLAN_DIR / "safe_master_plan_348.csv"
PILOT = PLAN_DIR / "trusted_safe_pilot_plan.csv"
CONFIG = PLAN_DIR / "safe_collection_config.example.json"


def candidates_for_scope(scope: str) -> list[dict]:
    validation = plan.validate_manifest(MASTER, plan.read_config(CONFIG))
    if validation.get("valid") is not True:
        raise ValueError("Trusted Safe master plan did not pass offline validation")
    with MASTER.open("r", encoding="utf-8-sig", newline="") as stream:
        rows = [row for row in csv.DictReader(stream)
                if row.get("verification_status") == "VERIFIED_FUNCTION"
                and row.get("slot_status") == "CANDIDATE_ASSIGNED"
                and row.get("collection_status") == "PLANNED_NOT_CAPTURED"]
    if scope == "pilot":
        with PILOT.open("r", encoding="utf-8-sig", newline="") as stream:
            ids = {row["candidate_id"] for row in csv.DictReader(stream)}
        rows = [row for row in rows if row["candidate_id"] in ids]
    elif scope in ("A", "B", "C"):
        rows = [row for row in rows if row["dataset_tier"] == scope]
    elif scope != "all":
        raise ValueError("Trusted Safe scope must be pilot, A, B, C or all")
    return [{"original_url": row["proposed_url"]} for row in rows]


def _run(database_path: Path, artifact_root: Path, scope: str) -> int:
    urls = candidates_for_scope(scope)
    database_path = database_path.resolve()
    artifact_root = artifact_root.resolve()
    artifact_root.mkdir(parents=True, exist_ok=True)
    database = ResearchCoreDatabase(database_path, artifact_root)
    coordinator = CollectionCoordinator(
        database, database_path.with_name(database_path.name + ".collection.lock")
    )
    tasks = TaskService(coordinator, artifact_root, PROJECT_ROOT)
    try:
        task = tasks.start(
            "Trusted Safe", f"TRUSTED SAFE · {scope.upper()}", urls,
            description="Verified public routes; sanitized artifacts; no automatic review labels.",
            capture_workers=4,
        )
        while task["status"] in tasks.ACTIVE_STATUSES:
            time.sleep(.2)
            task = tasks.get(task["task_id"])
        print(json.dumps(task, ensure_ascii=False, indent=2))
        return 0 if task["status"] == "COMPLETED" else 1
    finally:
        tasks.shutdown()
        database.close()


def main(argv: list[str] | None = None) -> int:
    parser_cli = argparse.ArgumentParser(description=__doc__)
    action = parser_cli.add_mutually_exclusive_group(required=True)
    action.add_argument("--dry-run", action="store_true")
    action.add_argument("--execute", action="store_true")
    parser_cli.add_argument("--owner-approved", action="store_true",
                            help="required for live capture of the verified public routes")
    parser_cli.add_argument("--scope", choices=("pilot", "A", "B", "C", "all"), default="pilot")
    parser_cli.add_argument("--database", type=Path, default=MAIN_DATABASE)
    parser_cli.add_argument("--artifacts", type=Path, default=CAPTURE_ROOT)
    args = parser_cli.parse_args(argv)
    try:
        urls = candidates_for_scope(args.scope)
        if args.dry_run:
            print(json.dumps({"mode": "OFFLINE_DRY_RUN", "scope": args.scope,
                              "candidate_count": len(urls), "network_used": False,
                              "database_opened": False, "labels_written": False}, indent=2))
            return 0
        if not args.owner_approved:
            raise ValueError("live capture requires --owner-approved")
        return _run(args.database, args.artifacts, args.scope)
    except (OSError, ValueError, plan.PlanError, RuntimeError) as exc:
        print(json.dumps({"started": False, "error": str(exc)}, ensure_ascii=False))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
