"""Official ViPhish commands backed only by the six-table research database."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import time

from backend.core.database.research_core import CollectionCoordinator, ResearchCoreDatabase
from backend.paths import CAPTURE_ROOT, MAIN_DATABASE, PROJECT_ROOT
from backend.viphish_app.services.tasks import TaskService


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="start the official ViPhish web application")
    serve.add_argument("--port", type=int, default=8000)

    status = commands.add_parser("status", help="validate and summarize the official research database")
    status.add_argument("--database", type=Path, default=MAIN_DATABASE)
    status.add_argument("--artifacts", type=Path, default=CAPTURE_ROOT)

    for command, help_text in (("capture", "capture explicitly supplied URLs"),
                               ("discover", "discover URLs with a provider, then capture them")):
        task = commands.add_parser(command, help=help_text)
        task.add_argument("--database", type=Path, default=MAIN_DATABASE)
        task.add_argument("--artifacts", type=Path, default=CAPTURE_ROOT)
        task.add_argument("--collection-type", required=True)
        task.add_argument("--name", required=True)
        task.add_argument("--description")
        task.add_argument("--capture-workers", type=int, default=4)
        if command == "capture":
            task.add_argument("--url", action="append", required=True)
        else:
            task.add_argument("--source", choices=("urlscan", "vn_collection", "blacklist"), required=True)
            task.add_argument("--start")
            task.add_argument("--end")
            task.add_argument("--request-budget", type=int, default=20)
            task.add_argument("--max-candidates", type=int, default=500)
            task.add_argument("--strategy", action="append", dest="strategies")
            task.add_argument("--target-term", action="append", dest="target_terms")
            task.add_argument("--provider", action="append", dest="providers")
            task.add_argument("--mode", choices=("full", "incremental", "recent", "full_of_day"),
                              default="incremental")
            task.add_argument("--recent-days", type=int, choices=(1, 3, 7, 30), default=7)
            task.add_argument("--window-start")
            task.add_argument("--window-end")
    return root


def _run_task(args: argparse.Namespace) -> int:
    database_path = args.database.resolve()
    artifact_root = args.artifacts.resolve()
    artifact_root.mkdir(parents=True, exist_ok=True)
    database = ResearchCoreDatabase(database_path, artifact_root)
    coordinator = CollectionCoordinator(
        database, database_path.with_name(database_path.name + ".collection.lock")
    )
    tasks = TaskService(coordinator, artifact_root, PROJECT_ROOT)
    try:
        if args.command == "capture":
            task = tasks.start(
                args.collection_type, args.name,
                [{"original_url": url} for url in args.url],
                description=args.description, capture_workers=args.capture_workers,
            )
        else:
            discovery = {"source": args.source, "max_candidates": args.max_candidates}
            if args.source in ("urlscan", "vn_collection"):
                discovery.update(start=args.start, end=args.end, request_budget=args.request_budget)
            if args.source == "vn_collection":
                discovery.update(strategies=args.strategies or ["domain", "language"],
                                 target_terms=args.target_terms or [])
            if args.source == "blacklist":
                discovery.update(providers=args.providers or ["openphish"], mode=args.mode,
                                 recent_days=args.recent_days)
                if args.window_start is not None:
                    discovery["window_start"] = args.window_start
                if args.window_end is not None:
                    discovery["window_end"] = args.window_end
            task = tasks.start_discovery(
                args.collection_type, args.name, discovery,
                description=args.description, capture_workers=args.capture_workers,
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
    args = parser().parse_args(argv)
    if args.command == "serve":
        from backend.viphish_app.main import main as serve
        serve(["--port", str(args.port)])
        return 0
    if args.command == "status":
        with ResearchCoreDatabase(args.database, args.artifacts) as database:
            integrity = database.connection.execute("PRAGMA integrity_check").fetchone()[0]
            foreign_keys = database.connection.execute("PRAGMA foreign_key_check").fetchall()
            counts = {
                table: database.connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                for table in sorted(("collection_types", "collections", "urls", "samples",
                                     "sample_labels", "sample_errors"))
            }
            print(json.dumps({"database": str(database.path), "schema": "six-table-research-core",
                              "integrity": integrity, "foreign_key_errors": len(foreign_keys),
                              "counts": counts}, ensure_ascii=False, indent=2))
            return 0 if integrity == "ok" and not foreign_keys else 1
    return _run_task(args)


if __name__ == "__main__":
    raise SystemExit(main())
