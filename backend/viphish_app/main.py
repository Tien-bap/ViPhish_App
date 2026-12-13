"""Primary ViPhish application server for the normalized research schema."""

from __future__ import annotations

import argparse
from http.server import ThreadingHTTPServer
from pathlib import Path
import signal
import threading

from backend.core.database.research_core import CollectionCoordinator, ResearchCoreDatabase
from backend.paths import CAPTURE_ROOT, MAIN_DATABASE
from backend.repositories.research_core import ResearchCoreRepository
from backend.viphish_app.api import handler as app_handler
from backend.viphish_app.services.research_core_ml_export import ResearchCoreMLDatasetExporter
from backend.viphish_app.services.tasks import TaskService


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--database", type=Path, default=MAIN_DATABASE,
                        help="Research database path (default: data/viphish.db)")
    parser.add_argument("--artifacts", type=Path, default=CAPTURE_ROOT)
    args = parser.parse_args(argv)

    database_path = args.database.resolve()
    artifact_root = args.artifacts.resolve()
    database = ResearchCoreDatabase(database_path, artifact_root)
    repository = ResearchCoreRepository(database)
    exporter = ResearchCoreMLDatasetExporter(repository)
    coordinator = CollectionCoordinator(
        database, database_path.with_name(database_path.name + ".collection.lock")
    )
    tasks = TaskService(coordinator, artifact_root, Path(__file__).resolve().parents[2], repository)
    server = ThreadingHTTPServer(
        ("127.0.0.1", args.port), app_handler(repository, exporter, coordinator, tasks)
    )
    server.daemon_threads = True
    print(f"ViPhish App: http://127.0.0.1:{args.port}", flush=True)

    def request_shutdown(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, request_shutdown)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        tasks.shutdown()
        exporter.shutdown()
        repository.close()


if __name__ == "__main__":
    main()
