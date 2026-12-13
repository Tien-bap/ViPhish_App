"""Initialize or validate the official six-table ViPhish research database.

An existing legacy database is never upgraded in place. A verified six-table
candidate must be installed before the application is started against it.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import tempfile

from backend.core.database.research_core import CORE_TABLES, ResearchCoreDatabase
from backend.paths import CAPTURE_ROOT, MAIN_DATABASE


COLLECTION_TYPES = (
    "URLScan",
    "VN Collection",
    "Blacklist",
    "Trusted Safe",
    "F0",
)


def initialize_or_validate(path: Path = MAIN_DATABASE, artifacts: Path = CAPTURE_ROOT) -> str:
    """Create an empty canonical database, or validate an existing one read-only."""
    path = path.resolve()
    if path.exists():
        with ResearchCoreDatabase(path, artifacts) as database:
            database.connection.execute("PRAGMA query_only=ON")
            integrity = database.connection.execute("PRAGMA integrity_check").fetchone()[0]
            foreign_key_errors = database.connection.execute("PRAGMA foreign_key_check").fetchall()
            if integrity != "ok" or foreign_key_errors:
                raise RuntimeError(
                    f"Research database integrity failed: integrity={integrity}, "
                    f"foreign_key_errors={len(foreign_key_errors)}"
                )
            return "validated"

    path.parent.mkdir(parents=True, exist_ok=True)
    with ResearchCoreDatabase.create_new(path, artifacts, COLLECTION_TYPES) as database:
        tables = {
            row[0]
            for row in database.connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        }
        if tables != CORE_TABLES:
            raise RuntimeError(f"Unexpected business tables: {sorted(tables)}")
    return "initialized"


def smoke_test() -> None:
    """Exercise canonical schema creation and Collection CRUD on a disposable DB."""
    with tempfile.TemporaryDirectory(prefix="viphish-core-db-") as directory:
        root = Path(directory)
        artifacts = root / "artifacts"
        artifacts.mkdir()
        path = root / "smoke.db"
        with ResearchCoreDatabase.create_new(path, artifacts, COLLECTION_TYPES) as database:
            collection_id = database.create_collection("URLScan", "smoke collection")
            assert database.collection_detail(collection_id)["collection_type"] == "URLScan"
            database.finish_collection(collection_id)
            assert database.connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert database.connection.execute("PRAGMA foreign_key_check").fetchall() == []


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", type=Path, default=MAIN_DATABASE,
                        help="Database path (default: data/viphish.db)")
    parser.add_argument("--artifacts", type=Path, default=CAPTURE_ROOT,
                        help="Root directory used to validate artifact references")
    args = parser.parse_args(argv)

    smoke_test()
    result = initialize_or_validate(args.path, args.artifacts)
    print(f"Research database {result}: {args.path.resolve()}")


if __name__ == "__main__":
    main()
