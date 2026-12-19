"""Canonical database access and runtime coordination for ViPhish research data.

This module opens only the six-table research schema. Its in-place upgrade is
limited to additive changes explicitly represented in this schema contract.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import os
from pathlib import Path
import re
import sqlite3
import threading
import uuid
from typing import Any, Iterator

from backend.core.collection_statistics import (
    decode_collection_description, encode_collection_description,
)


CORE_TABLES = {
    "collection_types", "collections", "urls", "samples", "sample_labels", "sample_errors"
}
STAGES = {"A", "B", "C", "D"}
LABELS = {
    "A": {"QUALITY", "NO_QUALITY"},
    "B": {"VN_RELEVANT", "NOT_VN_RELEVANT", "UNDETERMINED"},
    "C": {"PHISHING", "SAFE", "GAMBLING", "OTHER", "UNLABELED"},
    "D": {"INCLUDE", "EXCLUDE", "PENDING"},
}


class CoreDatabaseError(RuntimeError):
    """The database does not satisfy the research-core contract."""


class DuplicateOriginalURL(ValueError):
    """A successful Sample already exists for this exact Collection URL."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def next_utc_after(previous: str | None) -> str:
    now = datetime.now(timezone.utc)
    if previous:
        try:
            old = datetime.fromisoformat(previous.replace("Z", "+00:00"))
            if now <= old:
                from datetime import timedelta
                now = old + timedelta(microseconds=1)
        except (TypeError, ValueError):
            pass
    return now.isoformat(timespec="microseconds").replace("+00:00", "Z")


class ResearchCoreDatabase:
    """Thread-safe SQLite access for the normalized research schema."""

    def __init__(self, path: str | Path, artifact_root: str | Path):
        self.path = Path(path).resolve()
        self.artifact_root = Path(artifact_root).resolve(strict=True)
        self._initial_f0_import_collection_id: int | None = None
        if not self.path.is_file():
            raise FileNotFoundError(f"Research Core database does not exist: {self.path}")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path, timeout=30, isolation_level=None,
                                          check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys=ON")
        self.connection.execute("PRAGMA busy_timeout=30000")
        self._lock = threading.RLock()
        self._assert_core_schema()
        self._migrate_collection_review_stage()
        self._migrate_nullable_label_notes()

    def close(self) -> None:
        with self._lock:
            self.connection.close()
            self._initial_f0_import_collection_id = None

    def ping(self) -> None:
        """Check the already-open research connection without exposing SQL to callers."""
        with self._lock:
            self.connection.execute("SELECT 1").fetchone()

    def __enter__(self) -> "ResearchCoreDatabase":
        return self

    def __exit__(self, _exc_type, _exc, _traceback) -> None:
        self.close()

    @classmethod
    def create_new(
        cls, path: str | Path, artifact_root: str | Path,
        type_names: tuple[str, ...] | list[str],
    ) -> "ResearchCoreDatabase":
        target = Path(path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(target, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        os.close(descriptor)
        try:
            connection = sqlite3.connect(target)
            try:
                connection.execute("PRAGMA foreign_keys=ON")
                journal_mode = connection.execute("PRAGMA journal_mode=WAL").fetchone()[0]
                if str(journal_mode).lower() != "wal":
                    raise CoreDatabaseError(f"Could not enable SQLite WAL mode: {journal_mode}")
                schema = Path(__file__).with_name("research_core.sql").read_text(encoding="utf-8")
                connection.executescript(schema)
                connection.executemany(
                    "INSERT INTO collection_types(name) VALUES(?)",
                    [(name,) for name in type_names],
                )
                connection.commit()
            finally:
                connection.close()
            return cls(target, artifact_root)
        except BaseException:
            target.unlink(missing_ok=True)
            raise

    def _assert_core_schema(self) -> None:
        tables = {row[0] for row in self.connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )}
        if tables != CORE_TABLES:
            self.connection.close()
            raise CoreDatabaseError(
                "Expected exactly six research-core tables; found: " + ", ".join(sorted(tables))
            )
        indexes = self.connection.execute("PRAGMA index_list(samples)").fetchall()
        has_collection_original_url_key = False
        for index in indexes:
            if not index["unique"]:
                continue
            name = str(index["name"]).replace('"', '""')
            columns = [row["name"] for row in self.connection.execute(
                f'PRAGMA index_info("{name}")'
            )]
            if columns == ["collection_id", "original_url"]:
                has_collection_original_url_key = True
                break
        if not has_collection_original_url_key:
            self.connection.close()
            raise CoreDatabaseError(
                "Research Core requires a unique (collection_id, original_url) Sample key"
            )

    def _migrate_collection_review_stage(self) -> None:
        """Add the single Collection review progress column to existing Core databases."""
        columns = {row["name"] for row in self.connection.execute(
            "PRAGMA table_info(collections)"
        )}
        if "review_stage" in columns:
            return
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                self.connection.execute(
                    "ALTER TABLE collections ADD COLUMN review_stage INTEGER NOT NULL "
                    "DEFAULT 0 CHECK (review_stage BETWEEN 0 AND 3)"
                )
                self.connection.execute("COMMIT")
            except BaseException:
                if self.connection.in_transaction:
                    self.connection.execute("ROLLBACK")
                raise

    @staticmethod
    def _review_gate(connection: sqlite3.Connection, collection_id: int,
                     stage_order: int) -> dict[str, int | bool]:
        if stage_order == 1:
            sql = """SELECT count(s.id) population,
                sum(CASE WHEN a.label IS NOT NULL THEN 1 ELSE 0 END) labeled
                FROM samples s LEFT JOIN sample_labels a
                  ON a.sample_id=s.id AND a.stage='A'
                WHERE s.collection_id=?"""
        elif stage_order == 2:
            sql = """SELECT count(s.id) population,
                sum(CASE WHEN b.label IS NOT NULL THEN 1 ELSE 0 END) labeled
                FROM samples s JOIN sample_labels a
                  ON a.sample_id=s.id AND a.stage='A' AND a.label='QUALITY'
                LEFT JOIN sample_labels b ON b.sample_id=s.id AND b.stage='B'
                WHERE s.collection_id=?"""
        elif stage_order == 3:
            sql = """SELECT count(s.id) population,
                sum(CASE WHEN c.label IS NOT NULL AND c.label<>'UNLABELED'
                         THEN 1 ELSE 0 END) labeled
                FROM samples s JOIN sample_labels a
                  ON a.sample_id=s.id AND a.stage='A' AND a.label='QUALITY'
                JOIN sample_labels b ON b.sample_id=s.id AND b.stage='B'
                  AND b.label='VN_RELEVANT'
                LEFT JOIN sample_labels c ON c.sample_id=s.id AND c.stage='C'
                WHERE s.collection_id=?"""
        else:
            raise ValueError("Invalid review stage")
        row = connection.execute(sql, (collection_id,)).fetchone()
        population = int(row["population"] or 0)
        labeled = int(row["labeled"] or 0)
        return {"population": population, "labeled": labeled,
                "unlabeled": population - labeled,
                "ready": population > 0 and population == labeled}

    def _revalidate_review_stage(self, connection: sqlite3.Connection,
                                 collection_id: int) -> int:
        row = connection.execute(
            "SELECT review_stage FROM collections WHERE id=?", (collection_id,)
        ).fetchone()
        if row is None:
            return 0
        current = int(row["review_stage"])
        valid = 0
        for order in range(1, current + 1):
            if not self._review_gate(connection, collection_id, order)["ready"]:
                break
            valid = order
        if valid != current:
            connection.execute("UPDATE collections SET review_stage=? WHERE id=?",
                               (valid, collection_id))
        return valid

    def review_completion_status(self, collection_id: int) -> dict[str, Any]:
        with self._lock:
            return self.review_completion_status_in_transaction(self.connection, collection_id)

    def review_completion_status_in_transaction(self, connection: sqlite3.Connection,
                                                collection_id: int) -> dict[str, Any]:
        collection = connection.execute(
            "SELECT review_stage FROM collections WHERE id=?", (collection_id,)
        ).fetchone()
        if collection is None:
            raise ValueError("Collection not found")
        stage = int(collection["review_stage"])
        names = {1: "QUALITY", 2: "VIETNAM", 3: "PHISHING"}
        gates = {names[order]: self._review_gate(connection, collection_id, order)
                 for order in names}
        gates["QUALITY"]["completed"] = stage >= 1
        gates["VIETNAM"]["completed"] = stage >= 2
        gates["PHISHING"]["completed"] = stage >= 3
        return {"review_stage": stage, "stages": gates,
                "quality_completed": stage >= 1, "vn_completed": stage >= 2,
                "phishing_completed": stage >= 3}

    def set_review_completion(self, collection_id: int, stage: str,
                              completed: bool) -> dict[str, Any]:
        order_by_stage = {"QUALITY": 1, "VIETNAM": 2, "PHISHING": 3}
        if stage not in order_by_stage or not isinstance(completed, bool):
            raise ValueError("Invalid review completion request")
        target = order_by_stage[stage]
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT review_stage FROM collections WHERE id=?", (collection_id,)
            ).fetchone()
            if row is None:
                raise ValueError("Collection not found")
            current = int(row["review_stage"])
            if completed:
                if current < target:
                    if current != target - 1:
                        previous = {1: "", 2: "Stage A", 3: "Stage B"}[target]
                        raise ValueError(f"Hoàn thành {previous} trước khi xác nhận vòng này".strip())
                    gate = self._review_gate(connection, collection_id, target)
                    if not gate["ready"]:
                        if not gate["population"]:
                            raise ValueError("Vòng này không có Sample đủ điều kiện để hoàn thành")
                        raise ValueError(
                            f"Gán nhãn đầy đủ Sample đủ điều kiện trước khi hoàn thành vòng này "
                            f"({gate['labeled']}/{gate['population']} đã gán nhãn)"
                        )
                    connection.execute("UPDATE collections SET review_stage=? WHERE id=?",
                                       (target, collection_id))
            elif current >= target:
                connection.execute("UPDATE collections SET review_stage=? WHERE id=?",
                                   (target - 1, collection_id))
            return self.review_completion_status_in_transaction(connection, collection_id)

    def _migrate_nullable_label_notes(self) -> None:
        """Allow a current note without inventing a review label or extra table."""
        columns = {row["name"]: row for row in self.connection.execute(
            "PRAGMA table_info(sample_labels)"
        )}
        if not columns["label"]["notnull"]:
            return
        triggers = (
            "sample_labels_require_upstream_insert",
            "sample_labels_require_upstream_update",
            "sample_labels_invalidate_on_update",
            "sample_labels_invalidate_on_delete",
        )
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                for trigger in triggers:
                    self.connection.execute(f'DROP TRIGGER IF EXISTS "{trigger}"')
                self.connection.execute("DROP INDEX IF EXISTS idx_sample_labels_stage_label_sample_id")
                self.connection.execute("""CREATE TABLE sample_labels_notes (
                    sample_id INTEGER NOT NULL,
                    stage TEXT NOT NULL,
                    label TEXT,
                    comment TEXT,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (sample_id, stage),
                    FOREIGN KEY (sample_id) REFERENCES samples(id),
                    CHECK (stage IN ('A','B','C','D')),
                    CHECK (label IS NOT NULL OR comment IS NOT NULL),
                    CHECK (label IS NULL OR
                        (stage='A' AND label IN ('QUALITY','NO_QUALITY')) OR
                        (stage='B' AND label IN ('VN_RELEVANT','NOT_VN_RELEVANT','UNDETERMINED')) OR
                        (stage='C' AND label IN ('PHISHING','SAFE','GAMBLING','OTHER','UNLABELED')) OR
                        (stage='D' AND label IN ('INCLUDE','EXCLUDE','PENDING')))
                )""")
                self.connection.execute("""INSERT INTO sample_labels_notes
                    (sample_id,stage,label,comment,updated_at)
                    SELECT sample_id,stage,label,comment,updated_at FROM sample_labels""")
                self.connection.execute("DROP TABLE sample_labels")
                self.connection.execute("ALTER TABLE sample_labels_notes RENAME TO sample_labels")
                self.connection.execute("""CREATE INDEX idx_sample_labels_stage_label_sample_id
                    ON sample_labels(stage,label,sample_id)""")
                self._create_sample_label_triggers()
                violations = self.connection.execute("PRAGMA foreign_key_check").fetchall()
                if violations:
                    raise CoreDatabaseError("Label-note migration produced foreign-key violations")
                self.connection.execute("COMMIT")
            except BaseException:
                if self.connection.in_transaction:
                    self.connection.execute("ROLLBACK")
                raise

    def _create_sample_label_triggers(self) -> None:
        script = Path(__file__).with_name("research_core.sql").read_text(encoding="utf-8")
        statement = ""
        for line in script.splitlines(keepends=True):
            statement += line
            if sqlite3.complete_statement(statement):
                if statement.lstrip().upper().startswith("CREATE TRIGGER"):
                    self.connection.execute(statement)
                statement = ""

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                yield self.connection
                self.connection.execute("COMMIT")
            except BaseException:
                if self.connection.in_transaction:
                    self.connection.execute("ROLLBACK")
                raise

    def create_collection(
        self,
        collection_type: str,
        name: str,
        description: str | None = None,
        *,
        started_at: str | None = None,
        allow_initial_f0_import: bool = False,
    ) -> int:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Collection name is required")
        stamp = started_at or utc_now()
        collection_id: int
        is_f0 = False
        with self.transaction() as connection:
            type_row = connection.execute(
                "SELECT id,name FROM collection_types WHERE name=?", (collection_type,)
            ).fetchone()
            if type_row is None:
                raise ValueError(f"Unknown Collection Type: {collection_type}")
            is_f0 = type_row["name"] == "F0"
            if is_f0:
                if not allow_initial_f0_import:
                    raise ValueError("F0 is a fixed historical Collection and cannot be started")
                existing = connection.execute(
                    "SELECT 1 FROM collections WHERE collection_type_id=? LIMIT 1",
                    (type_row["id"],),
                ).fetchone()
                if existing:
                    raise ValueError("F0 already has its fixed historical Collection")
            elif allow_initial_f0_import:
                raise ValueError("Initial F0 import permission is only valid for Collection Type F0")
            stored_name = "F0" if is_f0 else self.next_collection_name(connection)
            cursor = connection.execute(
                """INSERT INTO collections(collection_type_id,name,description,started_at,created_at)
                   VALUES(?,?,?,?,?)""",
                (type_row["id"], stored_name, description, stamp, stamp),
            )
            collection_id = int(cursor.lastrowid)
        if is_f0:
            self._initial_f0_import_collection_id = collection_id
        return collection_id

    @staticmethod
    def next_collection_name(connection: sqlite3.Connection) -> str:
        """Choose MAX + 1 from persisted human-readable Collection names.

        This must be called inside the same ``BEGIN IMMEDIATE`` transaction as
        the Collection INSERT so concurrent writers cannot choose the same name.
        F0 and any unrelated names do not participate in the sequence.
        """
        numbers = []
        for row in connection.execute("SELECT name FROM collections"):
            match = re.fullmatch(r"Collection-(\d+)", str(row[0]))
            if match:
                numbers.append(int(match.group(1)))
        return f"Collection-{max(numbers, default=0) + 1}"

    def normalize_collection_names(self) -> list[dict[str, Any]]:
        """Assign F0 and chronological Collection names without changing IDs.

        Every existing row participates, including empty Collections. Temporary
        names are unique while the transaction is open, so swaps or old names
        matching the target sequence cannot create an intermediate collision.
        """
        with self.transaction() as connection:
            rows = connection.execute(
                """SELECT c.id,c.name,t.name collection_type,c.started_at
                     FROM collections c JOIN collection_types t ON t.id=c.collection_type_id
                """
            ).fetchall()
            def chronological_key(row):
                try:
                    started_at = datetime.fromisoformat(
                        str(row["started_at"]).replace("Z", "+00:00")
                    )
                except ValueError as exc:
                    raise CoreDatabaseError(
                        f"Invalid started_at for Collection {row['id']}"
                    ) from exc
                if started_at.tzinfo is None:
                    started_at = started_at.replace(tzinfo=timezone.utc)
                return started_at.astimezone(timezone.utc), int(row["id"])

            rows = sorted(rows, key=chronological_key)
            f0_rows = [row for row in rows if row["collection_type"] == "F0"]
            if len(f0_rows) > 1:
                raise CoreDatabaseError("Expected at most one F0 Collection")
            mapping = []
            sequence = 0
            for row in rows:
                new_name = "F0" if row["collection_type"] == "F0" else None
                if new_name is None:
                    sequence += 1
                    new_name = f"Collection-{sequence}"
                mapping.append({
                    "id": int(row["id"]), "old_name": row["name"],
                    "new_name": new_name, "collection_type": row["collection_type"],
                    "started_at": row["started_at"],
                })

            target_names = [row["new_name"] for row in mapping]
            if len(target_names) != len(set(target_names)):
                raise CoreDatabaseError("Collection name normalization produced duplicates")
            old_names = {str(row["name"]) for row in rows}
            token = uuid.uuid4().hex
            while any(f"__viphish_name_migration_{token}_{row['id']}__" in old_names
                      for row in mapping):
                token = uuid.uuid4().hex
            connection.executemany(
                "UPDATE collections SET name=? WHERE id=?",
                [(f"__viphish_name_migration_{token}_{row['id']}__", row["id"])
                 for row in mapping],
            )
            connection.executemany(
                "UPDATE collections SET name=? WHERE id=?",
                [(row["new_name"], row["id"]) for row in mapping],
            )
        return mapping

    def finish_collection(self, collection_id: int, *, finished_at: str | None = None) -> None:
        with self.transaction() as connection:
            cursor = connection.execute(
                "UPDATE collections SET finished_at=? WHERE id=? AND finished_at IS NULL",
                (finished_at or utc_now(), collection_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("Collection is missing or already finished")
        if collection_id == self._initial_f0_import_collection_id:
            self._initial_f0_import_collection_id = None

    def list_collections(self, *, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        if not 1 <= limit <= 1000 or offset < 0:
            raise ValueError("Invalid Collection page")
        with self._lock:
            rows = self.connection.execute(
                """SELECT c.id,c.name,t.name collection_type,
                          c.started_at,c.finished_at,c.created_at,c.review_stage,
                          (SELECT count(*) FROM samples s WHERE s.collection_id=c.id) sample_count,
                          (SELECT count(*) FROM sample_errors e WHERE e.collection_id=c.id) error_count
                     FROM collections c JOIN collection_types t ON t.id=c.collection_type_id
                    ORDER BY c.started_at DESC,c.id DESC LIMIT ? OFFSET ?""",
                (limit, offset),
            ).fetchall()
            total = self.connection.execute("SELECT count(*) FROM collections").fetchone()[0]
        return {"items": [dict(row) for row in rows], "total": total,
                "limit": limit, "offset": offset}

    def unfinished_collections(self) -> list[dict[str, Any]]:
        """Return persisted Collections that have not reached a terminal commit."""
        with self._lock:
            rows = self.connection.execute(
                """SELECT c.id,c.name,t.name collection_type,c.started_at,c.finished_at,
                          (SELECT count(*) FROM samples s WHERE s.collection_id=c.id) sample_count,
                          (SELECT count(*) FROM sample_errors e WHERE e.collection_id=c.id) error_count
                     FROM collections c JOIN collection_types t ON t.id=c.collection_type_id
                    WHERE c.finished_at IS NULL ORDER BY c.started_at,c.id"""
            ).fetchall()
            return [dict(row) for row in rows]

    def collection_detail(self, collection_id: int) -> dict[str, Any]:
        with self._lock:
            row = self.connection.execute(
                """SELECT c.id,c.name,t.name collection_type,
                          c.started_at,c.finished_at,c.created_at,c.review_stage,
                          (SELECT count(*) FROM samples s WHERE s.collection_id=c.id) sample_count,
                          (SELECT count(*) FROM sample_errors e WHERE e.collection_id=c.id) error_count
                     FROM collections c JOIN collection_types t ON t.id=c.collection_type_id
                    WHERE c.id=?""", (collection_id,),
            ).fetchone()
            if row is None:
                raise ValueError("Collection not found")
            return dict(row)

    def collection_statistics(self, collection_id: int) -> dict[str, Any]:
        with self._lock:
            row = self.connection.execute(
                "SELECT description FROM collections WHERE id=?", (collection_id,)
            ).fetchone()
            if row is None:
                raise ValueError("Collection not found")
        statistics, _legacy, _valid = decode_collection_description(row["description"])
        return statistics

    def update_collection_statistics(self, collection_id: int,
                                     update: dict[str, Any]) -> dict[str, Any]:
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT description FROM collections WHERE id=?", (collection_id,)
            ).fetchone()
            if row is None:
                raise ValueError("Collection not found")
            description, statistics = encode_collection_description(row["description"], update)
            if description != row["description"]:
                connection.execute("UPDATE collections SET description=? WHERE id=?",
                                   (description, collection_id))
        return statistics

    def collection_capture_statistics(self, collection_id: int) -> dict[str, Any]:
        """Read grouped capture totals for a periodic or History snapshot."""
        with self._lock:
            totals = self.connection.execute(
                """SELECT
                     (SELECT count(*) FROM (
                         SELECT original_url FROM samples WHERE collection_id=?
                         UNION SELECT original_url FROM sample_errors WHERE collection_id=?
                     )) processed,
                     (SELECT count(*) FROM samples WHERE collection_id=?) samples,
                     (SELECT count(*) FROM sample_errors WHERE collection_id=?) sample_errors,
                     (SELECT count(DISTINCT u.normalized_url)
                        FROM samples s JOIN urls u ON u.id=s.url_id
                       WHERE s.collection_id=?) unique_sample_urls,
                     (SELECT count(*) FROM samples WHERE collection_id=?
                        AND html_path IS NOT NULL AND trim(html_path)<>'') html,
                     (SELECT count(*) FROM samples WHERE collection_id=?
                        AND dom_path IS NOT NULL AND trim(dom_path)<>'') dom,
                     (SELECT count(*) FROM samples WHERE collection_id=?
                        AND text_path IS NOT NULL AND trim(text_path)<>'') text,
                     (SELECT count(*) FROM samples WHERE collection_id=?
                        AND screenshot_path IS NOT NULL AND trim(screenshot_path)<>'') screenshot,
                     (SELECT min(value) FROM (
                         SELECT collected_at value FROM samples WHERE collection_id=?
                         UNION ALL
                         SELECT created_at value FROM sample_errors WHERE collection_id=?
                     )) capture_start,
                     (SELECT max(value) FROM (
                         SELECT collected_at value FROM samples WHERE collection_id=?
                         UNION ALL
                         SELECT created_at value FROM sample_errors WHERE collection_id=?
                     )) capture_end""",
                (collection_id, collection_id, collection_id, collection_id, collection_id,
                 collection_id, collection_id, collection_id, collection_id, collection_id,
                 collection_id, collection_id, collection_id),
            ).fetchone()
            grouped = self.connection.execute(
                """SELECT 'status' kind,CAST(http_status AS TEXT) value,count(*) n
                     FROM sample_errors WHERE collection_id=? AND http_status IS NOT NULL
                     GROUP BY http_status
                   UNION ALL
                   SELECT 'code' kind,error_code value,count(*) n
                     FROM sample_errors WHERE collection_id=?
                       AND error_code IS NOT NULL AND trim(error_code)<>''
                     GROUP BY error_code""",
                (collection_id, collection_id),
            ).fetchall()
        by_status: dict[str, int] = {}
        by_code: dict[str, int] = {}
        for row in grouped:
            (by_status if row["kind"] == "status" else by_code)[str(row["value"])] = int(row["n"])
        return {
            "processed": int(totals["processed"]),
            "samples": int(totals["samples"]),
            "sample_errors": int(totals["sample_errors"]),
            "partial": by_code.get("PARTIAL", 0),
            "failed": by_code.get("FAILED", 0),
            "timeout": by_code.get("TIMEOUT", 0),
            "unique_sample_urls": int(totals["unique_sample_urls"]),
            "artifact_counts": {key: int(totals[key]) for key in
                                ("html", "dom", "text", "screenshot")},
            "errors_by_status": by_status,
            "errors_by_code": by_code,
            "capture_start": totals["capture_start"],
            "capture_end": totals["capture_end"],
        }

    def successful_original_urls(self, collection_id: int) -> set[str]:
        with self._lock:
            return {row[0] for row in self.connection.execute(
                "SELECT original_url FROM samples WHERE collection_id=?", (collection_id,)
            )}

    def save_capture(
        self,
        collection_id: int,
        *,
        original_url: str,
        stored_original_url: str | None = None,
        normalized_url: str,
        hostname: str,
        registered_domain: str | None,
        artifacts: dict[str, str | Path | None],
        collected_at: str | None = None,
        sample_id: int | None = None,
        error: dict[str, Any] | None = None,
    ) -> int | None:
        """Commit one final capture event; optionally commit Sample and Error together."""
        original_url = stored_original_url or original_url
        if not original_url or not normalized_url or not hostname:
            raise ValueError("Original URL, normalized URL and hostname are required")
        checked = self._checked_artifacts(artifacts)
        if not checked.get("html_path") and not checked.get("dom_path"):
            if error is None:
                raise ValueError("A Sample requires valid HTML or DOM")
        with self.transaction() as connection:
            collection = connection.execute(
                """SELECT c.id,t.name collection_type FROM collections c
                     JOIN collection_types t ON t.id=c.collection_type_id WHERE c.id=?""",
                (collection_id,),
            ).fetchone()
            if collection is None:
                raise ValueError("Collection not found")
            if (collection["collection_type"] == "F0"
                    and self._initial_f0_import_collection_id != collection_id):
                raise ValueError("The fixed F0 Collection cannot receive new Samples or Errors")
            sample_id_created: int | None = None
            if checked.get("html_path") or checked.get("dom_path"):
                duplicate = connection.execute(
                    "SELECT 1 FROM samples WHERE collection_id=? AND original_url=? LIMIT 1",
                    (collection_id, original_url),
                ).fetchone()
                if duplicate:
                    raise DuplicateOriginalURL(original_url)
                connection.execute(
                    """INSERT INTO urls(normalized_url,hostname,registered_domain)
                       VALUES(?,?,?) ON CONFLICT(normalized_url) DO NOTHING""",
                    (normalized_url, hostname, registered_domain),
                )
                url_id = connection.execute(
                    "SELECT id FROM urls WHERE normalized_url=?", (normalized_url,)
                ).fetchone()[0]
                cursor = connection.execute(
                    """INSERT INTO samples(id,collection_id,url_id,original_url,html_path,dom_path,
                              text_path,screenshot_path,metadata_path,collected_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (sample_id, collection_id, url_id, original_url, checked.get("html_path"),
                     checked.get("dom_path"), checked.get("text_path"),
                     checked.get("screenshot_path"), checked.get("metadata_path"),
                     collected_at or utc_now()),
                )
                sample_id_created = int(cursor.lastrowid)
                self._revalidate_review_stage(connection, collection_id)
            if error is not None:
                self._insert_error(connection, collection_id, original_url, error)
            return sample_id_created

    def _checked_artifacts(self, artifacts: dict[str, str | Path | None]) -> dict[str, str | None]:
        allowed = {"html_path", "dom_path", "text_path", "screenshot_path", "metadata_path"}
        if set(artifacts) - allowed:
            raise ValueError("Unknown artifact kind")
        checked: dict[str, str | None] = {key: None for key in allowed}
        for key, value in artifacts.items():
            if value is None:
                continue
            candidate = Path(value)
            resolved = (candidate if candidate.is_absolute() else self.artifact_root / candidate).resolve()
            try:
                relative = resolved.relative_to(self.artifact_root)
            except ValueError as exc:
                raise ValueError(f"{key} is outside the artifact root") from exc
            try:
                if not resolved.is_file() or resolved.stat().st_size == 0:
                    if key not in {"html_path", "dom_path"}:
                        continue
                    raise ValueError(f"{key} does not resolve to a non-empty file")
            except OSError as exc:
                if key not in {"html_path", "dom_path"}:
                    continue
                raise ValueError(f"{key} does not resolve to a file") from exc
            checked[key] = relative.as_posix()
        return checked

    def _insert_error(
        self, connection: sqlite3.Connection, collection_id: int,
        original_url: str, error: dict[str, Any],
    ) -> int:
        stage = error.get("error_stage")
        code = error.get("error_code")
        message = error.get("error_message")
        http_status = error.get("http_status")
        if not isinstance(stage, str) or not stage.strip():
            raise ValueError("Error stage is required")
        if http_status is not None and (isinstance(http_status, bool) or not 100 <= int(http_status) <= 599):
            http_status = None
        cursor = connection.execute(
            """INSERT INTO sample_errors(collection_id,original_url,error_stage,error_code,
                      error_message,http_status,created_at) VALUES(?,?,?,?,?,?,?)""",
            (collection_id, original_url, stage, code, message, http_status,
             error.get("created_at") or utc_now()),
        )
        return int(cursor.lastrowid)

    def record_error(
        self, collection_id: int, original_url: str, error: dict[str, Any]
    ) -> int:
        if not original_url:
            raise ValueError("Original URL is required")
        with self.transaction() as connection:
            collection = connection.execute(
                """SELECT c.id,t.name collection_type FROM collections c
                     JOIN collection_types t ON t.id=c.collection_type_id WHERE c.id=?""",
                (collection_id,),
            ).fetchone()
            if collection is None:
                raise ValueError("Collection not found")
            if (collection["collection_type"] == "F0"
                    and self._initial_f0_import_collection_id != collection_id):
                raise ValueError("The fixed F0 Collection cannot receive new Samples or Errors")
            return self._insert_error(connection, collection_id, original_url, error)

    def set_label(
        self, sample_id: int, stage: str, label: str, *,
        comment: str | None = None, updated_at: str | None = None,
    ) -> None:
        if stage not in STAGES or label not in LABELS[stage]:
            raise ValueError("Invalid label or review stage")
        with self.transaction() as connection:
            current = connection.execute(
                "SELECT updated_at FROM sample_labels WHERE sample_id=? AND stage=?",
                (sample_id, stage),
            ).fetchone()
            connection.execute(
                """INSERT INTO sample_labels(sample_id,stage,label,comment,updated_at)
                   VALUES(?,?,?,?,?) ON CONFLICT(sample_id,stage) DO UPDATE SET
                     label=excluded.label,comment=excluded.comment,updated_at=excluded.updated_at""",
                (sample_id, stage, label, comment,
                 updated_at or next_utc_after(current["updated_at"] if current else None)),
            )
            if stage in ("A", "B", "C"):
                sample = connection.execute(
                    "SELECT collection_id FROM samples WHERE id=?", (sample_id,)
                ).fetchone()
                if sample:
                    self._revalidate_review_stage(connection, int(sample["collection_id"]))

    def clear_label(self, sample_id: int, stage: str) -> None:
        if stage not in STAGES:
            raise ValueError("Invalid review stage")
        with self.transaction() as connection:
            connection.execute("DELETE FROM sample_labels WHERE sample_id=? AND stage=?",
                               (sample_id, stage))
            if stage in ("A", "B", "C"):
                sample = connection.execute(
                    "SELECT collection_id FROM samples WHERE id=?", (sample_id,)
                ).fetchone()
                if sample:
                    self._revalidate_review_stage(connection, int(sample["collection_id"]))

    def labels_for_sample(self, sample_id: int) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {row["stage"]: dict(row) for row in self.connection.execute(
                "SELECT stage,label,comment,updated_at FROM sample_labels WHERE sample_id=?",
                (sample_id,),
            )}

    def samples_sharing_normalized_url(self, sample_id: int) -> list[dict[str, Any]]:
        with self._lock:
            row = self.connection.execute(
                """SELECT s.id,s.url_id,u.normalized_url FROM samples s
                     JOIN urls u ON u.id=s.url_id WHERE s.id=?""", (sample_id,),
            ).fetchone()
            if row is None:
                raise ValueError("Sample not found")
            return [dict(item) for item in self.connection.execute(
                """SELECT s.id sample_id,s.collection_id,s.original_url,s.collected_at
                     FROM samples s WHERE s.url_id=? AND s.id<>? ORDER BY s.id""",
                (row["url_id"], sample_id),
            )]

    def list_samples(self, collection_id: int, *, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        if not 1 <= limit <= 1000 or offset < 0:
            raise ValueError("Invalid Sample page")
        with self._lock:
            rows = self.connection.execute(
                """SELECT s.id sample_id,s.collection_id,s.url_id,s.original_url,u.normalized_url,
                          u.hostname,u.registered_domain,s.html_path,s.dom_path,s.text_path,
                          s.screenshot_path,s.metadata_path,s.collected_at
                     FROM samples s JOIN urls u ON u.id=s.url_id
                    WHERE s.collection_id=? ORDER BY s.id LIMIT ? OFFSET ?""",
                (collection_id, limit, offset),
            ).fetchall()
            total = self.connection.execute(
                "SELECT count(*) FROM samples WHERE collection_id=?", (collection_id,)
            ).fetchone()[0]
        return {"items": [dict(row) for row in rows], "total": total,
                "limit": limit, "offset": offset}

    def list_errors(self, collection_id: int, *, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        if not 1 <= limit <= 1000 or offset < 0:
            raise ValueError("Invalid Error page")
        with self._lock:
            rows = self.connection.execute(
                """SELECT id,collection_id,original_url,error_stage,error_code,error_message,
                          http_status,created_at FROM sample_errors WHERE collection_id=?
                    ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?""",
                (collection_id, limit, offset),
            ).fetchall()
            total = self.connection.execute(
                "SELECT count(*) FROM sample_errors WHERE collection_id=?", (collection_id,)
            ).fetchone()[0]
        return {"items": [dict(row) for row in rows], "total": total,
                "limit": limit, "offset": offset}

    def sample(self, sample_id: int) -> dict[str, Any]:
        with self._lock:
            row = self.connection.execute(
                """SELECT s.id sample_id,s.collection_id,s.url_id,s.original_url,u.normalized_url,
                          u.hostname,u.registered_domain,s.html_path,s.dom_path,s.text_path,
                          s.screenshot_path,s.metadata_path,s.collected_at
                     FROM samples s JOIN urls u ON u.id=s.url_id WHERE s.id=?""",
                (sample_id,),
            ).fetchone()
            if row is None:
                raise ValueError("Sample not found")
            result = dict(row)
            result["labels"] = self.labels_for_sample(sample_id)
            result["related_samples"] = self.samples_sharing_normalized_url(sample_id)
            return result

    def artifact(self, sample_id: int, kind: str) -> Path:
        fields = {"html": "html_path", "dom": "dom_path", "text": "text_path",
                  "screenshot": "screenshot_path", "metadata": "metadata_path"}
        if kind not in fields:
            raise ValueError("Unsupported artifact kind")
        with self._lock:
            row = self.connection.execute(
                f"SELECT {fields[kind]} FROM samples WHERE id=?", (sample_id,)
            ).fetchone()
        if row is None or row[0] is None:
            raise ValueError("Artifact not found")
        resolved = (self.artifact_root / row[0]).resolve(strict=True)
        try:
            resolved.relative_to(self.artifact_root)
        except ValueError as exc:
            raise ValueError("Artifact path is outside the artifact root") from exc
        if not resolved.is_file() or resolved.stat().st_size <= 0:
            raise ValueError("Artifact is unavailable")
        return resolved

    def stage_d_export_rows(self) -> list[dict[str, Any]]:
        """Return eligible Stage D INCLUDE rows keyed by exact Sample ID."""
        with self._lock:
            return [dict(row) for row in self.connection.execute(
                """SELECT s.id sample_id,s.collection_id,s.url_id,s.original_url,u.normalized_url,
                          u.hostname,u.registered_domain,col.name collection_name,t.name collection_type,
                          a.label stage_a,a.updated_at stage_a_updated_at,
                          b.label stage_b,b.updated_at stage_b_updated_at,
                          c.label stage_c,c.updated_at stage_c_updated_at,
                          d.label stage_d,d.updated_at stage_d_updated_at,
                          s.html_path,s.dom_path,s.text_path,s.screenshot_path,s.metadata_path,
                          s.collected_at
                     FROM samples s JOIN urls u ON u.id=s.url_id
                     JOIN collections col ON col.id=s.collection_id
                     JOIN collection_types t ON t.id=col.collection_type_id
                     JOIN sample_labels a ON a.sample_id=s.id AND a.stage='A' AND a.label='QUALITY'
                     JOIN sample_labels b ON b.sample_id=s.id AND b.stage='B' AND b.label='VN_RELEVANT'
                     JOIN sample_labels c ON c.sample_id=s.id AND c.stage='C'
                          AND c.label IN ('PHISHING','SAFE')
                     JOIN sample_labels d ON d.sample_id=s.id AND d.stage='D' AND d.label='INCLUDE'
                    ORDER BY s.id"""
            )]


class CollectionCoordinator:
    """Process-safe single-Collection gate with thread-safe URL reservations.

    The lock file is runtime coordination only; task state and URL sets remain
    in RAM. An unfinished database row is never interpreted as a live task.
    """

    def __init__(self, database: ResearchCoreDatabase, lock_path: str | Path):
        self.database = database
        self.lock_path = Path(lock_path)
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        self._mutex = threading.RLock()
        self._lock_fd: int | None = None
        self.active_collection_id: int | None = None
        self.successful_urls: set[str] = set()
        self.in_progress_urls: set[str] = set()

    def start(self, collection_type: str, name: str, description: str | None = None, *,
              allow_initial_f0_import: bool = False) -> int:
        with self._mutex:
            if self.active_collection_id is not None:
                raise RuntimeError("A Collection is already running")
            if collection_type == "F0" and not allow_initial_f0_import:
                raise ValueError("F0 is a fixed historical Collection and cannot be started")
            if collection_type != "F0" and allow_initial_f0_import:
                raise ValueError("Initial F0 import permission is only valid for Collection Type F0")
            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                os.close(fd)
                raise RuntimeError("A Collection is already running in another process") from exc
            try:
                unfinished = self.database.unfinished_collections()
                if unfinished:
                    raise RuntimeError(
                        "An unfinished Collection must be resumed or stopped before starting another"
                    )
                collection_id = self.database.create_collection(
                    collection_type, name, description,
                    allow_initial_f0_import=allow_initial_f0_import,
                )
                self._lock_fd = fd
                self.active_collection_id = collection_id
                self.successful_urls = self.database.successful_original_urls(collection_id)
                self.in_progress_urls.clear()
                return collection_id
            except BaseException:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
                raise

    def resume(self, collection_id: int, *, require_unfinished: bool = False) -> int:
        """Reopen an interrupted offline import Collection under the process lock."""
        with self._mutex:
            if self.active_collection_id is not None:
                raise RuntimeError("A Collection is already running")
            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                os.close(fd)
                raise RuntimeError("A Collection is already running in another process") from exc
            try:
                with self.database.transaction() as connection:
                    row = connection.execute(
                        """SELECT c.id,c.finished_at,t.name collection_type FROM collections c
                             JOIN collection_types t ON t.id=c.collection_type_id WHERE c.id=?""",
                        (collection_id,),
                    ).fetchone()
                    if row is None:
                        raise ValueError("Collection not found")
                    if row["collection_type"] == "F0":
                        raise ValueError("The fixed F0 Collection cannot be resumed")
                    if row["finished_at"] is not None:
                        if require_unfinished:
                            raise ValueError("A terminal Collection cannot be resumed")
                        connection.execute(
                            "UPDATE collections SET finished_at=NULL WHERE id=?", (collection_id,)
                        )
                self._lock_fd = fd
                self.active_collection_id = collection_id
                self.successful_urls = self.database.successful_original_urls(collection_id)
                self.in_progress_urls.clear()
                return collection_id
            except BaseException:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
                raise

    def reserve_original_url(self, collection_id: int, original_url: str, *,
                             stored_original_url: str | None = None) -> bool:
        if not original_url:
            raise ValueError("Original URL is required")
        with self._mutex:
            if collection_id != self.active_collection_id:
                raise RuntimeError("Collection is not the active Run")
            successful_identity = stored_original_url or original_url
            if successful_identity in self.successful_urls or original_url in self.in_progress_urls:
                return False
            self.in_progress_urls.add(original_url)
            return True

    def record_capture(
        self,
        collection_id: int,
        original_url: str,
        *,
        sample: dict[str, Any] | None = None,
        error: dict[str, Any] | None = None,
        stored_original_url: str | None = None,
    ) -> int | None:
        with self._mutex:
            if collection_id != self.active_collection_id or original_url not in self.in_progress_urls:
                raise RuntimeError("URL has not been reserved by the active Collection")
            try:
                sample_id = None
                if sample is not None:
                    sample_id = self.database.save_capture(
                        collection_id, original_url=original_url,
                        stored_original_url=stored_original_url, error=error, **sample
                    )
                    if sample_id is None:
                        raise RuntimeError("Capture produced no Sample")
                    self.successful_urls.add(stored_original_url or original_url)
                elif error is not None:
                    self.database.record_error(collection_id, stored_original_url or original_url, error)
                else:
                    raise ValueError("A final capture must produce a Sample or Error")
                return sample_id
            finally:
                self.in_progress_urls.discard(original_url)

    def release_original_url(self, collection_id: int, original_url: str) -> bool:
        """Release a RAM reservation whose worker stopped before committing a result."""
        with self._mutex:
            if collection_id != self.active_collection_id:
                return False
            if original_url not in self.in_progress_urls:
                return False
            self.in_progress_urls.remove(original_url)
            return True

    def finish(self, collection_id: int) -> None:
        with self._mutex:
            if collection_id != self.active_collection_id:
                raise RuntimeError("Collection is not the active Run")
            if self.in_progress_urls:
                raise RuntimeError("Cannot finish while a capture worker owns a URL")
            try:
                self.database.finish_collection(collection_id)
            finally:
                self.active_collection_id = None
                self.successful_urls.clear()
                self.in_progress_urls.clear()
                fd, self._lock_fd = self._lock_fd, None
                if fd is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                    os.close(fd)

    def suspend(self, collection_id: int) -> None:
        """Release this process' runtime lock while leaving SQLite unfinished."""
        with self._mutex:
            if collection_id != self.active_collection_id:
                return
            self.active_collection_id = None
            self.successful_urls.clear()
            self.in_progress_urls.clear()
            fd, self._lock_fd = self._lock_fd, None
            if fd is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
