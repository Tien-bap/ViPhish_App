"""Sample-ID based repositories for the normalized six-table research database.

This module is deliberately independent of the legacy ``Database`` class. It
accepts an already-open :class:`ResearchCoreDatabase` so callers must choose a
core database explicitly and cannot silently fall back to the production file.
"""

from __future__ import annotations

from typing import Any

from backend.core.database.research_core import (
    LABELS,
    ResearchCoreDatabase,
    next_utc_after,
)
from backend.core.urls import canonical_http_url


REVIEW_STAGE_MAP = {"QUALITY": "A", "VIETNAM": "B", "PHISHING": "C", "ML": "D"}
LEGACY_F0_RUN_ID = "f0-tinnhiemmang-F0-v1"
REVIEW_LABEL_MAP = {
    "QUALITY": {"QUALITY", "NO_QUALITY"},
    "VIETNAM": {"VN_RELEVANT", "NOT_VN_RELEVANT", "UNDETERMINED"},
    "PHISHING": {"PHISHING", "SAFE", "GAMBLING", "OTHER", "UNLABELED"},
    "ML": {"INCLUDE", "EXCLUDE", "PENDING"},
}

_VERSION_UNSET = object()


class ResearchCoreRepository:
    """Queries and mutations whose identity is always a Sample ID."""

    def __init__(self, database: ResearchCoreDatabase):
        self.database = database

    def close(self) -> None:
        self.database.close()

    def collection_types(self) -> list[dict[str, Any]]:
        with self.database._lock:
            rows = self.database.connection.execute(
                "SELECT id,name,description FROM collection_types ORDER BY name,id"
            ).fetchall()
        return [dict(row) for row in rows]

    def collections(self, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        return self.database.list_collections(limit=limit, offset=offset)

    def collection(self, collection_id: int) -> dict[str, Any]:
        return self.database.collection_detail(collection_id)

    def review_completion(self, collection_id: int) -> dict[str, Any]:
        return self.database.review_completion_status(collection_id)

    @staticmethod
    def _automatic_stage(stage: str) -> tuple[str, int]:
        if stage in ("A", "QUALITY"):
            return "A", 1
        if stage in ("B", "VIETNAM"):
            return "B", 2
        raise ValueError("Automatic review supports Stage A and Stage B only")

    def require_automatic_review_allowed(self, collection_id: int, stage: str) -> int:
        """Check the persisted Collection gate before starting an auto-label run."""
        stage_key, lock_at = self._automatic_stage(stage)
        with self.database._lock:
            row = self.database.connection.execute(
                "SELECT review_stage FROM collections WHERE id=?", (collection_id,)
            ).fetchone()
        if row is None:
            raise ValueError("Collection not found")
        review_stage = int(row["review_stage"])
        if review_stage >= lock_at:
            raise ReviewStageLocked(
                f"Stage {stage_key} đã được xác nhận hoàn thành cho Collection này"
            )
        return review_stage

    def set_automatic_review_label(self, collection_id: int, sample_id: int,
                                   stage: str, label: str) -> dict[str, Any] | None:
        """Write an automatic A/B label with a transaction-scoped Collection gate.

        Existing notes are preserved. Stage B eligibility is rechecked at commit
        time so a changed Stage A label cannot produce an invalid downstream row.
        """
        stage, lock_at = self._automatic_stage(stage)
        if stage not in LABELS or label not in LABELS[stage]:
            raise ValueError("Invalid label or review stage")
        with self.database.transaction() as connection:
            sample = connection.execute(
                """SELECT s.collection_id,c.review_stage,a.label quality_label
                     FROM samples s JOIN collections c ON c.id=s.collection_id
                     LEFT JOIN sample_labels a ON a.sample_id=s.id AND a.stage='A'
                    WHERE s.id=?""", (sample_id,),
            ).fetchone()
            if sample is None:
                raise ValueError("Sample not found")
            if int(sample["collection_id"]) != int(collection_id):
                raise ValueError("Sample does not belong to the selected Collection")
            if int(sample["review_stage"]) >= lock_at:
                raise ReviewStageLocked(
                    f"Stage {stage} đã được xác nhận hoàn thành cho Collection này"
                )
            if stage == "B" and sample["quality_label"] != "QUALITY":
                return None
            return self._set_label_in_transaction(
                connection, sample_id, stage, label, preserve_comment=True,
            )

    def set_review_completion(self, collection_id: int, stage: str,
                              completed: bool) -> dict[str, Any]:
        return self.database.set_review_completion(collection_id, stage, completed)

    def blacklist_historical_urls(self) -> set[str]:
        """Return normalized URLs already attempted by a Blacklist Collection.

        Successful Samples resolve through ``urls``; failed attempts are only
        represented by ``sample_errors.original_url``. This is the historical
        URL filter used by Incremental mode and is deliberately separate from
        the per-Collection original-URL reservation in CollectionCoordinator.
        """
        with self.database._lock:
            samples = self.database.connection.execute(
                """SELECT DISTINCT u.normalized_url
                     FROM samples s
                     JOIN urls u ON u.id=s.url_id
                     JOIN collections c ON c.id=s.collection_id
                     JOIN collection_types t ON t.id=c.collection_type_id
                    WHERE lower(trim(t.name))='blacklist'"""
            ).fetchall()
            errors = self.database.connection.execute(
                """SELECT DISTINCT e.original_url
                     FROM sample_errors e
                     JOIN collections c ON c.id=e.collection_id
                     JOIN collection_types t ON t.id=c.collection_type_id
                    WHERE lower(trim(t.name))='blacklist'"""
            ).fetchall()
        result = {str(row[0]) for row in samples if row[0]}
        for row in errors:
            original = row[0]
            if not isinstance(original, str) or not original:
                continue
            try:
                normalized, _hostname = canonical_http_url(original)
            except (TypeError, ValueError):
                continue
            result.add(normalized)
        return result

    def stats(self) -> dict[str, int]:
        """Small application status aggregate; table-level SQL stays in the DAL."""
        with self.database._lock:
            row = self.database.connection.execute("""SELECT
              (SELECT count(*) FROM collection_types) collection_types,
              (SELECT count(*) FROM collections) collections,
              (SELECT count(*) FROM samples) samples,
              (SELECT count(*) FROM sample_errors) sample_errors,
              (SELECT count(*) FROM sample_labels WHERE stage='D' AND label='INCLUDE') ml_includes""").fetchone()
        return dict(row)

    @staticmethod
    def _source_code(collection_type: str) -> str:
        value = (collection_type or "").casefold()
        if "trusted safe" in value:
            return "trusted_safe"
        if "f0" in value or "tín nhiệm" in value:
            return "f0"
        if "blacklist" in value:
            return "blacklist"
        if "vn" in value and "collection" in value:
            return "vn_collection"
        if "urlscan" in value:
            return "urlscan"
        return "unknown"

    def _view_base_filter(self, q: dict, *, include_search: bool = True) -> tuple[str, list[Any]]:
        clauses = ["1=1"]
        params: list[Any] = []
        source = str(q.get("collection_source", q.get("source", "all"))).strip().lower()
        if source not in ("", "all"):
            if source not in {"urlscan", "blacklist", "vn_collection", "f0", "trusted_safe", "unknown"}:
                raise ValueError("Invalid Collection source")
            ids = [row["id"] for row in self.collection_types()
                   if self._source_code(row["name"]) == source]
            if ids:
                clauses.append("c.collection_type_id IN (" + ",".join("?" for _ in ids) + ")")
                params.extend(ids)
            else:
                clauses.append("0")
        provider = str(q.get("provider", "all")).strip()
        if provider and provider.lower() != "all":
            clauses.append("t.name=?")
            params.append(provider)
        requested = q.get("collection_id")
        if requested in (None, "", "all"):
            requested = q.get("run_id")
        if requested not in (None, "", "all"):
            if str(requested) == LEGACY_F0_RUN_ID:
                # Accept the historic F0 run UUID as an alias, then scope the
                # query by the resolved Collection primary key.
                collection_id = self.find_collection_by_type("F0")
                if collection_id is None:
                    clauses.append("0")
                else:
                    clauses.append("c.id=?")
                    params.append(collection_id)
            elif str(requested).isdigit() and int(requested) > 0:
                clauses.append("c.id=?")
                params.append(int(requested))
            else:
                raise ValueError("Invalid Collection ID")
        if include_search:
            search = str(q.get("search", "")).strip()
            if len(search) > 500:
                raise ValueError("Search term is too long")
            if search:
                term = f"%{search}%"
                clauses.append("(s.original_url LIKE ? OR u.normalized_url LIKE ? OR u.hostname LIKE ? OR CAST(s.id AS TEXT) LIKE ? OR CAST(c.id AS TEXT) LIKE ? OR c.name LIKE ?)")
                params.extend((term, term, term, term, term, term))
        return " AND ".join(clauses), params

    @staticmethod
    def _view_sample_from_clause() -> str:
        return """ FROM samples s
            JOIN collections c ON c.id=s.collection_id
            JOIN collection_types t ON t.id=c.collection_type_id
            JOIN urls u ON u.id=s.url_id
            LEFT JOIN sample_labels a_label ON a_label.sample_id=s.id AND a_label.stage='A'
            LEFT JOIN sample_labels b_label ON b_label.sample_id=s.id AND b_label.stage='B'
            LEFT JOIN sample_labels c_label ON c_label.sample_id=s.id AND c_label.stage='C'
            LEFT JOIN sample_labels d_label ON d_label.sample_id=s.id AND d_label.stage='D' """

    @staticmethod
    def _stage_d_eligibility_sql() -> str:
        return "a_label.label='QUALITY' AND b_label.label='VN_RELEVANT' " \
               "AND c_label.label IN ('PHISHING','SAFE')"

    @staticmethod
    def _review_label_filter_sql(stage: str, alias: str, value: Any) -> tuple[str, list[Any]]:
        label_filter = str(value or "ALL").strip().upper()
        if label_filter in ("", "ALL"):
            return "", []
        if label_filter == "UNLABELED":
            return f" AND {alias}.label IS NULL", []
        if stage == "C" and label_filter == "UNLABELED_LABEL":
            return f" AND {alias}.label='UNLABELED'", []
        if label_filter not in LABELS[stage]:
            raise ValueError("Invalid review label")
        return f" AND {alias}.label=?", [label_filter]

    @staticmethod
    def _view_sample_select() -> str:
        return """SELECT s.id sample_id,s.id url_id,s.collection_id,c.name collection_name,
            c.started_at,c.finished_at,c.created_at,t.name collection_type,
            s.original_url,u.normalized_url,u.hostname,u.registered_domain,
            s.html_path,s.dom_path,s.text_path,s.screenshot_path,s.metadata_path,s.collected_at,
            a_label.label quality_label,a_label.comment quality_note,a_label.updated_at quality_updated_at,
            b_label.label vietnam_label,b_label.comment vietnam_note,b_label.updated_at vietnam_updated_at,
            c_label.label phishing_label,c_label.comment phishing_note,c_label.updated_at phishing_updated_at,
            d_label.label ml_decision,d_label.comment ml_note,d_label.updated_at ml_updated_at """

    _VIEW_SORTS = {
        "collected_desc": "s.collected_at DESC,s.id DESC",
        "collected_asc": "s.collected_at ASC,s.id ASC",
        "sample_desc": "s.id DESC,s.collection_id DESC",
        "sample_asc": "s.id ASC,s.collection_id ASC",
    }

    def view_sample_rows(self, q: dict, *, mode: str, limit: int, offset: int,
                         sample_id: int | None = None, include_search: bool = True,
                         sort: str | None = None) -> tuple[list[dict[str, Any]], int]:
        """Data-only query for UI samples, including its established filter semantics."""
        where, params = self._view_base_filter(q, include_search=include_search)
        if mode == "data_center":
            stage_text = str(q.get("review_stage", ""))
            stage = {"0": "A", "1": "B", "2": "C", "QUALITY": "A",
                     "VIETNAM": "B", "PHISHING": "C", "ML": "D"}.get(stage_text, "")
            if stage == "D":
                # Stage D is available per Collection as soon as a Sample has
                # the qualifying A/B/C labels; Collection completion markers
                # do not gate the eligible population.
                where += " AND " + self._stage_d_eligibility_sql()
            elif stage:
                alias = {"A": "a_label", "B": "b_label", "C": "c_label"}[stage]
                label_sql, label_params = self._review_label_filter_sql(
                    stage, alias, q.get("label_filter", "ALL"),
                )
                where += label_sql
                params.extend(label_params)
                if stage == "B":
                    where += " AND a_label.label='QUALITY'"
                elif stage == "C":
                    where += " AND a_label.label='QUALITY' AND b_label.label='VN_RELEVANT'"
            if q.get("url_id"):
                if not str(q["url_id"]).isdigit():
                    raise ValueError("Invalid Sample ID")
                where += " AND s.id=?"
                params.append(int(q["url_id"]))
        elif mode == "labeled":
            # The Labeled Dataset is the completed Stage A/B/C population.
            # Keep the broad Sample browser on the data-center API;
            # this page must not be paginated behind thousands of unlabeled rows.
            where += " AND a_label.label='QUALITY' AND b_label.label='VN_RELEVANT' " \
                     "AND c_label.label IN ('PHISHING','SAFE','GAMBLING','OTHER')"
            artifact_status = str(q.get("artifact_status", "ALL")).upper()
            artifact_paths = ("s.html_path", "s.dom_path", "s.text_path",
                              "s.screenshot_path", "s.metadata_path")
            has_artifact_path = "(" + " OR ".join(f"COALESCE({path},'')<>''" for path in artifact_paths) + ")"
            if artifact_status == "AVAILABLE":
                where += " AND " + has_artifact_path
            elif artifact_status == "MISSING":
                where += " AND NOT " + has_artifact_path
            elif artifact_status not in ("", "ALL"):
                raise ValueError("Invalid artifact status")
            for key, alias, stage in (("quality_label", "a_label", "A"),
                                      ("vietnam_label", "b_label", "B"),
                                      ("phishing_label", "c_label", "C")):
                value = str(q.get(key, "ALL")).upper()
                if value not in ("", "ALL"):
                    if value not in LABELS[stage]:
                        raise ValueError("Invalid label filter")
                    where += f" AND {alias}.label=?"
                    params.append(value)
            if q.get("ml_training_view") == "1":
                where += " AND a_label.label='QUALITY' AND b_label.label='VN_RELEVANT' " \
                         "AND c_label.label IN ('PHISHING','SAFE')"
                stage_d_status = str(q.get("stage_d_status", "INCLUDE")).strip().upper()
                if stage_d_status not in ("", "ALL", *LABELS["D"], "NO_ROW"):
                    raise ValueError("Invalid Stage D status")
                if stage_d_status == "NO_ROW":
                    where += " AND d_label.label IS NULL"
                elif stage_d_status not in ("", "ALL"):
                    where += " AND d_label.label=?"
                    params.append(stage_d_status)
            decision = str(q.get("ml_decision", "ALL")).upper()
            if decision not in ("", "ALL"):
                if decision not in LABELS["D"]:
                    raise ValueError("Invalid ML decision")
                # Stage D only applies to PHISHING and SAFE Samples. PENDING
                # must not match every unlabeled or otherwise ineligible Sample.
                where += " AND a_label.label='QUALITY' AND b_label.label='VN_RELEVANT' " \
                         "AND c_label.label IN ('PHISHING','SAFE')"
                where += " AND (d_label.label='PENDING' OR d_label.label IS NULL)" if decision == "PENDING" else " AND d_label.label=?"
                if decision != "PENDING":
                    params.append(decision)
            conflict_filter = str(q.get("conflict", "ALL")).upper()
            if conflict_filter not in ("", "ALL", "YES", "NO"):
                raise ValueError("Invalid conflict filter")
            conflict_sql = """EXISTS (SELECT 1 FROM sample_labels other
                JOIN samples other_sample ON other_sample.id=other.sample_id
                JOIN urls other_url ON other_url.id=other_sample.url_id
                WHERE other_url.normalized_url=u.normalized_url AND other.stage IN ('A','B','C')
                GROUP BY other_url.normalized_url,other.stage HAVING count(DISTINCT other.label)>1)"""
            if conflict_filter == "YES":
                where += " AND " + conflict_sql
            elif conflict_filter == "NO":
                where += " AND NOT " + conflict_sql
            url = str(q.get("url", "")).strip()
            if url:
                if len(url) > 500:
                    raise ValueError("URL filter is too long")
                where += " AND (s.original_url LIKE ? OR u.normalized_url LIKE ?)"
                params.extend((f"%{url}%", f"%{url}%"))
            hostname = str(q.get("hostname", "")).strip()
            if hostname:
                if len(hostname) > 500:
                    raise ValueError("Hostname filter is too long")
                where += " AND u.hostname LIKE ?"
                params.append(f"%{hostname}%")
            text_sample_id = str(q.get("sample_id", "")).strip()
            if text_sample_id:
                if len(text_sample_id) > 200:
                    raise ValueError("Sample ID filter is too long")
                where += " AND CAST(s.id AS TEXT) LIKE ?"
                params.append(f"%{text_sample_id}%")
        if sample_id is not None:
            where += " AND s.id=?"
            params.append(sample_id)
        sort_key = sort or str(q.get("sort", "collected_desc"))
        order = self._VIEW_SORTS.get(sort_key)
        if order is None and mode == "data_center":
            order = self._VIEW_SORTS["collected_desc"]
        if order is None:
            raise ValueError("Invalid sort order")
        with self.database._lock:
            total = self.database.connection.execute(
                "SELECT count(*)" + self._view_sample_from_clause() + " WHERE " + where, params
            ).fetchone()[0]
            rows = self.database.connection.execute(
                self._view_sample_select() + self._view_sample_from_clause() +
                " WHERE " + where + f" ORDER BY {order} LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
        return [dict(row) for row in rows], int(total)

    def view_data_center_stage_d_rows(self, q: dict, *, limit: int, offset: int,
                                      sort: str | None = None
                                      ) -> tuple[list[dict[str, Any]], int, dict[str, Any]]:
        """Read a filtered Stage D page and unfiltered eligible counts in one read lock."""
        where, params = self._view_base_filter(q)
        where += " AND " + self._stage_d_eligibility_sql()
        label_sql, label_params = self._review_label_filter_sql(
            "D", "d_label", q.get("label_filter", "ALL"),
        )
        filtered_where = where + label_sql
        filtered_params = [*params, *label_params]
        sort_key = sort or str(q.get("sort", "collected_desc"))
        order = self._VIEW_SORTS.get(sort_key, self._VIEW_SORTS["collected_desc"])
        counts = {label: 0 for label in (*LABELS["D"], "UNLABELED")}
        with self.database._lock:
            filtered_population = self.database.connection.execute(
                "SELECT count(*)" + self._view_sample_from_clause() +
                " WHERE " + filtered_where, filtered_params,
            ).fetchone()[0]
            rows = self.database.connection.execute(
                self._view_sample_select() + self._view_sample_from_clause() +
                " WHERE " + filtered_where + f" ORDER BY {order} LIMIT ? OFFSET ?",
                (*filtered_params, limit, offset),
            ).fetchall()
            grouped = self.database.connection.execute(
                "SELECT d_label.label,count(*) n" + self._view_sample_from_clause() +
                " WHERE " + where + " GROUP BY d_label.label", params,
            ).fetchall()
        for row in grouped:
            label = row["label"] or "UNLABELED"
            if label in counts:
                counts[label] = int(row["n"])
        population = sum(counts.values())
        return [dict(row) for row in rows], int(filtered_population), {
            "population": population,
            "counts": counts,
        }

    def view_stage_d_label_counts(self, collection_id: int | str) -> dict[str, Any]:
        """Count Stage D decisions for eligible Samples in one Collection."""
        q = {"run_id": str(collection_id)}
        where, params = self._view_base_filter(q)
        where += " AND " + self._stage_d_eligibility_sql()
        counts = {label: 0 for label in (*LABELS["D"], "UNLABELED")}
        with self.database._lock:
            grouped = self.database.connection.execute(
                "SELECT d_label.label,count(*) n" + self._view_sample_from_clause() +
                " WHERE " + where + " GROUP BY d_label.label", params,
            ).fetchall()
        for row in grouped:
            label = row["label"] or "UNLABELED"
            if label in counts:
                counts[label] = int(row["n"])
        return {"population": sum(counts.values()), "counts": counts}

    def view_collection_rows(self) -> tuple[list[dict[str, Any]], dict[int, dict[str, Any]]]:
        with self.database._lock:
            rows = self.database.connection.execute("""SELECT c.id,c.name,c.description,
                c.collection_type_id,t.name collection_type,c.started_at,c.finished_at,c.created_at,
                c.review_stage,
                (SELECT count(*) FROM samples s WHERE s.collection_id=c.id) captures,
                (SELECT count(*) FROM sample_errors e WHERE e.collection_id=c.id) errors
                FROM collections c JOIN collection_types t ON t.id=c.collection_type_id
                ORDER BY c.started_at DESC,c.id DESC""").fetchall()
        return [dict(row) for row in rows], {}

    def view_collection_page(self, *, page: int, page_size: int,
                             collection_source: str = "all", search: str = "",
                             review_picker: bool = False, history_only: bool = False,
                             recoverable_collection_ids=()
                             ) -> tuple[list[dict[str, Any]], int, int]:
        """Read one ordered Collection page and its matching total in SQL."""
        if page < 1 or page_size < 1 or page_size > 100:
            raise ValueError("Invalid Collection page")
        source = str(collection_source or "all").strip().lower()
        valid_sources = {"", "all", "urlscan", "blacklist", "vn_collection",
                         "f0", "trusted_safe", "unknown"}
        if source not in valid_sources:
            raise ValueError("Invalid Collection source")
        search = str(search or "").strip()
        if len(search) > 500:
            raise ValueError("Search term is too long")

        with self.database._lock:
            conditions = ["1=1"]
            params: list[Any] = []
            if history_only:
                recoverable_ids = sorted({value for value in recoverable_collection_ids
                                          if type(value) is int and value > 0})
                if recoverable_ids:
                    conditions.append("(c.finished_at IS NOT NULL OR c.id IN (" +
                                      ",".join("?" for _ in recoverable_ids) + "))")
                    params.extend(recoverable_ids)
                else:
                    conditions.append("c.finished_at IS NOT NULL")
            if source not in ("", "all"):
                types = self.database.connection.execute(
                    "SELECT id,name FROM collection_types"
                ).fetchall()
                type_ids = [int(row["id"]) for row in types
                            if self._source_code(row["name"]) == source]
                if type_ids:
                    conditions.append("c.collection_type_id IN (" +
                                      ",".join("?" for _ in type_ids) + ")")
                    params.extend(type_ids)
                else:
                    conditions.append("0")
            if search:
                conditions.append("(instr(lower(c.name),lower(?))>0 OR "
                                  "instr(CAST(c.id AS TEXT),?)>0)")
                params.extend((search, search))
            if review_picker:
                conditions.append("EXISTS (SELECT 1 FROM samples s "
                                  "WHERE s.collection_id=c.id)")
            where = " AND ".join(conditions)
            from_sql = (" FROM collections c JOIN collection_types t "
                        "ON t.id=c.collection_type_id WHERE " + where)
            total = int(self.database.connection.execute(
                "SELECT count(*)" + from_sql, params
            ).fetchone()[0])
            total_pages = max(1, (total + page_size - 1) // page_size)
            page = min(page, total_pages)
            offset = (page - 1) * page_size
            select = """SELECT c.id,c.name,c.description,c.collection_type_id,
                          t.name collection_type,c.started_at,c.finished_at,c.created_at,
                          c.review_stage,
                          (SELECT count(*) FROM samples s WHERE s.collection_id=c.id) captures,
                          (SELECT count(*) FROM sample_errors e WHERE e.collection_id=c.id) errors"""
            if history_only:
                select += """,
                          (SELECT count(DISTINCT u.normalized_url)
                             FROM samples s JOIN urls u ON u.id=s.url_id
                            WHERE s.collection_id=c.id) unique_normalized_url_count"""
            rows = self.database.connection.execute(
                select + from_sql + " ORDER BY c.started_at DESC,c.id DESC LIMIT ? OFFSET ?",
                [*params, page_size, offset],
            ).fetchall()
        return [dict(row) for row in rows], total, page

    def view_collection_history_detail(self, collection_id: int, *,
                                       recovery_available: bool = False) -> dict[str, Any] | None:
        """Return persisted History fields for an ended or resumable Collection."""
        with self.database._lock:
            row = self.database.connection.execute(
                """SELECT c.id,c.name,c.description,t.name collection_type,c.started_at,c.finished_at,
                          (SELECT count(*) FROM samples s WHERE s.collection_id=c.id) sample_count,
                          (SELECT count(*) FROM sample_errors e WHERE e.collection_id=c.id) error_count,
                          (SELECT count(DISTINCT u.normalized_url)
                             FROM samples s JOIN urls u ON u.id=s.url_id
                            WHERE s.collection_id=c.id) unique_normalized_url_count
                     FROM collections c JOIN collection_types t
                       ON t.id=c.collection_type_id
                    WHERE c.id=? AND (c.finished_at IS NOT NULL OR ?)""",
                (collection_id, int(bool(recovery_available))),
            ).fetchone()
        return dict(row) if row is not None else None

    def view_dashboard_research_counts(self) -> dict[str, int]:
        """Return collection, Sample, normalized URL, and error counts from core tables."""
        with self.database._lock:
            row = self.database.connection.execute("""SELECT
                (SELECT count(*) FROM collections) collection_total,
                (SELECT count(*) FROM collections c WHERE EXISTS (
                    SELECT 1 FROM samples s WHERE s.collection_id=c.id
                )) collections_with_samples,
                (SELECT count(*) FROM collections c WHERE NOT EXISTS (
                    SELECT 1 FROM samples s WHERE s.collection_id=c.id
                )) collections_without_samples,
                (SELECT count(*) FROM samples) sample_total,
                (SELECT count(DISTINCT u.normalized_url)
                   FROM samples s JOIN urls u ON u.id=s.url_id) unique_normalized_urls,
                (SELECT count(*) FROM sample_errors) sample_error_total""").fetchone()
        return dict(row)

    def view_collection_label_counts(self, collection_id: int) -> list[dict[str, Any]]:
        with self.database._lock:
            rows = self.database.connection.execute("""SELECT sl.stage,sl.label,count(*) count
                FROM sample_labels sl JOIN samples s ON s.id=sl.sample_id
                WHERE s.collection_id=? GROUP BY sl.stage,sl.label""", (collection_id,)).fetchall()
        return [dict(row) for row in rows]

    def view_data_center_errors(self, q: dict, *, limit: int, offset: int) -> dict[str, Any]:
        sql_from = " FROM sample_errors e JOIN collections c ON c.id=e.collection_id JOIN collection_types t ON t.id=c.collection_type_id"
        conditions = ["1=1"]
        params: list[Any] = []
        source = str(q.get("collection_source", q.get("source", "all"))).lower()
        if source not in ("", "all"):
            if source not in {"urlscan", "blacklist", "vn_collection", "f0", "trusted_safe", "unknown"}:
                raise ValueError("Invalid Collection source")
            ids = [row["id"] for row in self.collection_types()
                   if self._source_code(row["name"]) == source]
            if ids:
                conditions.append("c.collection_type_id IN (" + ",".join("?" for _ in ids) + ")")
                params.extend(ids)
            else:
                conditions.append("0")
        provider = str(q.get("provider", "all"))
        if provider and provider.lower() != "all":
            conditions.append("t.name=?")
            params.append(provider)
        requested = q.get("collection_id")
        if requested in (None, "", "all"):
            requested = q.get("run_id")
        if requested not in (None, "", "all"):
            if str(requested) == LEGACY_F0_RUN_ID:
                collection_id = self.find_collection_by_type("F0")
            elif str(requested).isdigit() and int(requested) > 0:
                collection_id = int(requested)
            else:
                raise ValueError("Invalid Collection ID")
            if collection_id is None:
                conditions.append("0")
            else:
                conditions.append("e.collection_id=?")
                params.append(collection_id)
        search = str(q.get("search", "")).strip()
        if len(search) > 500:
            raise ValueError("Search term is too long")
        if search:
            conditions.append("(e.original_url LIKE ? OR e.error_message LIKE ? OR CAST(e.collection_id AS TEXT) LIKE ? OR c.name LIKE ?)")
            term = f"%{search}%"
            params.extend((term, term, term, term))
        where = " AND ".join(conditions)
        with self.database._lock:
            total = self.database.connection.execute("SELECT count(*)" + sql_from + " WHERE " + where, params).fetchone()[0]
            rows = self.database.connection.execute("""SELECT e.id,e.collection_id,e.original_url,e.error_stage,
                e.error_code,e.error_message,e.http_status,e.created_at,c.name collection_name,t.name collection_type""" +
                sql_from + " WHERE " + where + " ORDER BY e.id DESC LIMIT ? OFFSET ?",
                (*params, limit, offset)).fetchall()
        return {"items": [dict(row) for row in rows], "total": int(total)}

    def view_label_counts(self, q: dict, stage: str) -> dict[str, Any]:
        where, params = self._view_base_filter(q)
        if stage == "B":
            where += " AND a_label.label='QUALITY'"
        elif stage == "C":
            where += " AND a_label.label='QUALITY' AND b_label.label='VN_RELEVANT'"
        alias = {"A": "a_label", "B": "b_label", "C": "c_label"}.get(stage)
        if alias is None:
            raise ValueError("Invalid review stage")
        with self.database._lock:
            rows = self.database.connection.execute(
                f"SELECT {alias}.label,count(*) n" + self._view_sample_from_clause() +
                " WHERE " + where + f" GROUP BY {alias}.label", params).fetchall()
            population = self.database.connection.execute(
                "SELECT count(*)" + self._view_sample_from_clause() + " WHERE " + where,
                params).fetchone()[0]
        return {"rows": [dict(row) for row in rows], "population": population}

    def view_labeled_aggregate_counts(self) -> dict[str, int]:
        with self.database._lock:
            distinct = self.database.connection.execute(
                "SELECT count(DISTINCT u.normalized_url) FROM samples s JOIN urls u ON u.id=s.url_id"
            ).fetchone()[0]
            conflict = self.database.connection.execute("""SELECT count(*) FROM (
                SELECT u.normalized_url FROM samples s JOIN urls u ON u.id=s.url_id
                LEFT JOIN sample_labels sl ON sl.sample_id=s.id GROUP BY u.normalized_url
                HAVING count(DISTINCT CASE WHEN sl.stage='A' THEN sl.label END)>1
                    OR count(DISTINCT CASE WHEN sl.stage='B' THEN sl.label END)>1
                    OR count(DISTINCT CASE WHEN sl.stage='C' THEN sl.label END)>1)""").fetchone()[0]
        return {"distinct_urls": distinct, "conflicts": conflict}

    def view_ml_review_counts(self) -> dict[str, Any]:
        with self.database._lock:
            rows = self.database.connection.execute("""SELECT COALESCE(d.label,'PENDING') decision,
                count(*) n,sum(c.label='PHISHING') phishing,sum(c.label='SAFE') safe
                FROM samples s
                JOIN sample_labels a ON a.sample_id=s.id AND a.stage='A' AND a.label='QUALITY'
                JOIN sample_labels b ON b.sample_id=s.id AND b.stage='B' AND b.label='VN_RELEVANT'
                JOIN sample_labels c ON c.sample_id=s.id AND c.stage='C'
                    AND c.label IN ('PHISHING','SAFE')
                LEFT JOIN sample_labels d ON d.sample_id=s.id AND d.stage='D'
                GROUP BY COALESCE(d.label,'PENDING')""").fetchall()
            total = self.database.connection.execute("""SELECT count(*) FROM samples s
                JOIN sample_labels a ON a.sample_id=s.id AND a.stage='A' AND a.label='QUALITY'
                JOIN sample_labels b ON b.sample_id=s.id AND b.stage='B' AND b.label='VN_RELEVANT'
                JOIN sample_labels c ON c.sample_id=s.id AND c.stage='C'
                    AND c.label IN ('PHISHING','SAFE')""").fetchone()[0]
        return {"rows": [dict(row) for row in rows], "total": total}

    def view_ml_training_counts(self) -> list[dict[str, Any]]:
        with self.database._lock:
            rows = self.database.connection.execute("""SELECT c.label,count(*) n FROM sample_labels d
                JOIN sample_labels c ON c.sample_id=d.sample_id AND c.stage='C'
                JOIN sample_labels a ON a.sample_id=d.sample_id AND a.stage='A' AND a.label='QUALITY'
                JOIN sample_labels b ON b.sample_id=d.sample_id AND b.stage='B' AND b.label='VN_RELEVANT'
                WHERE d.stage='D' AND d.label='INCLUDE' AND c.label IN ('PHISHING','SAFE')
                GROUP BY c.label""").fetchall()
        return [dict(row) for row in rows]

    def view_labeled_related(self, normalized_urls: list[str]) -> dict[str, list[dict[str, Any]]]:
        if not normalized_urls:
            return {"duplicates": [], "provenance": [], "conflicts": []}
        placeholders = ",".join("?" for _ in normalized_urls)
        with self.database._lock:
            duplicates = self.database.connection.execute(f"""SELECT u.normalized_url,count(*) sample_count
                FROM samples s JOIN urls u ON u.id=s.url_id
                WHERE u.normalized_url IN ({placeholders}) GROUP BY u.normalized_url""", normalized_urls).fetchall()
            provenance = self.database.connection.execute(f"""SELECT u.normalized_url,c.id,c.name,
                t.name collection_type,c.started_at FROM samples s
                JOIN urls u ON u.id=s.url_id JOIN collections c ON c.id=s.collection_id
                JOIN collection_types t ON t.id=c.collection_type_id
                WHERE u.normalized_url IN ({placeholders})
                GROUP BY u.normalized_url,c.id,c.name,t.name,c.started_at ORDER BY c.started_at,c.id""", normalized_urls).fetchall()
            conflicts = self.database.connection.execute(f"""SELECT u.normalized_url,sl.stage
                FROM samples s JOIN urls u ON u.id=s.url_id
                JOIN sample_labels sl ON sl.sample_id=s.id
                WHERE u.normalized_url IN ({placeholders}) AND sl.stage IN ('A','B','C')
                GROUP BY u.normalized_url,sl.stage HAVING count(DISTINCT sl.label)>1""", normalized_urls).fetchall()
        return {"duplicates": [dict(row) for row in duplicates],
                "provenance": [dict(row) for row in provenance],
                "conflicts": [dict(row) for row in conflicts]}

    def view_labeled_related_samples(self, normalized_url: str) -> dict[str, Any]:
        with self.database._lock:
            rows = self.database.connection.execute(
                self._view_sample_select() + self._view_sample_from_clause() +
                " WHERE u.normalized_url=? ORDER BY s.id", (normalized_url,)).fetchall()
            conflicts = self.database.connection.execute("""SELECT sl.stage
                FROM samples s JOIN urls u ON u.id=s.url_id
                JOIN sample_labels sl ON sl.sample_id=s.id
                WHERE u.normalized_url=? AND sl.stage IN ('A','B','C')
                GROUP BY sl.stage HAVING count(DISTINCT sl.label)>1""", (normalized_url,)).fetchall()
        return {"rows": [dict(row) for row in rows], "conflicts": [dict(row) for row in conflicts]}

    def view_review_candidate_count(self, collection_id: int, stage: str) -> int:
        where, params = self._view_base_filter({"run_id": str(collection_id)}, include_search=False)
        if stage == "B":
            where += " AND a_label.label='QUALITY'"
        with self.database._lock:
            return int(self.database.connection.execute(
                "SELECT count(*)" + self._view_sample_from_clause() + " WHERE " + where,
                params).fetchone()[0])

    def find_collection_by_type_and_name(self, collection_type: str, name: str) -> int | None:
        with self.database._lock:
            row = self.database.connection.execute("""SELECT c.id FROM collections c
                JOIN collection_types t ON t.id=c.collection_type_id
                WHERE t.name=? AND c.name=? ORDER BY c.id LIMIT 1""", (collection_type, name)).fetchone()
        return int(row[0]) if row else None

    def find_collection_by_type(self, collection_type: str) -> int | None:
        """Find the fixed Collection for a type without depending on its display name."""
        with self.database._lock:
            row = self.database.connection.execute("""SELECT c.id FROM collections c
                JOIN collection_types t ON t.id=c.collection_type_id
                WHERE t.name=? ORDER BY c.id LIMIT 1""", (collection_type,)).fetchone()
        return int(row[0]) if row else None

    def collection_exists_by_type(self, collection_type: str) -> bool:
        with self.database._lock:
            row = self.database.connection.execute("""SELECT 1 FROM collections c
                JOIN collection_types t ON t.id=c.collection_type_id
                WHERE t.name=? LIMIT 1""", (collection_type,)).fetchone()
        return row is not None

    def sample_id_for_collection_original(self, collection_id: int, original_url: str) -> int | None:
        with self.database._lock:
            row = self.database.connection.execute(
                "SELECT id FROM samples WHERE collection_id=? AND original_url=?",
                (collection_id, original_url)).fetchone()
        return int(row[0]) if row else None

    def sample_error_exists(self, collection_id: int, original_url: str,
                            error_stage: str, error_code: str) -> bool:
        with self.database._lock:
            row = self.database.connection.execute("""SELECT 1 FROM sample_errors
                WHERE collection_id=? AND original_url=? AND error_stage=? AND error_code=? LIMIT 1""",
                (collection_id, original_url, error_stage, error_code)).fetchone()
        return row is not None

    @staticmethod
    def _label_filter(stage: str | None, label: str | None) -> tuple[str, tuple[Any, ...]]:
        if not stage and not label:
            return "", ()
        if stage not in LABELS:
            raise ValueError("Invalid review stage")
        if label is None:
            return (
                " AND EXISTS (SELECT 1 FROM sample_labels sl "
                "WHERE sl.sample_id=s.id AND sl.stage=?)",
                (stage,),
            )
        if label not in LABELS[stage]:
            raise ValueError("Invalid label for review stage")
        return (
            " AND EXISTS (SELECT 1 FROM sample_labels sl "
            "WHERE sl.sample_id=s.id AND sl.stage=? AND sl.label=?)",
            (stage, label),
        )

    def samples(self, collection_id: int, *, limit: int = 100, offset: int = 0,
                stage: str | None = None, label: str | None = None,
                search: str | None = None) -> dict[str, Any]:
        if not 1 <= limit <= 1000 or offset < 0:
            raise ValueError("Invalid Sample page")
        stage_sql, stage_params = self._label_filter(stage, label)
        search_sql = ""
        params: list[Any] = [collection_id, *stage_params]
        if search:
            search_sql = " AND (s.original_url LIKE ? OR u.normalized_url LIKE ? OR u.hostname LIKE ?)"
            term = f"%{search}%"
            params.extend((term, term, term))
        query = """SELECT s.id sample_id,s.collection_id,s.url_id,s.original_url,
                          u.normalized_url,u.hostname,u.registered_domain,
                          s.html_path,s.dom_path,s.text_path,s.screenshot_path,
                          s.metadata_path,s.collected_at
                     FROM samples s JOIN urls u ON u.id=s.url_id
                    WHERE s.collection_id=?""" + stage_sql + search_sql
        with self.database._lock:
            rows = self.database.connection.execute(
                query + " ORDER BY s.id LIMIT ? OFFSET ?", (*params, limit, offset)
            ).fetchall()
            total = self.database.connection.execute(
                "SELECT count(*) FROM samples s JOIN urls u ON u.id=s.url_id "
                "WHERE s.collection_id=?" + stage_sql + search_sql, params
            ).fetchone()[0]
            items = [dict(row) for row in rows]
            labels_by_sample: dict[int, dict[str, dict[str, Any]]] = {
                item["sample_id"]: {} for item in items
            }
            if labels_by_sample:
                sample_ids = list(labels_by_sample)
                for start in range(0, len(sample_ids), 500):
                    page_ids = sample_ids[start:start + 500]
                    placeholders = ",".join("?" for _ in page_ids)
                    labels = self.database.connection.execute(
                        "SELECT sample_id,stage,label,comment,updated_at FROM sample_labels "
                        f"WHERE sample_id IN ({placeholders}) ORDER BY sample_id,stage",
                        page_ids,
                    ).fetchall()
                    for label_row in labels:
                        labels_by_sample[label_row["sample_id"]][label_row["stage"]] = {
                            "sample_id": label_row["sample_id"],
                            "stage": label_row["stage"],
                            "label": label_row["label"],
                            "comment": label_row["comment"],
                            "updated_at": label_row["updated_at"],
                        }
            for item in items:
                item["labels"] = labels_by_sample[item["sample_id"]]
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    def sample(self, sample_id: int) -> dict[str, Any]:
        return self.database.sample(sample_id)

    def errors(self, collection_id: int, *, limit: int = 100,
               offset: int = 0) -> dict[str, Any]:
        return self.database.list_errors(collection_id, limit=limit, offset=offset)

    def set_label(self, sample_id: int, stage: str, label: str,
                  comment: str | None = None, *, expected_updated_at: str | None | object = _VERSION_UNSET
                  ) -> dict[str, Any]:
        stage = REVIEW_STAGE_MAP.get(stage, stage)
        if stage not in LABELS or label not in LABELS[stage]:
            raise ValueError("Invalid label or review stage")
        with self.database.transaction() as connection:
            sample = connection.execute(
                "SELECT collection_id FROM samples WHERE id=?", (sample_id,)
            ).fetchone()
            if sample is None:
                raise ValueError("Sample not found")
            current = connection.execute(
                "SELECT label,comment,updated_at FROM sample_labels "
                "WHERE sample_id=? AND stage=?", (sample_id, stage)
            ).fetchone()
            if expected_updated_at is not _VERSION_UNSET:
                actual = current["updated_at"] if current else None
                if actual != expected_updated_at:
                    raise LabelConflict({"label": current["label"], "comment": current["comment"],
                                         "updated_at": actual} if current else None)
            return self._set_label_in_transaction(
                connection, sample_id, stage, label, comment=comment,
                current=current, collection_id=int(sample["collection_id"]),
            )

    def _set_label_in_transaction(self, connection, sample_id: int, stage: str,
                                  label: str, comment: str | None = None, *,
                                  current=None, collection_id: int | None = None,
                                  preserve_comment: bool = False) -> dict[str, Any]:
        if current is None:
            current = connection.execute(
                "SELECT label,comment,updated_at FROM sample_labels "
                "WHERE sample_id=? AND stage=?", (sample_id, stage)
            ).fetchone()
        if preserve_comment:
            comment = current["comment"] if current else None
        stamp = next_utc_after(current["updated_at"] if current else None)
        connection.execute(
            """INSERT INTO sample_labels(sample_id,stage,label,comment,updated_at)
               VALUES(?,?,?,?,?) ON CONFLICT(sample_id,stage) DO UPDATE SET
                 label=excluded.label,comment=excluded.comment,updated_at=excluded.updated_at""",
            (sample_id, stage, label, comment, stamp),
        )
        row = connection.execute(
            "SELECT sample_id,stage,label,comment,updated_at FROM sample_labels "
            "WHERE sample_id=? AND stage=?", (sample_id, stage)
        ).fetchone()
        if stage in ("A", "B", "C"):
            if collection_id is None:
                sample = connection.execute(
                    "SELECT collection_id FROM samples WHERE id=?", (sample_id,)
                ).fetchone()
                collection_id = int(sample["collection_id"])
            self.database._revalidate_review_stage(connection, collection_id)
        return dict(row)

    def clear_label(self, sample_id: int, stage: str, *,
                    expected_updated_at: str | None | object = _VERSION_UNSET) -> None:
        stage = REVIEW_STAGE_MAP.get(stage, stage)
        if stage not in LABELS:
            raise ValueError("Invalid review stage")
        with self.database.transaction() as connection:
            sample = connection.execute(
                "SELECT collection_id FROM samples WHERE id=?", (sample_id,)
            ).fetchone()
            if sample is None:
                raise ValueError("Sample not found")
            row = connection.execute(
                "SELECT label,comment,updated_at FROM sample_labels WHERE sample_id=? AND stage=?",
                (sample_id, stage),
            ).fetchone()
            if (expected_updated_at is not _VERSION_UNSET
                    and (row["updated_at"] if row else None) != expected_updated_at):
                raise LabelConflict(dict(row) if row else None)
            if row and row["comment"]:
                connection.execute(
                    "UPDATE sample_labels SET label=NULL,updated_at=? WHERE sample_id=? AND stage=?",
                    (next_utc_after(row["updated_at"]), sample_id, stage),
                )
            else:
                connection.execute("DELETE FROM sample_labels WHERE sample_id=? AND stage=?",
                                   (sample_id, stage))
            if stage in ("A", "B", "C"):
                self.database._revalidate_review_stage(connection, int(sample["collection_id"]))

    def set_note(self, sample_id: int, stage: str, comment: str | None, *,
                 expected_updated_at: str | None | object = _VERSION_UNSET) -> dict[str, Any]:
        stage = REVIEW_STAGE_MAP.get(stage, stage)
        if stage not in LABELS:
            raise ValueError("Invalid review stage")
        if comment is not None and (not isinstance(comment, str) or len(comment) > 10_000):
            raise ValueError("Review note must be at most 10000 characters")
        comment = comment if comment else None
        with self.database.transaction() as connection:
            current = connection.execute(
                "SELECT label,comment,updated_at FROM sample_labels WHERE sample_id=? AND stage=?",
                (sample_id, stage),
            ).fetchone()
            if expected_updated_at is not _VERSION_UNSET:
                actual = current["updated_at"] if current else None
                if actual != expected_updated_at:
                    raise LabelConflict({"label": current["label"],
                                         "comment": current["comment"],
                                         "updated_at": actual} if current else None)
            if current is None and comment is None:
                return {"sample_id": sample_id, "stage": stage, "label": None,
                        "comment": None, "updated_at": None}
            stamp = next_utc_after(current["updated_at"] if current else None)
            if current is None:
                connection.execute(
                    "INSERT INTO sample_labels(sample_id,stage,label,comment,updated_at) "
                    "VALUES(?,?,NULL,?,?)", (sample_id, stage, comment, stamp),
                )
            elif current["label"] is None and comment is None:
                connection.execute("DELETE FROM sample_labels WHERE sample_id=? AND stage=?",
                                   (sample_id, stage))
                return {"sample_id": sample_id, "stage": stage, "label": None,
                        "comment": None, "updated_at": None}
            else:
                connection.execute(
                    "UPDATE sample_labels SET comment=?,updated_at=? WHERE sample_id=? AND stage=?",
                    (comment, stamp, sample_id, stage),
                )
            row = connection.execute(
                "SELECT sample_id,stage,label,comment,updated_at FROM sample_labels "
                "WHERE sample_id=? AND stage=?", (sample_id, stage),
            ).fetchone()
            return dict(row)

    def label(self, sample_id: int, stage: str) -> dict[str, Any]:
        stage = REVIEW_STAGE_MAP.get(stage, stage)
        if stage not in LABELS:
            raise ValueError("Invalid review stage")
        with self.database._lock:
            row = self.database.connection.execute(
                "SELECT sample_id,stage,label,comment,updated_at FROM sample_labels "
                "WHERE sample_id=? AND stage=?", (sample_id, stage)
            ).fetchone()
        return dict(row) if row else {"sample_id": sample_id, "stage": stage,
                                      "label": None, "comment": None, "updated_at": None}

    def ml_include_rows(self, *, phishing_safe_only: bool = False) -> list[dict[str, Any]]:
        rows = self.database.stage_d_export_rows()
        if phishing_safe_only:
            rows = [row for row in rows if row["stage_c"] in ("PHISHING", "SAFE")]
        return rows

    def ml_include_page(self, *, limit: int = 100, offset: int = 0,
                        phishing_safe_only: bool = False) -> dict[str, Any]:
        """Return a bounded Stage D INCLUDE page without materializing all matches."""
        if not 1 <= limit <= 1000 or offset < 0:
            raise ValueError("Invalid ML dataset page")
        # Stage D has always reviewed only PHISHING/SAFE Samples. Keep the
        # optional argument for API compatibility; every INCLUDE page follows
        # the same eligibility rule as the labeled-data and export views.
        binary_filter = " AND c.label IN ('PHISHING','SAFE')"
        cte = """WITH include_d AS MATERIALIZED (
            SELECT sample_id,label,updated_at FROM sample_labels
             WHERE stage='D' AND label='INCLUDE'
        ) """
        from_sql = """ FROM include_d d
            JOIN samples s ON s.id=d.sample_id
            JOIN urls u ON u.id=s.url_id
            JOIN sample_labels a ON a.sample_id=s.id AND a.stage='A' AND a.label='QUALITY'
            JOIN sample_labels b ON b.sample_id=s.id AND b.stage='B' AND b.label='VN_RELEVANT'
            JOIN sample_labels c ON c.sample_id=s.id AND c.stage='C'
            WHERE 1=1""" + binary_filter
        select = """SELECT s.id sample_id,s.collection_id,s.url_id,s.original_url,
                          u.normalized_url,u.hostname,u.registered_domain,
                          a.label stage_a,a.updated_at stage_a_updated_at,
                          b.label stage_b,b.updated_at stage_b_updated_at,
                          c.label stage_c,c.updated_at stage_c_updated_at,
                          d.label stage_d,d.updated_at stage_d_updated_at,
                          s.html_path,s.dom_path,s.text_path,s.screenshot_path,s.metadata_path,
                          s.collected_at"""
        with self.database._lock:
            rows = self.database.connection.execute(
                cte + select + from_sql + " ORDER BY s.id LIMIT ? OFFSET ?", (limit, offset)
            ).fetchall()
            total = self.database.connection.execute(
                cte + "SELECT count(*)" + from_sql
            ).fetchone()[0]
        return {"items": [dict(row) for row in rows], "total": total,
                "limit": limit, "offset": offset}


class LabelConflict(RuntimeError):
    """Optimistic concurrency conflict for a Sample stage label."""

    def __init__(self, current):
        super().__init__("The Sample label changed since it was loaded")
        self.current = current


class ReviewStageLocked(RuntimeError):
    """The selected Collection has already confirmed the requested stage."""
