"""Read views for the restored ViPhish UI, backed only by the six core tables.

Collection IDs are exposed as the former run identifier, and Sample IDs are
used anywhere the old UI expected URL or capture IDs. No legacy tables or
operational state are read here.
"""

from __future__ import annotations

import json
import hashlib
from pathlib import Path
import re
import threading
import time
from typing import Any

from backend.core.collection_statistics import (
    decode_collection_description, has_current_statistics_shape, legacy_description,
)


STAGE_LABELS = {
    "A": ("QUALITY", "NO_QUALITY"),
    "B": ("VN_RELEVANT", "NOT_VN_RELEVANT", "UNDETERMINED"),
    "C": ("PHISHING", "SAFE", "GAMBLING", "OTHER", "UNLABELED"),
    "D": ("INCLUDE", "EXCLUDE", "PENDING"),
}
REVIEW_STAGES = {"0": "A", "1": "B", "2": "C", "QUALITY": "A",
                 "VIETNAM": "B", "PHISHING": "C", "ML": "D"}
SAMPLE_GRID_PAGE_SIZE = 30

class ResearchCoreViews:
    """Research, data-center, labeled-data and ML views."""

    def __init__(self, repository, task_service=None):
        self.repository = repository
        self.database = repository.database
        self.task_service = task_service
        self._review_lock = threading.RLock()
        self._automatic_review_runs: dict[tuple[str, int], dict] = {}
    @staticmethod
    def source_code(collection_type: str) -> str:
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

    @staticmethod
    def source_label(code: str, collection_type: str) -> str:
        return {
            "urlscan": "URLScan", "blacklist": "Blacklist",
            "vn_collection": "VN Collection", "f0": "F0 · Tín Nhiệm Mạng",
            "trusted_safe": "TRUSTED SAFE COLLECTION", "unknown": collection_type or "Khác/không xác định",
        }[code]

    @staticmethod
    def _page(q: dict, default_size: int = 25, max_size: int = 100) -> tuple[int, int, int]:
        page = int(q.get("page", 1))
        size = int(q.get("page_size", default_size))
        if page < 1 or size < 1:
            raise ValueError("Invalid page")
        size = min(max_size, size)
        return page, size, (page - 1) * size

    @staticmethod
    def _last_valid_page(page: int, total: int, size: int) -> int:
        last_page = max(1, (total + size - 1) // size)
        return min(page, last_page)

    def _types(self) -> list[dict]:
        return self.repository.collection_types()

    def _metadata(self, sample_id: int) -> dict:
        try:
            path = self.database.artifact(sample_id, "metadata")
            if path.stat().st_size > 256 * 1024:
                return {}
            value = json.loads(path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (ValueError, OSError, json.JSONDecodeError):
            return {}

    def _artifact_exists(self, sample_id: int, kind: str) -> bool:
        try:
            return self.database.artifact(sample_id, kind).is_file()
        except (ValueError, OSError):
            return False

    def _public_sample(self, raw: dict | Any, *, include_metadata: bool = True,
                       check_artifacts: bool = True) -> dict:
        row = dict(raw)
        sample_id = int(row["sample_id"])
        code = self.source_code(row.get("collection_type", ""))
        metadata = self._metadata(sample_id) if include_metadata else {}
        labels = {
            "A": {"label": row.get("quality_label"), "comment": row.get("quality_note"),
                  "updated_at": row.get("quality_updated_at")},
            "B": {"label": row.get("vietnam_label"), "comment": row.get("vietnam_note"),
                  "updated_at": row.get("vietnam_updated_at")},
            "C": {"label": row.get("phishing_label"), "comment": row.get("phishing_note"),
                  "updated_at": row.get("phishing_updated_at")},
            "D": {"label": row.get("ml_decision"), "comment": row.get("ml_note"),
                  "updated_at": row.get("ml_updated_at")},
        }
        ml_eligible = (row.get("quality_label") == "QUALITY"
                       and row.get("vietnam_label") == "VN_RELEVANT"
                       and row.get("phishing_label") in {"PHISHING", "SAFE"})
        label_versions = {
            "QUALITY": row.get("quality_updated_at"),
            "VIETNAM": row.get("vietnam_updated_at"),
            "PHISHING": row.get("phishing_updated_at"),
        }
        has_screenshot = bool(row.get("screenshot_path")) and (
            self._artifact_exists(sample_id, "screenshot") if check_artifacts else True
        )
        source_label = self.source_label(code, row.get("collection_type", ""))
        stage_note = row.get("phishing_note") or row.get("vietnam_note") or row.get("quality_note") or ""
        result = {
            **row,
            "id": sample_id,
            "sample_id": sample_id,
            "url_id": sample_id,
            "source_sample_id": None,
            "run_id": str(row["collection_id"]),
            "collection_run": str(row["collection_id"]),
            "review_run_id": str(row["collection_id"]),
            "collection_source": code,
            "collection_source_label": source_label,
            "collection_providers": [row.get("collection_type", "")],
            "capture_id": sample_id,
            "capture_status": metadata.get("capture_status", "SUCCESS"),
            "captured_at": row.get("collected_at"),
            "final_url": metadata.get("final_url"),
            "live_status": None,
            "http_status": None,
            "content_quality_label": row.get("quality_label"),
            "vietnam_relevance_label": row.get("vietnam_label"),
            "has_screenshot": has_screenshot,
            "metadata": metadata,
            "labels": labels,
            "label_versions": label_versions,
            "ml_review": ({
                "decision": row.get("ml_decision") or "PENDING",
                "note": row.get("ml_note") or "",
                "version": row.get("ml_updated_at") or "",
                "evidence_fingerprint": self.ml_review_fingerprint(row),
            } if ml_eligible else None),
            "review_note": stage_note,
            "review_note_conflict": [],
            "provenance": [{"run_id": str(row["collection_id"]),
                            "collection_id": str(row["collection_id"]),
                            "collection_source": code,
                            "collection_source_label": source_label,
                            "collection_type": row.get("collection_type", "")}],
            "additional_provenance_count": 0,
        }
        return result

    def _view_samples(self, q: dict, *, mode: str, limit: int, offset: int,
                      sample_id: int | None = None, include_search: bool = True,
                      sort: str | None = None, include_metadata: bool = True,
                      check_artifacts: bool = True) -> tuple[list[dict], int]:
        rows, total = self.repository.view_sample_rows(
            q, mode=mode, limit=limit, offset=offset, sample_id=sample_id,
            include_search=include_search, sort=sort,
        )
        return [self._public_sample(row, include_metadata=include_metadata,
                                    check_artifacts=check_artifacts) for row in rows], total

    def _collection_rows(self, rows=None) -> list[dict]:
        if rows is None:
            rows, _ = self.repository.view_collection_rows()
        result = []
        for raw in rows:
            row = dict(raw)
            row["description"] = legacy_description(row.get("description"))
            code = self.source_code(row["collection_type"])
            row.update({
                "run_id": str(row["id"]), "collection_run": str(row["id"]),
                "pipeline_id": str(row["id"]), "source": code,
                "collection_source": code,
                "collection_source_label": self.source_label(code, row["collection_type"]),
                "collection_providers": [row["collection_type"]],
                "collection_name": row["name"], "samples": row["captures"],
                "capture_cycles": [str(row["id"])] if row["captures"] else [],
                "live_check_cycles": [],
                "status": "COMPLETED" if row["finished_at"] else "RUNNING",
                "imported_at": row["created_at"],
            })
            stage = int(row["review_stage"])
            row.update({
                "quality_completed": stage >= 1,
                "vn_completed": stage >= 2,
                "phishing_completed": stage >= 3,
            })
            result.append(row)
        return result

    def _history_rows(self, rows) -> list[dict]:
        """Expose only Collection History values backed by the core database."""
        result = []
        for raw in rows:
            row = dict(raw)
            statistics, _legacy, valid = decode_collection_description(row.get("description"))
            try:
                stored = json.loads(row["description"]) if isinstance(row.get("description"), str) else None
            except (TypeError, ValueError):
                stored = None
            current_shape = valid and has_current_statistics_shape(stored)
            if not current_shape:
                capture = self.database.collection_capture_statistics(int(row["id"]))
                capture_start = capture.pop("capture_start")
                capture_end = capture.pop("capture_end")
                capture_target = statistics["capture"].get("capture_target")
                statistics["capture"] = capture
                statistics["capture"]["capture_target"] = capture_target
                # Older v1 writers used task transition times; no source scan
                # timestamp can be recovered safely from those values.
                statistics["timestamps"].update({
                    "source_scan_start": None, "source_scan_end": None,
                    "capture_start": capture_start, "capture_end": capture_end,
                })
            recovery_available = False
            if row.get("finished_at") is None and self.task_service is not None:
                try:
                    recovery_available = self.task_service.recovery_available_for_collection(
                        int(row["id"])
                    )
                except (AttributeError, TypeError, ValueError):
                    recovery_available = False
            result.append({
                "id": int(row["id"]),
                "collection_id": int(row["id"]),
                "name": row["name"],
                "collection_type": row["collection_type"],
                "source": self.source_code(row["collection_type"]),
                # The current schema has no persisted Collection status column.
                "status": None,
                "recovery_available": recovery_available,
                "started_at": row["started_at"],
                "finished_at": row["finished_at"],
                "sample_count": int(row.get("captures", row.get("sample_count", 0))),
                "error_count": int(row.get("errors", row.get("error_count", 0))),
                "unique_normalized_url_count": int(row["unique_normalized_url_count"]),
                "statistics": statistics,
            })
        return result

    @staticmethod
    def ml_review_fingerprint(row: dict) -> str:
        evidence = "\0".join(str(row.get(key) or "") for key in (
            "sample_id", "original_url", "quality_updated_at", "vietnam_updated_at",
            "phishing_updated_at", "html_path", "dom_path", "text_path",
            "screenshot_path", "metadata_path",
        ))
        return hashlib.sha256(evidence.encode("utf-8")).hexdigest()

    def dashboard_summary(self) -> dict:
        """Build one consistent research snapshot using the review count queries."""
        connection = self.database.connection
        with self.database._lock:
            connection.execute("BEGIN")
            try:
                collection = self.repository.view_dashboard_research_counts()
                stage_a = self.review_label_counts("all", "A")
                stage_b = self.review_label_counts("all", "B")
                stage_c = self.review_label_counts("all", "C")
                stage_d = self.repository.view_stage_d_label_counts("all")
                connection.execute("COMMIT")
            except BaseException:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise

        return {
            "collection": {
                "total": collection["collection_total"],
                "with_samples": collection["collections_with_samples"],
                "without_samples": collection["collections_without_samples"],
                "status_available": False,
            },
            "sample": {
                "total": collection["sample_total"],
                "unique_normalized_urls": collection["unique_normalized_urls"],
            },
            "sample_error": {"total": collection["sample_error_total"]},
            "stages": {
                "A": {"eligible": stage_a["population"], "counts": {
                    "QUALITY": stage_a["counts"]["QUALITY"],
                    "NO_QUALITY": stage_a["counts"]["NO_QUALITY"],
                    "unassigned": stage_a["unassigned"],
                }},
                "B": {"eligible": stage_b["population"], "counts": {
                    "VN_RELEVANT": stage_b["counts"]["VN_RELEVANT"],
                    "NOT_VN_RELEVANT": stage_b["counts"]["NOT_VN_RELEVANT"],
                    "UNDETERMINED": stage_b["counts"]["UNDETERMINED"],
                    "unassigned": stage_b["unassigned"],
                }},
                "C": {"eligible": stage_c["population"], "counts": {
                    "PHISHING": stage_c["counts"]["PHISHING"],
                    "SAFE": stage_c["counts"]["SAFE"],
                    "GAMBLING": stage_c["counts"]["GAMBLING"],
                    "OTHER": stage_c["counts"]["OTHER"],
                    "UNLABELED": stage_c["explicit_unlabeled"],
                    "unassigned": stage_c["unassigned"],
                }},
                "D": {"eligible": stage_d["population"], "counts": {
                    "INCLUDE": stage_d["counts"]["INCLUDE"],
                    "EXCLUDE": stage_d["counts"]["EXCLUDE"],
                    "PENDING": stage_d["counts"]["PENDING"],
                    "unassigned": stage_d["counts"]["UNLABELED"],
                }},
            },
        }

    def sample_detail(self, run_id: str, sample_id: str) -> dict:
        q = {"run_id": run_id, "sample_id": sample_id, "page": 1, "page_size": 1}
        if not str(sample_id).isdigit():
            raise ValueError("Invalid Sample ID")
        items, _ = self._view_samples(q, mode="raw", limit=1, offset=0,
                                      sample_id=int(sample_id), include_search=False,
                                      sort="sample_desc")
        if not items:
            raise ValueError("Sample not found in Collection")
        return self._detail(items[0])

    def _detail(self, item: dict) -> dict:
        sample_id = item["sample_id"]
        capture = {"capture_id": sample_id, "capture_status": item.get("capture_status"),
                   "captured_at": item.get("collected_at"), "final_url": item.get("final_url"),
                   "html_path": item.get("html_path"), "dom_path": item.get("dom_path"),
                   "text_path": item.get("text_path"), "screenshot_path": item.get("screenshot_path"),
                   "metadata_path": item.get("metadata_path"), "metadata": item.get("metadata", {})}
        item["capture"] = capture
        item["records"] = [dict(item)]
        item["representative"] = dict(item)
        item["conflict"] = False
        item["conflict_stages"] = []
        item["stage_completions"] = {"QUALITY": item.get("quality_label") is not None,
                                      "VIETNAM": item.get("vietnam_label") is not None,
                                      "PHISHING": item.get("phishing_label") is not None}
        return item

    def data_center_runs(self, q: dict) -> dict:
        history_only = q.get("summary") == "1"
        recoverable_ids = ()
        if history_only and self.task_service is not None:
            try:
                recoverable_ids = self.task_service.recoverable_collection_ids()
            except (AttributeError, TypeError, ValueError):
                recoverable_ids = ()
        if history_only:
            requested_size = int(q.get("page_size", 5))
            if requested_size < 1:
                raise ValueError("Invalid page")
            page, size, _ = self._page({"page": q.get("page", 1), "page_size": 5}, 5, 5)
        else:
            page, size, _ = self._page(q, 25, 100)
        rows, total, page = self.repository.view_collection_page(
            page=page,
            page_size=size,
            collection_source=q.get("collection_source", "all"),
            search=q.get("search", ""),
            review_picker=q.get("review_picker") == "1",
            history_only=history_only,
            recoverable_collection_ids=recoverable_ids,
        )
        total_pages = max(1, (total + size - 1) // size)
        items = self._history_rows(rows) if history_only else self._collection_rows(rows)
        return {"items": items, "total": total,
                "total_items": total, "page": page, "page_size": size,
                "total_pages": total_pages}

    def data_center_run(self, run_id: str) -> dict:
        if not str(run_id).isdigit():
            raise ValueError("Invalid Collection ID")
        collection_id = int(run_id)
        recovery_available = False
        if self.task_service is not None:
            try:
                recovery_available = self.task_service.recovery_available_for_collection(collection_id)
            except (AttributeError, TypeError, ValueError):
                recovery_available = False
        row = self.repository.view_collection_history_detail(
            collection_id, recovery_available=recovery_available
        )
        if row is None:
            raise ValueError("Collection not found")
        return self._history_rows([row])[0]

    def data_center_samples(self, q: dict) -> dict:
        page, size, offset = self._page(q, 20, 100)
        kind = str(q.get("kind", "captures"))
        if kind == "errors":
            result = self.repository.view_data_center_errors(q, limit=size, offset=offset)
            items=[]
            for raw in result["items"]:
                item=dict(raw);item.update(id=item["id"],run_id=str(item["collection_id"]),sample_id=None,
                    url_id=None,capture_id=None,collection_source=self.source_code(item["collection_type"]),has_screenshot=False)
                items.append(item)
            return {"items":items,"total":result["total"],"page":page,"page_size":size,
                    "label_counts":{"population":0,"counts":{}}}
        if kind not in ("captures", "samples"):
            raise ValueError("Invalid data-center view")
        stage_text = str(q.get("review_stage", ""))
        stage = REVIEW_STAGES.get(stage_text, "")
        if stage == "D":
            all_collections = str(q.get("scope", "")).strip().lower() == "all"
            requested_collection = q.get("run_id") or q.get("collection_id")
            if all_collections:
                repository_filter = {"label_filter": q.get("label_filter", "ALL")}
            else:
                if requested_collection in (None, ""):
                    raise ValueError("Collection ID is required for Stage D statistics")
                if not str(requested_collection).isdigit() or int(requested_collection) < 1:
                    raise ValueError("Invalid Collection ID")
                repository_filter = {
                    "collection_id": int(requested_collection),
                    "label_filter": q.get("label_filter", "ALL"),
                }
            sort = "sample_asc" if all_collections else str(q.get("sort", "collected_desc"))
            rows, total, label_counts = self.repository.view_data_center_stage_d_rows(
                repository_filter, limit=size, offset=offset,
                sort=sort,
            )
            valid_page = self._last_valid_page(page, total, size)
            if valid_page != page:
                page = valid_page
                if total:
                    rows, total, label_counts = self.repository.view_data_center_stage_d_rows(
                        repository_filter, limit=size, offset=(page - 1) * size,
                        sort=sort,
                    )
            items = [self._public_sample(row) for row in rows]
        else:
            items,total=self._view_samples(q, mode="data_center", limit=size, offset=offset,
                                           sort=str(q.get("sort", "collected_desc")))
            label_counts={"population":0,"counts":{}}
            if stage:
                aggregate=self.repository.view_label_counts(q,stage)
                counts={label:0 for label in (*STAGE_LABELS[stage],"UNLABELED")}
                for raw in aggregate["rows"]:
                    counts[raw["label"] or "UNLABELED"] += int(raw["n"])
                unassigned=sum(int(raw["n"]) for raw in aggregate["rows"]
                               if raw["label"] is None)
                explicit_unlabeled=sum(int(raw["n"]) for raw in aggregate["rows"]
                                       if raw["label"] == "UNLABELED")
                counts["UNASSIGNED"]=unassigned
                counts["UNLABELED_LABEL"]=explicit_unlabeled
                label_counts={"population":aggregate["population"],"counts":counts,
                              "unassigned":unassigned,
                              "explicit_unlabeled":explicit_unlabeled}
        selected_note={"A":"quality_note","B":"vietnam_note","C":"phishing_note"}.get(stage)
        if selected_note:
            for item in items:
                item["review_note"] = item.get(selected_note) or ""
        return {"items":items,"total":total,"page":page,"page_size":size,"label_counts":label_counts}

    def data_center_sample(self, kind: str, sample_id: str, q: dict) -> dict:
        if kind != "captures" or not str(sample_id).isdigit():
            raise ValueError("Invalid Sample artifact request")
        items,_=self._view_samples(q,mode="raw",limit=1,offset=0,
                                   sample_id=int(sample_id),include_search=False,
                                   sort="sample_desc")
        if not items:
            # The detail modal may use scope=all while the sample still belongs to a Collection.
            items,_=self._view_samples({"run_id":None},mode="raw",limit=1,offset=0,
                                       sample_id=int(sample_id),include_search=False,
                                       sort="sample_desc")
        if not items:raise ValueError("Sample not found")
        item=items[0]
        return {"capture_id":item["sample_id"],"sample_id":item["sample_id"],
                "url_id":item["sample_id"],"collection_id":item["collection_id"],
                "run_id":item["run_id"],"original_url":item["original_url"],
                "normalized_url":item["normalized_url"],"hostname":item["hostname"],
                "registered_domain":item["registered_domain"],"final_url":item["final_url"],
                "capture_status":item["capture_status"],"captured_at":item["collected_at"],
                "http_status":None,"live_status":None,"html_path":item["html_path"],
                "dom_path":item["dom_path"],"text_path":item["text_path"],
                "screenshot_path":item["screenshot_path"],"metadata_path":item["metadata_path"],
                "ml_review":item["ml_review"],
                "metadata":item["metadata"]}

    def labeled_summary(self) -> dict:
        phishing=self.review_label_counts("all", "C")
        collections=self._collection_rows()
        aggregate=self.repository.view_labeled_aggregate_counts()
        distinct=aggregate["distinct_urls"]
        conflict=aggregate["conflicts"]
        options=[{"value":str(row["id"]),"label":row["collection_name"]} for row in collections]
        run_options=[{"run_id":row["run_id"],
                      "collection_name":row["collection_name"],
                      "collection_source_label":row["collection_source_label"]}
                     for row in collections]
        return {"total_urls":distinct,"phishing":phishing["counts"]["PHISHING"],
                "safe":phishing["counts"]["SAFE"],"gambling":phishing["counts"]["GAMBLING"],
                "other":phishing["counts"]["OTHER"],"collection_runs":len(collections),
                "conflicts":conflict,"collection_options":options,
                "provider_options":sorted({row["name"] for row in self._types()}),
                "run_options":run_options,
                "ml_review":self.ml_review_summary()}

    def ml_review_summary(self) -> dict:
        aggregate=self.repository.view_ml_review_counts()
        rows=aggregate["rows"]
        total=aggregate["total"]
        counts={row["decision"]:row["n"] for row in rows}
        include,exclude,pending=(counts.get("INCLUDE",0),counts.get("EXCLUDE",0),counts.get("PENDING",0))
        by_decision={row["decision"]:row for row in rows}
        include_row=by_decision.get("INCLUDE")
        pending_row=by_decision.get("PENDING")
        phishing_include=(include_row["phishing"] if include_row else 0) or 0
        safe_include=(include_row["safe"] if include_row else 0) or 0
        phishing_pending=(pending_row["phishing"] if pending_row else 0) or 0
        safe_pending=(pending_row["safe"] if pending_row else 0) or 0
        reviewed=include+exclude
        return {"total_eligible":total,"include":include,"exclude":exclude,"pending":pending,
                "phishing_include":phishing_include,"safe_include":safe_include,
                "phishing_pending":phishing_pending,"safe_pending":safe_pending,
                "reviewed":reviewed,"progress_percent":round(100*reviewed/total,1) if total else 0.0}

    def ml_training_summary(self) -> dict:
        rows=self.repository.view_ml_training_counts()
        labels={label:0 for label in ("PHISHING","SAFE")}
        for row in rows:
            if row["label"] in labels:labels[row["label"]]=row["n"]
        return {"total_include":sum(labels.values()),"labels":labels}

    def ml_training_samples(self, q: dict) -> dict:
        """Return a paginated Stage D status view without reading metadata artifacts."""
        page, size, offset = self._page(q, SAMPLE_GRID_PAGE_SIZE, 100)
        training_query = {
            **q,
            "ml_training_view": "1",
            # This page's Stage D filter is separate from the legacy Labeled
            # Dataset decision filter, where missing rows are treated as PENDING.
            "ml_decision": "ALL",
            "stage_d_status": q.get("stage_d_status", "INCLUDE"),
        }
        rows, total = self._view_samples(
            training_query, mode="labeled", limit=size, offset=offset,
            include_metadata=False, check_artifacts=False,
        )
        valid_page = self._last_valid_page(page, total, size)
        if valid_page != page:
            page = valid_page
            rows, total = self._view_samples(
                training_query, mode="labeled", limit=size, offset=(page - 1) * size,
                include_metadata=False, check_artifacts=False,
            )
        items = []
        for row in rows:
            artifact_paths = ("html_path", "dom_path", "text_path",
                              "screenshot_path", "metadata_path")
            artifact_count = sum(bool(row.get(key)) for key in artifact_paths)
            stage_d_status = row.get("ml_decision") or "NO_ROW"
            ml_review = row["ml_review"]
            if ml_review:
                ml_review = {**ml_review, "decision": stage_d_status}
            items.append({
                "sample_id": row["sample_id"],
                "collection_id": row["collection_id"],
                "collection_name": row["collection_name"],
                "original_url": row["original_url"],
                "normalized_url": row["normalized_url"],
                "hostname": row["hostname"],
                "phishing_label": row["phishing_label"],
                "has_screenshot": row["has_screenshot"],
                "artifact_count": artifact_count,
                "artifact_status": "AVAILABLE" if artifact_count else "MISSING",
                "stage_d_status": stage_d_status,
                "ml_review": ml_review,
            })
        collections = self._collection_rows()
        summary = {
            "collection_options": [{"value": str(row["id"]),
                                    "label": row["collection_name"]}
                                   for row in collections],
            "provider_options": sorted({row["name"] for row in self._types()}),
        }
        return {"items": items, "total": total, "page": page,
                "page_size": size, "summary": summary}

    def labeled_samples(self, q: dict, *, read_only: bool = False) -> dict:
        page,size,offset=self._page(q,SAMPLE_GRID_PAGE_SIZE,100)
        items,total=self._view_samples(q,mode="labeled",limit=size,offset=offset)
        valid_page=self._last_valid_page(page,total,size)
        if valid_page!=page:
            page=valid_page
            items,total=self._view_samples(q,mode="labeled",limit=size,offset=(page-1)*size)
        summary=self.labeled_summary()
        normalized_urls=sorted({item["normalized_url"] for item in items})
        conflict_by_url={url:[] for url in normalized_urls}
        duplicate_by_url={url:0 for url in normalized_urls}
        provenance_by_url={url:[] for url in normalized_urls}
        if normalized_urls:
            related=self.repository.view_labeled_related(normalized_urls)
            for row in related["duplicates"]:
                duplicate_by_url[row["normalized_url"]]=row["sample_count"]
            for row in related["provenance"]:
                code=self.source_code(row["collection_type"])
                provenance_by_url[row["normalized_url"]].append({
                    "run_id":str(row["id"]),"collection_id":str(row["id"]),
                    "collection_source":code,
                    "collection_source_label":self.source_label(code,row["collection_type"]),
                    "collection_type":row["collection_type"],"collection_name":row["name"],
                })
            for row in related["conflicts"]:
                conflict_by_url[row["normalized_url"]].append(row["stage"])
        for item in items:
            item["url_sample_id"]=item["sample_id"]
            item["duplicate_count"]=duplicate_by_url.get(item["normalized_url"],1)
            item["provenance"]=provenance_by_url.get(item["normalized_url"],item["provenance"])
            item["additional_provenance_count"]=max(0,len(item["provenance"])-1)
            stages=conflict_by_url.get(item["normalized_url"],[])
            item["label_conflict"]=bool(stages)
            item["conflict_stages"]=stages
            item["artifact_count"]=sum(bool(item.get(key)) for key in ("html_path","dom_path","text_path","screenshot_path","metadata_path"))
            item["artifact_status"]="AVAILABLE" if item["artifact_count"] else "MISSING"
            if item.get("ml_review"):
                item["ml_review"]["evidence_fingerprint"] = self.ml_review_fingerprint(item)
        return {"items":items,"total":total,"page":page,"page_size":size,"summary":summary,
                "filters":{key:q.get(key,"ALL") for key in ("quality_label","vietnam_label","phishing_label","ml_decision","conflict")},
                "ml_review_summary":summary["ml_review"]}

    def labeled_sample(self, run_id: str, sample_id: str, capture_id: str | None = None) -> dict:
        if not str(sample_id).isdigit():raise ValueError("Invalid Sample ID")
        q={"run_id":run_id,"sample_id":sample_id,"page":1,"page_size":1}
        items,_=self._view_samples(q,mode="raw",limit=1,offset=0,
                                  sample_id=int(sample_id),include_search=False,
                                  sort="sample_desc")
        if not items:raise ValueError("Sample not found in Labeled Data")
        selected=items[0]
        related=self.repository.view_labeled_related_samples(selected["normalized_url"])
        rows=related["rows"]
        conflict_rows=related["conflicts"]
        records=[]
        for raw in rows:
            record=self._public_sample(raw)
            record.update({
                "url_sample_id":record["sample_id"],
                "labels":{
                    "QUALITY":{"label":record.get("quality_label"),"source":None,
                                "updated_at":record.get("quality_updated_at"),
                                "version":record.get("quality_updated_at") or 0,
                                "comment":record.get("quality_note")},
                    "VIETNAM":{"label":record.get("vietnam_label"),"source":None,
                                "updated_at":record.get("vietnam_updated_at"),
                                "version":record.get("vietnam_updated_at") or 0,
                                "comment":record.get("vietnam_note")},
                    "PHISHING":{"label":record.get("phishing_label"),"source":None,
                                 "updated_at":record.get("phishing_updated_at"),
                                 "version":record.get("phishing_updated_at") or 0,
                                 "comment":record.get("phishing_note")},
                },
            })
            records.append(record)
        primary=self._detail(selected)
        primary["records"]=records
        primary["representative"]=next((record for record in records
                                         if record["sample_id"]==int(sample_id)),records[0])
        primary["duplicate_count"]=len(records)
        primary["conflict_stages"]=[row["stage"] for row in conflict_rows]
        primary["conflict"]=bool(primary["conflict_stages"])
        primary["label_history"]=[]
        primary["note_history"]=[]
        return primary

    def review_label_counts(self, run_id: str, stage: str) -> dict:
        stage_key=REVIEW_STAGES.get(stage, stage)
        if stage_key == "D":
            return self.repository.view_stage_d_label_counts(run_id)
        if stage_key not in ("A","B","C"):raise ValueError("Invalid review stage")
        aggregate=self.repository.view_label_counts({"run_id":run_id},stage_key)
        rows=aggregate["rows"]
        population=aggregate["population"]
        counts={label:0 for label in (*STAGE_LABELS[stage_key],"UNLABELED")}
        for row in rows:
            counts[row["label"] or "UNLABELED"] += int(row["n"])
        unassigned=sum(int(row["n"]) for row in rows if row["label"] is None)
        explicit_unlabeled=sum(int(row["n"]) for row in rows
                               if row["label"] == "UNLABELED")
        counts["UNASSIGNED"]=unassigned
        counts["UNLABELED_LABEL"]=explicit_unlabeled
        completed=population>0 and counts["UNLABELED"]==0
        return {"population":population,"counts":counts,"unassigned":unassigned,
                "explicit_unlabeled":explicit_unlabeled,"completed":completed,
                "labeled":population-counts["UNLABELED"]}

    def review_completion(self, run_id: str) -> dict:
        if not str(run_id).isdigit() or int(run_id) < 1:
            raise ValueError("Invalid Collection ID")
        result = self.repository.review_completion(int(run_id))
        stage_keys = {"QUALITY": "A", "VIETNAM": "B", "PHISHING": "C"}
        for name, stage_status in result["stages"].items():
            stage_key = stage_keys[name]
            counts = self.repository.view_label_counts({"run_id": str(run_id)}, stage_key)
            counts_by_label = {label: 0 for label in
                               (*STAGE_LABELS[stage_key], "UNLABELED")}
            for item in counts["rows"]:
                counts_by_label[item["label"] or "UNLABELED"] += int(item["n"])
            stage_status.update({
                "letter": stage_key, "counts": counts_by_label,
                "labeled": stage_status["labeled"],
            })
        return result

    def _review_evidence(self, sample_id: int) -> tuple[dict, str, dict]:
        def read(kind: str, limit: int) -> bytes | None:
            try:
                path=self.database.artifact(sample_id,kind)
                if path.stat().st_size>limit:return None
                return path.read_bytes()
            except (ValueError,OSError):
                return None
        dom_bytes=read("dom",4*1024*1024)
        html_bytes=read("html",4*1024*1024)
        text_bytes=read("text",1024*1024)
        dom=json.loads(dom_bytes.decode("utf-8",errors="strict")) if dom_bytes else None
        html=html_bytes.decode("utf-8",errors="replace") if html_bytes else ""
        text=text_bytes.decode("utf-8",errors="strict") if text_bytes else None
        visible=dom.get("visible_text") if isinstance(dom,dict) else None
        normalize=lambda value:" ".join(value.split()).casefold() if isinstance(value,str) else None
        evidence={"html_available":html_bytes is not None,"text_available":text is not None,
                  "text_matches_dom":text is not None and isinstance(visible,str) and normalize(text)==normalize(visible)}
        return dom,html,evidence

    def review_filter_progress(self, filter_name: str, collection_id: str) -> dict:
        key=(filter_name.upper(),int(collection_id))
        with self._review_lock:
            run=self._automatic_review_runs.get(key)
            if run is None:
                return {"status":"IDLE","processed":0,"total":0}
            result={"status":run["status"],"processed":run["processed"],
                    "total":run["total"]}
            if run["status"]!="RUNNING":
                result["error"]=run.get("error")
                # A terminal result is returned once, then discarded in RAM.
                self._automatic_review_runs.pop(key,None)
            return result

    def start_review_filter(self, filter_name: str, collection_id: str) -> dict:
        name=filter_name.upper()
        if name not in ("CQF","VRF") or not str(collection_id).isdigit() or int(collection_id)<1:
            raise ValueError("Invalid review filter or Collection ID")
        collection_id=int(collection_id)
        stage="A" if name=="CQF" else "B"
        self.repository.require_automatic_review_allowed(collection_id,stage)
        total=self.repository.view_review_candidate_count(collection_id,stage)
        key=(name,collection_id)
        with self._review_lock:
            existing=self._automatic_review_runs.get(key)
            if existing and existing["status"]=="RUNNING":
                raise RuntimeError(f"{name} đã đang chạy trên Collection {collection_id}")
            run={"status":"RUNNING","processed":0,"total":total}
            self._automatic_review_runs[key]=run
        worker=threading.Thread(target=self._run_review_filter,args=(name,collection_id,key,run),
                                name=f"viphish-{name.lower()}-{collection_id}",daemon=True)
        try:
            worker.start()
        except RuntimeError:
            with self._review_lock:
                if self._automatic_review_runs.get(key) is run:
                    self._automatic_review_runs.pop(key,None)
            raise
        return {"collection_id":str(collection_id),"status":"RUNNING"}

    def _run_review_filter(self, name: str, collection_id: int,
                           key: tuple[str,int], run: dict) -> None:
        from backend.repositories import cqf, vrf
        stage="A" if name=="CQF" else "B"
        try:
            limit=50;offset=0
            while True:
                page=(self.repository.samples(collection_id,limit=limit,offset=offset,
                                              stage="A",label="QUALITY")
                      if name=="VRF" else
                      self.repository.samples(collection_id,limit=limit,offset=offset))
                if not page["items"]:break
                for sample in page["items"]:
                    dom,html,evidence=self._review_evidence(sample["sample_id"])
                    if name=="CQF":
                        screenshot=None
                        try:screenshot=self.database.artifact(sample["sample_id"],"screenshot")
                        except (ValueError,OSError):pass
                        evidence["screenshot_features"]=cqf.screenshot_features(screenshot)
                        result=cqf.classify_dom(dom,evidence,cqf.enabled_rule_ids())
                        label={"HAS_QUALITY":"QUALITY","NO_QUALITY":"NO_QUALITY"}.get(result.get("label"))
                    else:
                        result=vrf.classify(dom,html=html,url=sample["original_url"],evidence=evidence,
                                            enabled_rules=vrf.enabled_rule_ids())
                        label={"VN_RELEVANT":"VN_RELEVANT","NOT_VN_RELEVANT":"NOT_VN_RELEVANT",
                               "UNKNOWN":"UNDETERMINED"}.get(result.get("label"))
                    # CQF UNKNOWN still leaves the current label untouched;
                    # VRF UNKNOWN keeps its established UNDETERMINED mapping.
                    if label:
                        self.repository.set_automatic_review_label(
                            collection_id,sample["sample_id"],stage,label,
                        )
                    with self._review_lock:
                        run["processed"]+=1
                offset+=len(page["items"])
            with self._review_lock:
                run["status"]="DONE"
        except BaseException as exc:
            with self._review_lock:
                run["status"]="FAILED"
                run["error"]=f"{type(exc).__name__}: {exc}"[:1000]
