"""ML export from Stage D INCLUDE rows keyed by the exact Research Core Sample ID."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import unicodedata
import uuid
import zipfile

from backend.core.artifacts import (
    MAX_ARTIFACT_BYTES,
    html_profile,
    image_format as _image_format,
)

MAX_DATASET_BYTES = 8 * 1024 * 1024 * 1024
MAX_ARCHIVE_BYTES = 4 * 1024 * 1024 * 1024
MAX_REPORTED_SKIPS = 5000
_CHUNK = 1024 * 1024
_LABELS = ("PHISHING", "SAFE")


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, default=str) + "\n").encode("utf-8")


def safe_slug(value, fallback="sample"):
    value = unicodedata.normalize("NFKD", str(value or ""))
    value = value.encode("ascii", "ignore").decode("ascii").lower()
    value = re.sub(r"[^a-z0-9]+", "-", value).strip("-.")[:72].strip("-.")
    return value if value and value not in (".", "..") else fallback


class ResearchCoreMLDatasetExporter:
    """Bounded background exporter that reads only six-table Sample records."""

    def __init__(self, repository, export_root=None):
        self.repository = repository
        self.database = repository.database
        self.export_root = Path(export_root or (self.database.path.parent / "exports" / "ml_dataset")).resolve()
        self.export_root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._job = None
        self._thread = None
        self._archives = {}
        self._preflight = None
        self._invalidated_preflights = set()

    def _public(self):
        if self._job is None:
            return {"status": "IDLE", "phase": "IDLE", "operation_id": None,
                    "report": None, "download_url": None}
        result = {key: value for key, value in self._job.items()
                  if key not in ("plan", "error_detail")}
        result["download_url"] = (
            f"/api/ml-dataset-export/download/{result['operation_id']}"
            if result.get("status") == "COMPLETED" and result.get("operation_type") == "export"
            else None
        )
        return result

    def current(self):
        with self._lock:
            return self._public()

    def status(self, operation_id):
        with self._lock:
            if not self._job or self._job.get("operation_id") != operation_id:
                raise ValueError("Export operation not found")
            return self._public()

    def start_preflight(self):
        return self._start("preflight", self._run_preflight)

    def start_export(self, preflight_operation_id):
        if not isinstance(preflight_operation_id, str) or not re.fullmatch(
            r"[a-f0-9]{32}", preflight_operation_id
        ):
            raise ValueError("A current Preflight operation is required")
        with self._lock:
            preflight = self._preflight
            if not preflight or preflight["operation_id"] != preflight_operation_id:
                raise ValueError("Preflight is missing or out of date; check the data again")
            if not preflight["report"].get("ready"):
                raise ValueError("Preflight did not validate the complete INCLUDE dataset")
            if (self._job and self._job.get("status") in ("QUEUED", "RUNNING")):
                return self._public()
            self._preflight = None
            return self._start("export", self._run_export, preflight)

    def invalidate_preflight(self, operation_id=None):
        with self._lock:
            if (self._job and self._job.get("operation_type") == "preflight" and
                    (operation_id is None or self._job["operation_id"] == operation_id)):
                current_id = self._job["operation_id"]
                if self._job.get("status") in ("QUEUED", "RUNNING"):
                    self._invalidated_preflights.add(current_id)
                else:
                    self._job.update(status="IDLE", phase="IDLE", report=None, error=None)
            if (self._preflight and
                    (operation_id is None or self._preflight["operation_id"] == operation_id)):
                self._preflight = None

    def _start(self, kind, target, *args):
        with self._lock:
            if self._job and self._job.get("status") in ("QUEUED", "RUNNING"):
                return self._public()
            if kind == "preflight":
                self._preflight = None
            operation_id = uuid.uuid4().hex
            self._job = {"operation_id": operation_id, "operation_type": kind,
                         "status": "QUEUED", "phase": "QUEUED", "started_at": _now(),
                         "finished_at": None, "processed": 0, "total": 0,
                         "packaged": 0, "bytes": 0, "archive_bytes": 0,
                         "report": None, "error": None, "filename": None}
            self._thread = threading.Thread(target=target, args=(operation_id, *args),
                                            name=f"research-core-ml-{kind}", daemon=True)
            self._thread.start()
            return self._public()

    def _update(self, operation_id, **values):
        with self._lock:
            if self._job and self._job.get("operation_id") == operation_id:
                self._job.update(values)

    def _terminal(self, operation_id, status, **values):
        self._update(operation_id, status=status, finished_at=_now(), **values)

    @staticmethod
    def _hash(path):
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(_CHUNK), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _snapshot(rows):
        fields = (
            "sample_id", "collection_id", "collection_name", "collection_type", "url_id",
            "original_url", "normalized_url", "hostname", "registered_domain", "collected_at",
            "stage_a", "stage_a_updated_at", "stage_b", "stage_b_updated_at",
            "stage_c", "stage_c_updated_at", "stage_d", "stage_d_updated_at",
            "html_path", "dom_path", "text_path", "screenshot_path", "metadata_path",
        )
        return sorted(tuple(row.get(field) for field in fields) for row in rows)

    @staticmethod
    def _artifact_signature(plan):
        return tuple(sorted((key, value["sha256"], value["size_bytes"])
                            for key, value in plan["artifacts"].items())) + (
            ("metadata", plan.get("metadata_sha256"), plan.get("metadata_size_bytes")),
        )

    def _inspect(self, row):
        artifacts = {}
        failures = []
        bytes_total = 0
        semantic = {"html": "source_html", "dom": "rendered_dom",
                    "text": "visible_text", "screenshot": "screenshot"}
        for kind in ("html", "dom", "text", "screenshot"):
            stored = row.get(f"{kind}_path")
            if not stored:
                continue
            try:
                path = self.database.artifact(int(row["sample_id"]), kind)
                size = path.stat().st_size
                if size <= 0:
                    raise ValueError("empty artifact")
                if size > MAX_ARTIFACT_BYTES:
                    raise ValueError("artifact exceeds per-file size limit")
                digest = self._hash(path)
                artifacts[semantic[kind]] = {"path": path, "sha256": digest,
                                              "size_bytes": size, "stored_path": stored,
                                              "kind": kind}
                bytes_total += size
            except (OSError, ValueError, TypeError) as exc:
                failures.append(f"{kind}:{exc}")
        if not artifacts.keys() & {"source_html", "rendered_dom"}:
            return None, ("INCOMPLETE", "No available HTML or DOM artifact")
        if failures:
            return None, ("ERROR", "; ".join(failures))
        required = {"source_html", "rendered_dom", "visible_text", "screenshot"}
        missing = sorted(required - artifacts.keys())
        if missing:
            return None, ("INCOMPLETE", "Missing required artifacts: " + ", ".join(missing))
        html_result = html_profile(artifacts["source_html"]["path"])
        if not html_result.get("useful"):
            return None, ("INCOMPLETE", "Source HTML is not useful or is challenge-only")
        try:
            with artifacts["visible_text"]["path"].open("r", encoding="utf-8", errors="strict") as stream:
                while stream.read(256 * 1024):
                    pass
        except (OSError, UnicodeError):
            return None, ("ERROR", "Visible text is not valid UTF-8")
        dom_path = artifacts["rendered_dom"]["path"]
        dom_extension = ".json" if dom_path.suffix.lower() == ".json" else ".html"
        if dom_path.suffix.lower() == ".json":
            try:
                with dom_path.open("r", encoding="utf-8", errors="strict") as stream:
                    json.load(stream)
            except (OSError, UnicodeError, ValueError):
                return None, ("ERROR", "Rendered DOM is invalid JSON")
        extension, mime_type = _image_format(artifacts["screenshot"]["path"])
        if extension is None:
            return None, ("ERROR", "Screenshot format is invalid")
        artifacts["rendered_dom"]["extension"] = dom_extension
        artifacts["screenshot"]["extension"] = "." + extension
        artifacts["screenshot"]["mime_type"] = mime_type
        metadata = {}
        metadata_sha256 = None
        metadata_size_bytes = None
        if row.get("metadata_path"):
            try:
                metadata_path = self.database.artifact(int(row["sample_id"]), "metadata")
                metadata_size_bytes = metadata_path.stat().st_size
                metadata_sha256 = self._hash(metadata_path)
                metadata = json.loads(metadata_path.read_text(encoding="utf-8", errors="strict"))
                if not isinstance(metadata, dict):
                    metadata = {}
            except (OSError, UnicodeError, ValueError, TypeError):
                metadata = {}
        row["_metadata"] = metadata
        return ({"artifacts": artifacts, "bytes": bytes_total,
                 "metadata_sha256": metadata_sha256,
                 "metadata_size_bytes": metadata_size_bytes}, None)

    def _validate(self, operation_id):
        rows = sorted(self.repository.ml_include_rows(), key=lambda row: int(row["sample_id"]))
        label_counts = Counter(row["stage_c"] for row in rows)
        counts = {label: {"VALID": 0, "INCOMPLETE": 0, "ERROR": 0} for label in _LABELS}
        reason_counts = Counter()
        skipped = []
        plans = []
        for index, row in enumerate(rows, 1):
            self._update(operation_id, status="RUNNING", phase="PREFLIGHT",
                         processed=index, total=len(rows), packaged=0)
            label = row["stage_c"]
            inspected, error = self._inspect(row)
            if error:
                status, detail = error
                counts[label][status] += 1
                reason = "artifact_integrity_error" if status == "ERROR" else "required_artifact_incomplete"
                reason_counts[reason] += 1
                skipped.append({"sample_id": row["sample_id"], "label": label,
                                "status": status, "reason": reason, "detail": detail})
                continue
            artifact_data = inspected
            counts[label]["VALID"] += 1
            plans.append({
                "item": dict(row), "artifacts": artifact_data["artifacts"],
                "metadata_sha256": artifact_data["metadata_sha256"],
                "metadata_size_bytes": artifact_data["metadata_size_bytes"],
                "sample_id": int(row["sample_id"]), "label": label,
                "binary_label": 1 if label == "PHISHING" else 0,
                "slug": safe_slug(row.get("hostname")),
            })

        plans.sort(key=lambda plan: plan["sample_id"])
        selected_bytes = sum(sum(item["size_bytes"] for item in plan["artifacts"].values())
                             for plan in plans)
        selection_error = None
        if not rows:
            selection_error = "No eligible Stage D INCLUDE Samples are available"
        if selected_bytes > MAX_DATASET_BYTES:
            selection_error = "INCLUDE dataset exceeds the uncompressed size limit"
            reason_counts["dataset_uncompressed_size_limit_exceeded"] += 1
        valid_total = sum(value["VALID"] for value in counts.values())
        incomplete_total = sum(value["INCOMPLETE"] for value in counts.values())
        error_total = sum(value["ERROR"] for value in counts.values())
        ready = bool(rows) and valid_total == len(rows) and not incomplete_total and not error_total and selection_error is None
        selected_urls = Counter(row["normalized_url"] for row in rows)
        duplicate_urls = sorted(url for url, count in selected_urls.items() if count > 1)
        labels_report = {
            label: {
                "eligible": label_counts[label], "valid": counts[label]["VALID"],
                "incomplete": counts[label]["INCOMPLETE"], "error": counts[label]["ERROR"],
            }
            for label in _LABELS
        }
        report = {
            "dataset_version": "1.0", "database_schema": "research_core_v1", "checked_at": _now(),
            "total_include": len(rows),
            "phishing_include": label_counts["PHISHING"], "safe_include": label_counts["SAFE"],
            "labels": labels_report,
            "valid": valid_total,
            "incomplete": incomplete_total,
            "error": error_total,
            "selected_sample_ids": [int(row["sample_id"]) for row in rows],
            "selection_method": "all_eligible_stage_d_include",
            "ready": ready,
            "selection_error": selection_error,
            "selected_uncompressed_artifact_bytes": selected_bytes,
            "selected_duplicate_normalized_url_groups": len(duplicate_urls),
            "selected_duplicate_normalized_urls": duplicate_urls,
            "skipped_count": len(skipped), "skipped_reason_counts": dict(sorted(reason_counts.items())),
            "skipped": skipped[:MAX_REPORTED_SKIPS],
        }
        current_rows = sorted(self.repository.ml_include_rows(), key=lambda row: int(row["sample_id"]))
        if self._snapshot(rows) != self._snapshot(current_rows):
            raise RuntimeError("INCLUDE Sample set or eligibility changed during Preflight; check again")
        return report, plans, rows

    def _run_preflight(self, operation_id):
        try:
            report, plans, selected_rows = self._validate(operation_id)
            with self._lock:
                if operation_id in self._invalidated_preflights:
                    raise RuntimeError("INCLUDE data changed during Preflight; check the data again")
                if report["ready"]:
                    self._preflight = {
                        "operation_id": operation_id,
                        "report": report, "plans": plans, "rows": selected_rows,
                        "signatures": {
                            plan["sample_id"]: self._artifact_signature(plan) for plan in plans
                        },
                    }
            self._terminal(operation_id, "COMPLETED", phase="PREFLIGHT_COMPLETE",
                           report=report, total_include=report["total_include"],
                           total=report["total_include"])
        except Exception as exc:
            self._terminal(operation_id, "FAILED", phase="FAILED", error=str(exc), error_detail=repr(exc))

    def _metadata(self, plan, timestamp):
        item = plan["item"]
        source = item.get("_metadata") if isinstance(item.get("_metadata"), dict) else {}
        imported = source.get("import") if isinstance(source.get("import"), dict) else {}
        artifact_provenance = source.get("provenance")
        if not isinstance(artifact_provenance, dict):
            artifact_provenance = {}
        provenance = source.get("collection_provenance") or imported.get("provenance")
        if not isinstance(provenance, list):
            provenance = [{"collection_id": str(item["collection_id"]),
                           "sample_id": plan["sample_id"]}]
        names = {}
        for kind, value in plan["artifacts"].items():
            if kind == "source_html":
                names[kind] = "source.html"
            elif kind == "rendered_dom":
                names[kind] = "rendered_dom" + value["extension"]
            elif kind == "visible_text":
                names[kind] = "visible_text.txt"
            elif kind == "screenshot":
                names[kind] = "screenshot" + value["extension"]
        return {
            "sample_id": plan["sample_id"],
            "collection_id": item["collection_id"],
            "collection_name": item.get("collection_name"),
            "collection_type": item.get("collection_type"),
            "source_sample_id": (source.get("source_sample_id") or
                                 imported.get("source_sample_id") or
                                 source.get("canonical_sample_id")),
            "original_url": item["original_url"],
            "normalized_url": item["normalized_url"], "url": item["normalized_url"],
            "final_url": source.get("final_url") or imported.get("source_final_url"),
            "domain": item["hostname"],
            "label": plan["label"], "binary_label": plan["binary_label"],
            "stage_a": item["stage_a"], "stage_b": item["stage_b"],
            "stage_c": item["stage_c"], "stage_d": item["stage_d"],
            "collection_ids": sorted({str(entry.get("collection_id")) for entry in provenance
                                       if isinstance(entry, dict) and entry.get("collection_id") is not None}
                                      or {str(item["collection_id"])}),
            "provenance": provenance,
            "capture_id": (source.get("capture_id") or source.get("source_capture_id") or
                           imported.get("source_capture_id")),
            "capture_status": source.get("capture_status") or imported.get("source_capture_status"),
            "captured_at": source.get("captured_at") or item["collected_at"],
            "language": source.get("language") or source.get("language_code") or source.get("html_lang"),
            "form_count": source.get("form_count"), "input_count": source.get("input_count"),
            "password_input_count": source.get("password_input_count"),
            "artifacts": names,
            "artifact_sources": {
                key: {
                    "capture_id": (artifact_provenance.get(key, {}).get("source_capture_id")
                                   if isinstance(artifact_provenance.get(key), dict)
                                   else source.get("source_capture_id")),
                    "kind": (artifact_provenance.get(key, {}).get("source_kind")
                             if isinstance(artifact_provenance.get(key), dict)
                             else value["kind"]),
                    "artifact_type": (artifact_provenance.get(key, {}).get("artifact_type")
                                      if isinstance(artifact_provenance.get(key), dict) else None),
                    "capture_alignment": (artifact_provenance.get(key, {}).get("capture_alignment")
                                          if isinstance(artifact_provenance.get(key), dict) else None),
                    "content_relation": (artifact_provenance.get(key, {}).get("content_relation")
                                         if isinstance(artifact_provenance.get(key), dict) else None),
                    "ml_eligible": (artifact_provenance.get(key, {}).get("ml_eligible")
                                    if isinstance(artifact_provenance.get(key), dict) else None),
                    "source_path": value["stored_path"],
                    "canonical_provenance": artifact_provenance.get(key),
                    "sha256": value["sha256"], "size_bytes": value["size_bytes"],
                }
                for key, value in plan["artifacts"].items()
            },
            "exported_at": timestamp,
        }, names

    def _revalidate_preflight(self, operation_id, preflight):
        before = preflight["rows"]
        current_rows = sorted(self.repository.ml_include_rows(),
                              key=lambda row: int(row["sample_id"]))
        if self._snapshot(before) != self._snapshot(current_rows):
            raise RuntimeError(
                "The INCLUDE Sample set or eligibility changed since Preflight; check again"
            )
        old_by_id = {plan["sample_id"]: plan for plan in preflight["plans"]}
        plans = []
        for index, row in enumerate(current_rows, 1):
            self._update(operation_id, status="RUNNING", phase="PREFLIGHT",
                         processed=index, total=len(current_rows), packaged=0)
            current_item = dict(row)
            inspected, error = self._inspect(current_item)
            sample_id = int(row["sample_id"])
            if error:
                raise RuntimeError(
                    f"Sample {sample_id} artifact is no longer valid ({error[0]}): {error[1]}; check again"
                )
            data = inspected
            plan = {**old_by_id[sample_id], "item": current_item,
                    "artifacts": data["artifacts"],
                    "metadata_sha256": data["metadata_sha256"],
                    "metadata_size_bytes": data["metadata_size_bytes"]}
            if self._artifact_signature(plan) != preflight["signatures"][sample_id]:
                raise RuntimeError(f"Sample {sample_id} artifact changed after Preflight; check again")
            plans.append(plan)
        return plans, current_rows

    def _verify_snapshot(self, before):
        current = sorted(self.repository.ml_include_rows(),
                         key=lambda row: int(row["sample_id"]))
        if self._snapshot(before) != self._snapshot(current):
            raise RuntimeError("The INCLUDE Sample set or eligibility changed during export")

    def _verify_plan_artifacts(self, plans, signatures):
        for plan in plans:
            sample_id = plan["sample_id"]
            current = {key: {"sha256": self._hash(value["path"]),
                             "size_bytes": value["path"].stat().st_size}
                       for key, value in plan["artifacts"].items()}
            metadata_path = plan["item"].get("metadata_path")
            metadata_sha256 = None
            metadata_size_bytes = None
            if metadata_path:
                path = self.database.artifact(sample_id, "metadata")
                metadata_sha256 = self._hash(path)
                metadata_size_bytes = path.stat().st_size
            check = {**plan, "artifacts": current,
                     "metadata_sha256": metadata_sha256,
                     "metadata_size_bytes": metadata_size_bytes}
            if self._artifact_signature(check) != signatures[sample_id]:
                raise RuntimeError(f"Sample {sample_id} artifact changed during export")

    def _run_export(self, operation_id, preflight):
        part_path = self.export_root / f"{operation_id}.part"
        final_path = None
        try:
            report = dict(preflight["report"])
            plans, before = self._revalidate_preflight(operation_id, preflight)
            if not plans:
                raise RuntimeError("No valid INCLUDE Samples to export")
            timestamp_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            export_timestamp = _now()
            filename = f"ViPhish_ML_Dataset_{timestamp_id}.zip"
            manifest_samples = []
            blob_paths, blob_extensions = {}, {}
            label_counts, domain_counts = Counter(), Counter()
            language_counts, form_counts = Counter(), Counter()
            packed_bytes = 0
            self._update(operation_id, status="RUNNING", phase="PACKAGING", report=report,
                         filename=filename, processed=0, total=len(plans), packaged=0)
            with zipfile.ZipFile(part_path, "w", compression=zipfile.ZIP_DEFLATED,
                                 compresslevel=6, allowZip64=True) as archive:
                for index, plan in enumerate(plans, 1):
                    item = plan["item"]
                    label_dir = "phishing" if plan["label"] == "PHISHING" else "safety"
                    sample_dir = f"data/{label_dir}/{plan['sample_id']}_{plan['slug']}"
                    metadata, names = self._metadata(plan, export_timestamp)
                    artifact_paths, artifact_hashes = {}, {}
                    for kind, artifact in plan["artifacts"].items():
                        digest = artifact["sha256"]
                        extension = Path(names[kind]).suffix.lower()
                        relative = blob_paths.get(digest)
                        if relative is None:
                            relative = f"data/artifacts/{digest[:2]}/{digest}/{names[kind]}"
                            current_size = artifact["path"].stat().st_size
                            current_hash = self._hash(artifact["path"])
                            if current_size != artifact["size_bytes"] or current_hash != digest:
                                raise RuntimeError(f"Artifact changed after preflight: Sample {plan['sample_id']} {kind}")
                            with artifact["path"].open("rb") as source, archive.open(relative, "w", force_zip64=True) as target:
                                for chunk in iter(lambda: source.read(_CHUNK), b""):
                                    target.write(chunk)
                            blob_paths[digest] = relative
                            blob_extensions[digest] = extension
                            packed_bytes += artifact["size_bytes"]
                        elif blob_extensions[digest] != extension:
                            raise RuntimeError(f"Duplicate artifact hash has conflicting extensions: {digest}")
                        artifact_paths[kind] = relative
                        artifact_hashes[kind] = digest
                        if part_path.stat().st_size > MAX_ARCHIVE_BYTES:
                            raise RuntimeError("Archive exceeds size limit")
                    metadata["artifact_paths"] = artifact_paths
                    archive.writestr(f"{sample_dir}/metadata.json", _json_bytes(metadata))
                    manifest_samples.append({
                        "sample_id": plan["sample_id"], "source_sample_id": metadata.get("source_sample_id"),
                        "collection_id": item["collection_id"],
                        "collection_name": item.get("collection_name"),
                        "collection_type": item.get("collection_type"),
                        "original_url": item["original_url"],
                        "normalized_url": item["normalized_url"],
                        "url": item["normalized_url"], "label": plan["label"],
                        "binary_label": plan["binary_label"],
                        "collection_ids": metadata["collection_ids"],
                        "provenance": metadata["provenance"],
                        "directory": sample_dir, "artifacts": artifact_paths,
                        "sha256": artifact_hashes,
                    })
                    label_counts[plan["label"]] += 1
                    domain_counts[item.get("hostname") or "UNKNOWN"] += 1
                    language_counts[metadata.get("language") or "UNKNOWN"] += 1
                    form_counts[str(metadata.get("form_count") if metadata.get("form_count") is not None else "UNKNOWN")] += 1
                    self._update(operation_id, processed=index, packaged=index,
                                 bytes=packed_bytes, archive_bytes=part_path.stat().st_size)
                artifact_storage = {
                    "mode": "content_addressed_by_sha256",
                    "artifact_references": sum(len(plan["artifacts"]) for plan in plans),
                    "unique_artifact_payloads": len(blob_paths),
                    "duplicate_payload_references_reused": sum(len(p["artifacts"]) for p in plans) - len(blob_paths),
                    "duplicate_payload_bytes_avoided": report["selected_uncompressed_artifact_bytes"] - packed_bytes,
                }
                archive.writestr("data/manifest.json", _json_bytes({
                    "dataset_version": "1.0", "exported_at": export_timestamp,
                    "total_samples": len(plans), "labels": dict(sorted(label_counts.items())),
                    "selection": {"method": report["selection_method"]},
                    "artifact_storage": artifact_storage, "samples": manifest_samples,
                }))
                archive.writestr("data/dataset_summary.json", _json_bytes({
                    "dataset_version": "1.0", "exported_at": export_timestamp,
                    "include_total_examined": report["total_include"],
                    "include_total_from_service": report["total_include"],
                    "exported_total": len(plans), "phishing": label_counts["PHISHING"],
                    "safe": label_counts["SAFE"], "skipped_total": 0,
                    "selection": {"method": report["selection_method"]},
                    "selected_sample_ids": report["selected_sample_ids"],
                    "selected_duplicate_normalized_url_groups": report[
                        "selected_duplicate_normalized_url_groups"],
                    "selected_duplicate_normalized_urls": report[
                        "selected_duplicate_normalized_urls"],
                    "skipped_reason_counts": report["skipped_reason_counts"],
                    "skipped": report["skipped"], "domain_distribution": dict(sorted(domain_counts.items())),
                    "language_distribution": dict(sorted(language_counts.items())),
                    "form_count_distribution": dict(sorted(form_counts.items())),
                    "artifact_completeness": {"VALID": report["valid"], "INCOMPLETE": report["incomplete"],
                                              "ERROR": report["error"]},
                    "artifact_storage": artifact_storage,
                    "duplicates_collapsed": 0,
                }))
            if part_path.stat().st_size > MAX_ARCHIVE_BYTES:
                raise RuntimeError("Archive exceeds size limit")
            self._verify_snapshot(before)
            self._verify_plan_artifacts(plans, preflight["signatures"])
            final_path = self.export_root / filename
            if final_path.exists():
                final_path = self.export_root / f"ViPhish_ML_Dataset_{timestamp_id}_{operation_id[:8]}.zip"
                filename = final_path.name
            os.replace(part_path, final_path)
            with self._lock:
                self._archives[operation_id] = final_path
            self._terminal(operation_id, "COMPLETED", phase="COMPLETED", filename=filename,
                           report=report, packaged=len(plans), processed=len(plans),
                           total=len(plans), bytes=packed_bytes,
                           archive_bytes=final_path.stat().st_size)
        except Exception as exc:
            part_path.unlink(missing_ok=True)
            if final_path is not None:
                final_path.unlink(missing_ok=True)
            with self._lock:
                self._archives.pop(operation_id, None)
            self._terminal(operation_id, "FAILED", phase="FAILED", error=str(exc),
                           error_detail=repr(exc), archive_bytes=0, filename=None)

    def download_path(self, operation_id):
        with self._lock:
            path = self._archives.get(operation_id)
            if not path or not self._job or self._job.get("operation_id") != operation_id or self._job.get("status") != "COMPLETED":
                raise ValueError("Export archive is not ready")
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(self.export_root) or not resolved.is_file():
            raise ValueError("Export archive is unavailable")
        return resolved

    def shutdown(self):
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join()
