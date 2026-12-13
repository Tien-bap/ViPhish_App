"""Offline, Sample-ID-based importer for the reviewed F0-v1 dataset."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from html.parser import HTMLParser
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tempfile

from backend.core.database.research_core import CollectionCoordinator, ResearchCoreDatabase, utc_now
from backend.modules.collection.urlscan.tools.url_processor.processor import URLProcessor
from backend.paths import CAPTURE_ROOT, MAIN_DATABASE
from backend.repositories.research_core import ResearchCoreRepository


LEGACY_RUN_ID = "f0-tinnhiemmang-F0-v1"
COLLECTION_NAME = "F0 – Tín Nhiệm Mạng Dataset"
SOURCE_NAME = "Tín Nhiệm Mạng"
DATASET_ID = "F0"
DATASET_VERSION = "F0-v1"
_SAFE_SAMPLE_ID = re.compile(r"^[A-Za-z0-9_-]{1,200}$")
MAX_SOURCE_ARTIFACT_BYTES = 32 * 1024 * 1024


def _read_jsonl(path: str | Path) -> list[dict]:
    rows = []
    with Path(path).open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{path}:{number}: JSON không hợp lệ") from error
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{number}: mỗi dòng phải là object JSON")
            rows.append(row)
    return rows


def _normalize_label(annotation: dict) -> tuple[str, str]:
    safety = annotation.get("safety_label")
    category = annotation.get("category_id")
    if safety == "benign":
        if category not in (None, ""):
            raise ValueError("Nhãn benign đồng thời có category không tương thích")
        return "SAFE", "Nhãn nguồn benign xác định website an toàn."
    if safety == "unknown":
        if category not in (None, ""):
            raise ValueError("Nhãn unknown đồng thời có category mâu thuẫn")
        return "OTHER", "Nhãn nguồn unknown được giữ nguyên; không suy diễn thành nhãn khác."
    if safety != "malicious":
        raise ValueError(f"Nhãn an toàn nguồn không được hỗ trợ: {safety!r}")
    mapping = {
        "impersonation_phishing": ("PHISHING", "Nhãn nguồn xác định giả mạo/phishing."),
        "gambling": ("GAMBLING", "Nhãn nguồn xác định cờ bạc/cá cược."),
        "other_malicious": ("OTHER", "Nhãn nguồn là độc hại khác, không xác định phishing."),
        "uncertain": ("OTHER", "Nguồn xác định malicious nhưng subtype uncertain."),
    }
    if category not in mapping:
        raise ValueError(f"Nhãn malicious thiếu category rõ ràng: {category!r}")
    return mapping[category]


def _load_candidates(source_root: str | Path, processor) -> dict:
    source_root = Path(source_root).resolve()
    dataset_root = source_root / "datasets" / "F0"
    manifest_rows = _read_jsonl(dataset_root / "manifest.jsonl")
    annotation_rows = _read_jsonl(source_root / "annotations" / "F0" / "v1.jsonl")
    manifest = {}
    annotations = {}
    for row in manifest_rows:
        sample_id = row.get("sample_id")
        if not isinstance(sample_id, str) or not _SAFE_SAMPLE_ID.fullmatch(sample_id):
            raise ValueError("Manifest có Sample ID thiếu hoặc không an toàn")
        if sample_id in manifest:
            raise ValueError(f"Manifest có Sample ID trùng: {sample_id}")
        manifest[sample_id] = row
    for row in annotation_rows:
        sample_id = row.get("sample_id")
        if not isinstance(sample_id, str) or sample_id not in manifest:
            raise ValueError(f"Annotation không gắn được với manifest: {sample_id!r}")
        if sample_id in annotations:
            raise ValueError(f"Annotation có Sample ID trùng: {sample_id}")
        annotations[sample_id] = row
    if set(manifest) != set(annotations):
        missing = sorted(set(manifest) - set(annotations))
        extra = sorted(set(annotations) - set(manifest))
        raise ValueError(f"Manifest/annotation không khớp: thiếu={len(missing)}, thừa={len(extra)}")

    statuses = Counter(row.get("review_status") or "missing" for row in annotation_rows)
    source_labels = Counter(row.get("safety_label") or "UNLABELED" for row in annotation_rows)
    candidates = []
    exclusions = Counter()
    for sample_id, annotation in annotations.items():
        if annotation.get("review_status") != "keep":
            exclusions["review_status_" + str(annotation.get("review_status") or "missing")] += 1
            continue
        if not annotation.get("safety_label"):
            exclusions["keep_without_safety_label"] += 1
            continue
        try:
            label, reason = _normalize_label(annotation)
        except ValueError:
            exclusions["conflicting_or_unmappable_label"] += 1
            continue
        original = manifest[sample_id].get("captured_url")
        if not isinstance(original, str) or not original.strip():
            exclusions["missing_captured_url"] += 1
            continue
        candidates.append({"source_sample_id": sample_id, "manifest": manifest[sample_id],
                           "annotation": annotation, "normalized_label": label,
                           "label_mapping_reason": reason, "original_url": original.strip()})

    normalized = processor.process_batch([item["original_url"] for item in candidates])
    if len(normalized) != len(candidates):
        raise RuntimeError("Bộ chuẩn hóa URL trả sai số kết quả")
    valid = []
    for item, result in zip(candidates, normalized, strict=True):
        if result.get("error_reason"):
            exclusions["invalid_url"] += 1
            continue
        item.update({key: result[key] for key in ("normalized_url", "hostname", "registered_domain")})
        valid.append(item)

    labels_by_original_url = defaultdict(set)
    for item in valid:
        labels_by_original_url[item["original_url"]].add(item["normalized_label"])
    conflicts = {url for url, labels in labels_by_original_url.items() if len(labels) > 1}
    if conflicts:
        exclusions["conflicting_duplicate_url_samples"] += sum(
            item["original_url"] in conflicts for item in valid
        )
        valid = [item for item in valid if item["original_url"] not in conflicts]
    duplicate_counts = Counter(item["normalized_url"] for item in valid)
    duplicate_originals = Counter(item["original_url"] for item in valid)
    for item in valid:
        item["duplicate_source_sample_ids"] = sorted(
            other["source_sample_id"] for other in valid
            if other["original_url"] == item["original_url"]
        )
    return {
        "source_root": source_root, "dataset_root": dataset_root, "candidates": valid,
        "source_manifest_count": len(manifest_rows), "source_annotation_count": len(annotation_rows),
        "source_status_counts": dict(statuses), "source_label_counts": dict(source_labels),
        "exclusions": dict(exclusions),
        "duplicate_url_groups": sum(count > 1 for count in duplicate_counts.values()),
        "duplicate_sample_records": sum(max(0, count - 1) for count in duplicate_counts.values()),
        "duplicate_original_records": sum(max(0, count - 1) for count in duplicate_originals.values()),
    }


class _DOMBuilder(HTMLParser):
    """Build the small DOM shape consumed by the CQF/VRF review engines."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.visible = []
        self.structure = []
        self.links = []
        self.inputs = []
        self.forms = []
        self.buttons = []
        self.meta = []
        self.title_parts = []
        self.in_title = False
        self.hidden_depth = 0

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        self.structure.append({"tag": tag, "attrs": {key: value for key, value in values.items()
                                                       if key in ("id", "class", "type", "name", "role")}})
        if tag in ("script", "style", "noscript"):
            self.hidden_depth += 1
        if tag == "title":
            self.in_title = True
        if tag == "a":
            self.links.append({"text": "", "href": values.get("href", "")})
        if tag == "input":
            self.inputs.append({"type": values.get("type", "text"), "name": values.get("name", "")})
        if tag == "form":
            self.forms.append({"action": values.get("action", ""), "method": values.get("method", "")})
        if tag == "button":
            self.buttons.append({"text": ""})
        if tag == "meta":
            self.meta.append(values)

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript") and self.hidden_depth:
            self.hidden_depth -= 1
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        clean = " ".join(data.split())
        if not clean:
            return
        if self.in_title:
            self.title_parts.append(clean)
        if self.hidden_depth:
            return
        self.visible.append(clean)
        if self.links:
            self.links[-1]["text"] = (self.links[-1]["text"] + " " + clean).strip()
        if self.buttons:
            self.buttons[-1]["text"] = (self.buttons[-1]["text"] + " " + clean).strip()

    def result(self):
        return {"truncated": False, "title": " ".join(self.title_parts),
                "visible_text": " ".join(self.visible), "structure": self.structure,
                "links": self.links, "inputs": self.inputs, "forms": self.forms,
                "buttons": self.buttons, "meta": self.meta}


def _digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def _copy_artifact(source: Path, destination: Path, expected_hash: str | None = None) -> bool:
    if not source.is_file() or source.is_symlink() or source.stat().st_size > MAX_SOURCE_ARTIFACT_BYTES:
        return False
    source_hash = _digest(source)
    if expected_hash and source_hash.lower() != str(expected_hash).lower():
        raise ValueError(f"Checksum nguồn không khớp: {source.name}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_symlink():
        raise ValueError(f"Từ chối ghi artifact qua symlink: {destination}")
    if destination.is_file():
        if _digest(destination) == source_hash:
            return True
        raise ValueError(f"Artifact nhập trước đó khác nội dung: {destination}")
    fd, temporary = tempfile.mkstemp(prefix=".f0-import-", dir=destination.parent)
    try:
        with source.open("rb") as src, os.fdopen(fd, "wb") as dst:
            shutil.copyfileobj(src, dst, 1024 * 1024)
            dst.flush()
            os.fsync(dst.fileno())
        if _digest(Path(temporary)) != source_hash:
            raise IOError(f"Checksum không khớp sau khi copy: {source.name}")
        os.replace(temporary, destination)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return True


def _write_immutable(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError(f"Từ chối ghi artifact qua symlink: {path}")
    if path.exists():
        if path.read_bytes() != data:
            raise ValueError(f"Artifact nhập trước đó khác nội dung: {path}")
        return
    fd, temporary = tempfile.mkstemp(prefix=".f0-import-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _utc_timestamp(value) -> str:
    if not value:
        return utc_now()
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Capture timestamp F0 phải có múi giờ")
    return parsed.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _stage_artifacts(prepared: dict, artifact_root: Path) -> dict:
    root = Path(artifact_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    counts = Counter()
    for item in prepared["candidates"]:
        sample_id = item["source_sample_id"]
        source_dir = prepared["dataset_root"] / "samples" / sample_id
        relative = PurePosixPath("f0") / DATASET_VERSION / sample_id
        paths = {}
        for filename, output, key in (
            ("screenshot.png", "screenshot.png", "screenshot_path"),
            ("report.json", "source_report.json", "source_report_path"),
        ):
            source = source_dir / filename
            target = root.joinpath(*relative.parts, output)
            expected = item["manifest"].get(filename.removesuffix(".png").removesuffix(".json") + "_sha256")
            if _copy_artifact(source, target, expected):
                paths[key] = (relative / output).as_posix()
                counts[filename] += 1
            else:
                paths[key] = None
                counts[filename + "_missing"] += 1

        source_dom = source_dir / "dom.txt"
        html_target = root.joinpath(*relative.parts, "page.html")
        expected_dom = item["manifest"].get("dom_sha256")
        if _copy_artifact(source_dom, html_target, expected_dom):
            raw = source_dom.read_text(encoding="utf-8", errors="strict")
            parser = _DOMBuilder()
            parser.feed(raw)
            dom = parser.result()
            dom_target = root.joinpath(*relative.parts, "dom.json")
            text_target = root.joinpath(*relative.parts, "text.txt")
            dom_bytes = (json.dumps(dom, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            text_bytes = (dom["visible_text"] + "\n").encode("utf-8")
            for path, data in ((dom_target, dom_bytes), (text_target, text_bytes)):
                _write_immutable(path, data)
            paths.update({"html_path": (relative / "page.html").as_posix(),
                          "dom_path": (relative / "dom.json").as_posix(),
                          "text_path": (relative / "text.txt").as_posix()})
            counts["dom.txt"] += 1
            counts["dom.json"] += 1
            counts["text.txt"] += 1
        else:
            paths.update({"html_path": None, "dom_path": None, "text_path": None})
            counts["dom.txt_missing"] += 1
        item["stored_paths"] = paths
        report = paths.get("source_report_path")
        try:
            item["stored_report"] = json.loads(root.joinpath(*PurePosixPath(report).parts).read_text(encoding="utf-8")) if report else None
        except (OSError, UnicodeError, ValueError):
            item["stored_report"] = None
    return dict(counts)


def _capture_metadata(item: dict, collection_id: int) -> dict:
    annotation = item["annotation"]
    manifest = {key: value for key, value in item["manifest"].items()
                if "path" not in key.casefold() and "root" not in key.casefold()}
    manifest["sample_id"] = item["source_sample_id"]
    return {
        "capture_status": "IMPORTED",
        "navigation_status": manifest.get("http_status"),
        "navigation_success": isinstance(manifest.get("http_status"), int)
            and 200 <= manifest["http_status"] < 400,
        "evidence_quality": {"imported_source_evidence": True},
        "import": {
            "collection_id": collection_id,
            "source_name": SOURCE_NAME,
            "dataset_id": DATASET_ID,
            "dataset_version": DATASET_VERSION,
            "source_sample_id": item["source_sample_id"],
            "duplicate_source_sample_ids": item.get("duplicate_source_sample_ids", []),
            "source_label": annotation.get("safety_label"),
            "source_category_id": annotation.get("category_id"),
            "source_review_status": annotation.get("review_status"),
            "source_reviewed_at": annotation.get("reviewed_at"),
            "source_review_note": annotation.get("review_note") or "",
            "normalized_label": item["normalized_label"],
            "label_mapping_reason": item["label_mapping_reason"],
            "stage_label_provenance": {
                "A": {"label": "QUALITY", "source": "IMPORT", "rule": "F0 import default; CQF not run."},
                "B": {"label": "VN_RELEVANT", "source": "IMPORT", "rule": "F0 import default; VRF not run."},
                "C": {"label": item["normalized_label"], "source": "IMPORT",
                      "rule": item["label_mapping_reason"]},
            },
            "source_manifest": manifest,
            "source_report_path": item["stored_paths"].get("source_report_path"),
            "source_report": item.get("stored_report"),
            "source_screenshot_path": item["stored_paths"].get("screenshot_path"),
            "source_dom_path": item["stored_paths"].get("html_path"),
            "hostname": item["hostname"],
        },
    }


def _run_counts_from_candidates(prepared: dict) -> dict:
    labels = Counter(item["normalized_label"] for item in prepared["candidates"])
    return {"samples": len(prepared["candidates"]),
            "unique_urls": len({item["normalized_url"] for item in prepared["candidates"]}),
            "labels": {key: labels.get(key, 0) for key in ("PHISHING", "SAFE", "GAMBLING", "OTHER")}}


def _find_f0_collection(database: ResearchCoreDatabase) -> int | None:
    return ResearchCoreRepository(database).find_collection_by_type("F0")


def _apply_import_labels(repository: ResearchCoreRepository, sample_id: int,
                         normalized_label: str, source_id: str) -> None:
    defaults = (("A", "QUALITY"), ("B", "VN_RELEVANT"), ("C", normalized_label))
    for stage, label in defaults:
        current = repository.label(sample_id, stage)
        if current["label"] is not None:
            continue
        comment = f"IMPORT F0-v1 {source_id}: {label}"
        repository.set_label(sample_id, stage, label, comment, expected_updated_at=None)


def import_f0(source_root, database=MAIN_DATABASE, artifact_root=CAPTURE_ROOT, *,
              processor=None, dry_run=False):
    processor = processor or URLProcessor()
    prepared = _load_candidates(source_root, processor)
    counts = _run_counts_from_candidates(prepared)
    summary = {**counts, "source_manifest_count": prepared["source_manifest_count"],
               "source_annotation_count": prepared["source_annotation_count"],
               "source_status_counts": prepared["source_status_counts"],
               "source_label_counts": prepared["source_label_counts"],
               "exclusions": prepared["exclusions"],
               "duplicate_url_groups": prepared["duplicate_url_groups"],
               "duplicate_sample_records": prepared["duplicate_sample_records"],
               "duplicate_original_records": prepared["duplicate_original_records"]}
    if dry_run:
        return {**summary, "collection_id": None, "legacy_run_id": LEGACY_RUN_ID,
                "collection_name": "F0", "dry_run": True}

    database_path = Path(database).resolve()
    artifact_path = Path(artifact_root).resolve()
    artifact_path.mkdir(parents=True, exist_ok=True)
    db = ResearchCoreDatabase(database_path, artifact_path)
    repository = ResearchCoreRepository(db)
    coordinator = CollectionCoordinator(db, database_path.with_name(database_path.name + ".collection.lock"))
    try:
        if repository.collection_exists_by_type("F0"):
            raise ValueError(
                "F0 is a fixed historical Collection; importer refuses to append or resume it"
            )
        artifact_counts = _stage_artifacts(prepared, artifact_path)
        collection_id = coordinator.start(
            "F0", "F0", f"{SOURCE_NAME} · {DATASET_VERSION}",
            allow_initial_f0_import=True,
        )
        imported = 0
        skipped = 0
        errors = 0
        for item in prepared["candidates"]:
            original = item["original_url"]
            if not coordinator.reserve_original_url(collection_id, original):
                skipped += 1
                existing_sample_id = repository.sample_id_for_collection_original(
                    collection_id, original,
                )
                if existing_sample_id:
                    _apply_import_labels(repository, existing_sample_id, item["normalized_label"],
                                         item["source_sample_id"])
                continue
            paths = item["stored_paths"]
            if not paths.get("html_path") and not paths.get("dom_path"):
                if repository.sample_error_exists(collection_id, original, "IMPORT",
                                                  "MISSING_DOM_ARTIFACT"):
                    coordinator.release_original_url(collection_id, original)
                    skipped += 1
                else:
                    coordinator.record_capture(collection_id, original, error={
                        "error_stage": "IMPORT", "error_code": "MISSING_DOM_ARTIFACT",
                        "error_message": f"F0 sample {item['source_sample_id']} has no valid dom.txt artifact.",
                    })
                    errors += 1
                continue
            metadata = _capture_metadata(item, collection_id)
            metadata_path = (PurePosixPath("f0") / DATASET_VERSION /
                             item["source_sample_id"] / "metadata.json")
            metadata_file = artifact_path.joinpath(*metadata_path.parts)
            _write_immutable(metadata_file, (json.dumps(
                metadata, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
            sample = {
                "normalized_url": item["normalized_url"], "hostname": item["hostname"],
                "registered_domain": item.get("registered_domain"),
                "artifacts": {key: paths.get(key) for key in
                              ("html_path", "dom_path", "text_path", "screenshot_path")}
                    | {"metadata_path": metadata_path.as_posix()},
                "collected_at": _utc_timestamp(item["manifest"].get("capture_timestamp")),
            }
            sample_id = coordinator.record_capture(collection_id, original, sample=sample)
            _apply_import_labels(repository, sample_id, item["normalized_label"],
                                 item["source_sample_id"])
            imported += 1
        coordinator.finish(collection_id)
        return {**summary, "collection_id": collection_id, "dry_run": False,
                "artifact_counts": artifact_counts, "imported_samples": imported,
                "already_present_samples": skipped, "sample_errors": errors}
    except BaseException:
        if coordinator.active_collection_id is not None:
            for original in list(coordinator.in_progress_urls):
                coordinator.release_original_url(coordinator.active_collection_id, original)
            try:
                coordinator.finish(coordinator.active_collection_id)
            except (ValueError, RuntimeError):
                pass
        raise
    finally:
        repository.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Import labeled F0-v1 samples into ViPhish offline.")
    default_source_root = os.environ.get("VIPHISH_F0_SOURCE_ROOT")
    parser.add_argument("--source-root", type=Path,
                        default=Path(default_source_root) if default_source_root else None,
                        help="F0 dataset root (or set VIPHISH_F0_SOURCE_ROOT)")
    parser.add_argument("--database", type=Path, default=MAIN_DATABASE)
    parser.add_argument("--artifact-root", type=Path, default=CAPTURE_ROOT)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.source_root is None:
        parser.error("--source-root is required unless VIPHISH_F0_SOURCE_ROOT is set")
    print(json.dumps(import_f0(args.source_root, args.database, args.artifact_root,
                               dry_run=args.dry_run), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
