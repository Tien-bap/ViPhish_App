#!/usr/bin/env python3
"""Append verified SAFE agent-staging captures to the existing collection.

The importer is intentionally opt-in: default execution is a read-only dry run.
It never writes review labels, review history, ML data, or other collections.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
from zoneinfo import ZoneInfo

from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from backend.modules.collection.urlscan.tools.url_processor.processor import URLProcessor  # noqa: E402
from backend.paths import CAPTURE_ROOT, MAIN_DATABASE  # noqa: E402

TARGET_RUN = "trusted-safe-70139519d72b07b051950a37"
STAGING_ROOT = ROOT / "data/web_collection/agent_staging"
MANAGER_DB = ROOT / "data/viphish_app.db"
REPORT_ROOT = ROOT / "reports/safe_collection_plan"
CORE_ARTIFACTS = ("page.html", "dom.json", "text.txt", "screenshot.png")
APP_LIMITS = {"page.html": 32 * 1024 * 1024, "dom.json": 4 * 1024 * 1024,
              "text.txt": 4 * 1024 * 1024, "screenshot.png": 4 * 1024 * 1024}
ACTIVE_TASK_STATES = {"PENDING", "QUEUED", "STARTING", "RUNNING", "STOPPING", "PAUSING", "RESUMING"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def json_dump(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def row_hash(rows) -> str:
    digest = hashlib.sha256()
    for row in rows:
        digest.update(json_dump(list(row)).encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


def record_status(record: dict) -> str:
    return (record.get("agent_review_status") or record.get("agent_capture_status")
            or record.get("capture_status") or record.get("collector_status") or record.get("status") or "MISSING")


def read_staging():
    records = []
    source_files = []
    manifests = sorted(STAGING_ROOT.glob("*/manifest.json"))
    if not manifests:
        raise RuntimeError(f"Không tìm thấy manifest trong {STAGING_ROOT}")
    for manifest_path in manifests:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("collection_id_target") != TARGET_RUN:
            continue
        run_root = manifest_path.parent.resolve(strict=True)
        manifest_sha = sha256_file(manifest_path)
        report_path = run_root / "quality_report.json"
        report_sha = sha256_file(report_path) if report_path.is_file() else None
        source_files.append({
            "run_id": manifest.get("run_id"),
            "manifest_path": manifest_path.relative_to(ROOT).as_posix(),
            "manifest_sha256": manifest_sha,
            "quality_report_path": report_path.relative_to(ROOT).as_posix() if report_path.is_file() else None,
            "quality_report_sha256": report_sha,
        })
        for index, raw in enumerate(manifest.get("captures", [])):
            record = dict(raw)
            record["_run_root"] = run_root
            record["_run_id"] = manifest.get("run_id")
            record["_manifest_path"] = manifest_path
            record["_manifest_sha256"] = manifest_sha
            record["_row_index"] = index
            records.append(record)
    if not source_files:
        raise RuntimeError(f"Không có manifest thuộc collection {TARGET_RUN}")
    return records, source_files


def safe_source_file(record: dict, artifact_name: str):
    relative = (record.get("artifact_paths") or {}).get(artifact_name)
    if not isinstance(relative, str) or not relative:
        return None
    run_root: Path = record["_run_root"]
    candidate = run_root / relative
    if candidate.is_symlink():
        raise ValueError(f"Symlink bị từ chối: {relative}")
    resolved = candidate.resolve(strict=True)
    if not resolved.is_relative_to(run_root):
        raise ValueError(f"Artifact ra ngoài thư mục staging: {relative}")
    cursor = candidate.parent
    while cursor != run_root and cursor != cursor.parent:
        if cursor.is_symlink():
            raise ValueError(f"Đường dẫn qua symlink bị từ chối: {relative}")
        cursor = cursor.parent
    return resolved


def validate_artifacts(record: dict):
    paths = record.get("artifact_paths") or {}
    expected_hashes = record.get("artifact_hashes") or {}
    verified = {}
    for name in CORE_ARTIFACTS:
        path = safe_source_file(record, name)
        if not path:
            return None, f"thiếu {name}"
        size = path.stat().st_size
        if size <= 0:
            return None, f"artifact rỗng: {name}"
        if size > APP_LIMITS[name]:
            return None, f"artifact vượt giới hạn app: {name} ({size} byte)"
        actual = sha256_file(path)
        if actual != expected_hashes.get(name):
            return None, f"SHA-256 không khớp: {name}"
        if name == "screenshot.png":
            try:
                with Image.open(path) as image:
                    image.verify()
            except Exception as exc:
                return None, f"PNG không giải mã được: {exc}"
        verified[name] = {"source": path, "sha256": actual, "size_bytes": size}
    # original.html is supplemental evidence and is preserved when its hash is recorded.
    if paths.get("original.html"):
        try:
            original = safe_source_file(record, "original.html")
            expected = expected_hashes.get("original.html")
            actual = sha256_file(original)
            if not expected or actual != expected:
                return None, "SHA-256 không khớp: original.html"
            verified["original.html"] = {"source": original, "sha256": actual,
                                         "size_bytes": original.stat().st_size}
        except Exception as exc:
            return None, f"original.html không hợp lệ: {exc}"
    return verified, None


def classify(records):
    urls = [record.get("requested_url") for record in records]
    if any(not isinstance(url, str) or not url.strip() for url in urls):
        raise RuntimeError("Manifest có requested_url trống hoặc sai kiểu")
    normalized_rows = URLProcessor().process_batch(urls)
    for record, result in zip(records, normalized_rows):
        if result.get("error_reason"):
            raise RuntimeError(f"URL không hợp lệ ở {record['_run_id']} row {record['_row_index']}: {result['error_reason']}")
        normalized = result.get("normalized_url") or result.get("normalized") or result.get("url")
        if not normalized:
            raise RuntimeError(f"URL chưa chuẩn hóa được: {record.get('requested_url')}")
        record["_normalized_url"] = normalized
        record["_url_info"] = result

    grouped = defaultdict(list)
    status_counts = Counter()
    for record in records:
        status = record_status(record)
        status_counts[status] += 1
        if status in ("CAPTURED_USABLE", "CAPTURED_PARTIAL"):
            grouped[record["_normalized_url"]].append(record)

    by_url = {}
    classifications = []
    for normalized, group in grouped.items():
        eligible_rows = []
        row_outcomes = {}
        for record in group:
            status = record_status(record)
            if status == "CAPTURED_PARTIAL" and record.get("captured_content_bearing") is not True:
                row_outcomes[id(record)] = "EXCLUDED_PARTIAL_NO_SUBSTANTIVE_CONTENT"
                continue
            verified, error = validate_artifacts(record)
            if error:
                row_outcomes[id(record)] = "EXCLUDED_ARTIFACT_INVALID: " + error
                continue
            record["_verified_artifacts"] = verified
            eligible_rows.append(record)
            row_outcomes[id(record)] = "ELIGIBLE_SOURCE_CAPTURE"
        # Prefer the capture explicitly marked usable; otherwise keep a content-bearing partial.
        eligible_rows.sort(key=lambda row: record_status(row) == "CAPTURED_USABLE", reverse=True)
        chosen = eligible_rows[0] if eligible_rows else None
        if chosen:
            by_url[normalized] = chosen
            for record in group:
                if record is not chosen and row_outcomes.get(id(record)) == "ELIGIBLE_SOURCE_CAPTURE":
                    row_outcomes[id(record)] = "DUPLICATE_SOURCE_URL_CAPTURE"
        for record in group:
            classifications.append({"run_id": record["_run_id"],
                "candidate_id": record.get("candidate_id"),
                "candidate_key": record.get("candidate_key"),
                "site": record.get("site") or record.get("brand"),
                "requested_url": record.get("requested_url"),
                "normalized_url": normalized,
                "capture_status": record_status(record),
                "captured_content_bearing": record.get("captured_content_bearing"),
                "outcome": row_outcomes[id(record)],
                "reason": record.get("agent_review_reason") or record.get("capture_status_reason")
                          or record.get("capture_status_reason")})
    for record in records:
        if record_status(record) not in ("CAPTURED_USABLE", "CAPTURED_PARTIAL"):
            classifications.append({"run_id": record["_run_id"],
                "candidate_id": record.get("candidate_id"),
                "candidate_key": record.get("candidate_key"),
                "site": record.get("site") or record.get("brand"),
                "requested_url": record.get("requested_url"),
                "normalized_url": record["_normalized_url"],
                "capture_status": record_status(record),
                "captured_content_bearing": record.get("captured_content_bearing"),
                "outcome": "EXCLUDED_STATUS_NOT_USABLE_OR_PARTIAL",
                "reason": record.get("agent_review_reason") or record.get("capture_status_reason")})
    return by_url, status_counts, classifications


def database_snapshot(conn: sqlite3.Connection, include_state=False):
    run = conn.execute("SELECT run_id,source,status,metadata FROM collection_runs WHERE run_id=?", (TARGET_RUN,)).fetchone()
    if not run:
        raise RuntimeError(f"Collection đích không tồn tại: {TARGET_RUN}")
    if run[1] != "trusted_safe" or run[2] != "FINISHED":
        raise RuntimeError(f"Collection đích sai source/status: {run[1]}/{run[2]}")
    members = conn.execute("""SELECT count(DISTINCT url_id) FROM url_scans WHERE run_id=?""", (TARGET_RUN,)).fetchone()[0]
    completions = [tuple(row) for row in conn.execute("""SELECT evaluation_stage,completed,completed_at
        FROM review_stage_completions WHERE collection_run_id=? ORDER BY evaluation_stage""", (TARGET_RUN,))]
    labels = [tuple(row) for row in conn.execute("""SELECT collection_run_id,sample_id,stage,label,source,updated_at
        FROM review_labels WHERE collection_run_id=? ORDER BY sample_id,stage""", (TARGET_RUN,))]
    history = [tuple(row) for row in conn.execute("""SELECT id,collection_run_id,sample_id,stage,old_label,new_label,source,changed_at,source_event_id
        FROM review_label_history WHERE collection_run_id=? ORDER BY id""", (TARGET_RUN,))]
    return {"collection_run": dict(zip(("run_id", "source", "status", "metadata"), run)),
        "member_count": members, "stage_completions": completions,
        "review_labels_count": len(labels), "review_labels_sha256": row_hash(labels),
        "review_history_count": len(history), "review_history_sha256": row_hash(history)}


def active_tasks():
    if not MANAGER_DB.is_file():
        return []
    with closing(sqlite3.connect(f"file:{MANAGER_DB}?mode=ro", uri=True, timeout=5)) as conn:
        conn.row_factory = sqlite3.Row
        active = []
        for row in conn.execute("SELECT id,kind,status,pid FROM tasks"):
            if str(row["status"]).upper() in ACTIVE_TASK_STATES:
                active.append(dict(row))
        if "reviewer_cq_runs" in {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}:
            for row in conn.execute("SELECT id,status FROM reviewer_cq_runs WHERE upper(status) IN ('RUNNING','QUEUED','STARTING')"):
                active.append({"id": row[0], "kind": "reviewer_cq", "status": row[1]})
        return active


def make_cycle_id(by_url, source_files):
    seed = {"target": TARGET_RUN,
            "source_files": [{"run_id": row["run_id"], "manifest_sha256": row["manifest_sha256"]}
                             for row in source_files],
            "urls": sorted(by_url)}
    return "capture-agent-staging-" + hashlib.sha256(json_dump(seed).encode()).hexdigest()[:20]


def copy_no_overwrite(source: Path, destination: Path, expected_sha: str):
    destination.parent.mkdir(parents=True, exist_ok=True)
    root = Path(CAPTURE_ROOT).resolve()
    if destination.is_symlink() or not destination.resolve().is_relative_to(root):
        raise RuntimeError(f"Đường dẫn artifact đích không an toàn: {destination}")
    if destination.exists():
        if destination.is_file() and sha256_file(destination) == expected_sha:
            return False
        raise RuntimeError(f"Không ghi đè artifact đích đã tồn tại/khác hash: {destination}")
    fd, temp_name = tempfile.mkstemp(prefix=".agent-staging-", dir=destination.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as out, source.open("rb") as inp:
            shutil.copyfileobj(inp, out, 4 * 1024 * 1024)
            out.flush()
            os.fsync(out.fileno())
        if sha256_file(temp) != expected_sha:
            raise RuntimeError(f"Hash thay đổi khi copy: {source}")
        # Hard-link gives atomic no-clobber publication on the same filesystem.
        os.link(temp, destination)
        return True
    finally:
        temp.unlink(missing_ok=True)


def publish_artifacts(by_url, cycle_id):
    published = {}
    for normalized, record in by_url.items():
        path_key = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:24]
        relative_dir = Path("agent_staging_import") / cycle_id / path_key
        absolute_dir = Path(CAPTURE_ROOT) / relative_dir
        artifact_paths = {}
        created = []
        for name, info in record["_verified_artifacts"].items():
            destination = absolute_dir / name
            was_created = copy_no_overwrite(info["source"], destination, info["sha256"])
            if was_created:
                created.append(destination)
            artifact_paths[name] = (relative_dir / name).as_posix()
        published[normalized] = {"relative_dir": relative_dir.as_posix(),
            "paths": artifact_paths,
            "hashes": {name: info["sha256"] for name, info in record["_verified_artifacts"].items()},
            "sizes": {name: info["size_bytes"] for name, info in record["_verified_artifacts"].items()},
            "created_paths": created}
    return published


def backup_database(database: Path, backup_path: Path):
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    if backup_path.exists():
        raise RuntimeError(f"Backup đã tồn tại, không ghi đè: {backup_path}")
    source = sqlite3.connect(f"file:{database.resolve()}?mode=ro", uri=True, timeout=10)
    destination = sqlite3.connect(str(backup_path), timeout=30)
    try:
        source.backup(destination, pages=4096, sleep=0.05)
        destination.commit()
    finally:
        destination.close()
        source.close()
    with closing(sqlite3.connect(f"file:{backup_path.resolve()}?mode=ro", uri=True, timeout=30)) as check:
        quick = check.execute("PRAGMA quick_check").fetchone()[0]
        if quick != "ok":
            raise RuntimeError(f"Backup quick_check lỗi: {quick}")
        fk_errors = check.execute("PRAGMA foreign_key_check").fetchmany(20)
        if fk_errors:
            raise RuntimeError(f"Backup có vi phạm foreign key: {fk_errors[:3]}")
    return {"path": backup_path.relative_to(ROOT).as_posix(),
        "size_bytes": backup_path.stat().st_size,
        "sha256": sha256_file(backup_path),
        "quick_check": "ok", "foreign_key_check": "ok"}


def current_import_state(conn, cycle_id):
    row = conn.execute("SELECT run_id,source,status,started_at,finished_at,metadata FROM collection_runs WHERE run_id=?",
                       (cycle_id,)).fetchone()
    if not row:
        return None
    return dict(zip(("run_id", "source", "status", "started_at", "finished_at", "metadata"), row))


def execute_import(database: Path, by_url, published, cycle_id, preflight):
    active = active_tasks()
    if active:
        raise RuntimeError(f"Phát hiện task đang chạy trước khi ghi: {active}")
    now = utc_now()
    conn = sqlite3.connect(database, timeout=15)
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=15000")
    try:
        conn.execute("BEGIN IMMEDIATE")
        if active_tasks():
            raise RuntimeError("Task Manager có task mới đang chạy; hủy transaction")
        snapshot = database_snapshot(conn)
        if snapshot["collection_run"]["source"] != "trusted_safe":
            raise RuntimeError("Collection đích thay đổi source trong khi chuẩn bị import")
        if snapshot["member_count"] != preflight["member_count"]:
            raise RuntimeError(f"Membership thay đổi sau preflight ({preflight['member_count']} -> {snapshot['member_count']}); hủy để lập lại kế hoạch")
        if snapshot["review_labels_sha256"] != preflight["review_labels_sha256"] or snapshot["review_history_sha256"] != preflight["review_history_sha256"]:
            raise RuntimeError("Review label/history thay đổi sau preflight; hủy để tránh xung đột review")
        if snapshot["stage_completions"] != preflight["stage_completions"]:
            raise RuntimeError("Trạng thái hoàn tất Stage A/B thay đổi sau preflight; hủy để tránh xung đột review")
        if current_import_state(conn, cycle_id):
            conn.rollback()
            return {"idempotent_noop": True, "capture_cycle_id": cycle_id,
                    "current": current_import_state(conn, cycle_id)}

        url_rows = {}
        additions = []
        for normalized, record in by_url.items():
            url = conn.execute("SELECT id,original_url FROM urls WHERE normalized_url=?", (normalized,)).fetchone()
            if url is None:
                info = record["_url_info"]
                cur = conn.execute("""INSERT INTO urls(original_url,normalized_url,hostname,registered_domain)
                    VALUES(?,?,?,?)""", (record["requested_url"], normalized,
                    info.get("hostname") or info.get("host"),
                    info.get("registered_domain") or info.get("registeredDomain")))
                url_id = cur.lastrowid
                original_url = record["requested_url"]
                is_new_url = True
            else:
                url_id, original_url = url
                is_new_url = False
            existing = conn.execute("SELECT 1 FROM url_scans WHERE run_id=? AND url_id=? LIMIT 1",
                                    (TARGET_RUN, url_id)).fetchone()
            if existing:
                raise RuntimeError(f"URL đã có membership trong collection sau preflight: {normalized}")
            url_rows[normalized] = (url_id, original_url, is_new_url)
            additions.append(normalized)

        status_counts = Counter("SUCCESS" if record_status(by_url[url]) == "CAPTURED_USABLE" else "PARTIAL"
                                for url in additions)
        artifact_counts = Counter()
        for normalized in additions:
            for name in published[normalized]["paths"]:
                artifact_counts[name] += 1
        run_metadata = {
            "collection_run": TARGET_RUN,
            "capture_id": cycle_id,
            "phase": "AGENT-STAGING-IMPORT",
            "agent_staging_import": True,
            "import_version": 1,
            "source_staging_runs": sorted({by_url[url]["_run_id"] for url in additions}),
            "selected": len(additions), "completed": len(additions),
            "capture_count": len(additions), "new_url_count": sum(url_rows[url][2] for url in additions),
            "new_membership_count": len(additions),
            "capture_status_counts": dict(status_counts),
            "artifact_counts": dict(artifact_counts),
            "created_at": now,
        }
        conn.execute("""INSERT INTO collection_runs(run_id,source,started_at,finished_at,status,metadata)
            VALUES(?, 'playwright-capture', ?, ?, 'FINISHED', ?)""",
            (cycle_id, now, now, json_dump(run_metadata)))

        imported = []
        for normalized in additions:
            record = by_url[normalized]
            url_id, original_url, is_new_url = url_rows[normalized]
            artifact = published[normalized]
            final_url = record.get("final_url") or record.get("requested_url")
            source_artifacts = {}
            for name, info in record["_verified_artifacts"].items():
                source_artifacts[name] = {
                    "path": (record["_run_root"] / (record.get("artifact_paths") or {})[name]).relative_to(ROOT).as_posix(),
                    "sha256": info["sha256"], "size_bytes": info["size_bytes"],
                }
            metadata = {
                "capture_cycle": cycle_id,
                "capture_cycle_id": cycle_id,
                "collection_run": TARGET_RUN,
                "collection_run_id": TARGET_RUN,
                "source": "agent_staging_import",
                "source_staging_run": record["_run_id"],
                "source_manifest_path": record["_manifest_path"].relative_to(ROOT).as_posix(),
                "source_manifest_sha256": record["_manifest_sha256"],
                "source_candidate_id": record.get("candidate_id"),
                "source_candidate_key": record.get("candidate_key"),
                "source_sample_id": record.get("sample_id"),
                "source_site": record.get("site") or record.get("brand"),
                "requested_function": record.get("requested_function"),
                "official_source_evidence": record.get("official_source_evidence"),
                "original_url": original_url,
                "requested_url": record.get("requested_url"),
                "final_url": final_url,
                "registered_domain": record["_url_info"].get("registered_domain") or record["_url_info"].get("registeredDomain"),
                "hostname": record["_url_info"].get("hostname") or record["_url_info"].get("host"),
                "staging_capture_status": record_status(record),
                "staging_capture_reason": record.get("agent_review_reason") or record.get("capture_status_reason"),
                "captured_content_bearing": record.get("captured_content_bearing"),
                "source_capture_timestamp": record.get("finished_at") or record.get("captured_at"),
                "source_artifacts": source_artifacts,
                "artifact_hashes": artifact["hashes"],
                "artifact_sizes": artifact["sizes"],
                "artifact_directory": artifact["relative_dir"],
                "text_path": artifact["paths"]["text.txt"],
                "capture_status": "SUCCESS" if record_status(record) == "CAPTURED_USABLE" else "PARTIAL",
                "imported_at": now,
                "review_status": "NOT_REVIEWED",
                "stage_labels": {},
                "stage_d_include_automatic": False,
            }
            scan_metadata = {"source": "agent_staging_import", "collection_run": TARGET_RUN,
                "capture_cycle": cycle_id, "source_staging_run": record["_run_id"],
                "source_candidate_id": record.get("candidate_id"), "imported_at": now}
            scan_uuid = "agent-staging:" + hashlib.sha256((record["_run_id"] + "\0" + normalized).encode()).hexdigest()[:40]
            conn.execute("""INSERT INTO url_scans(url_id,run_id,scan_uuid,scan_time,task_url,page_url,metadata)
                VALUES(?,?,?,?,?,?,?)""", (url_id, TARGET_RUN, scan_uuid, now,
                record.get("requested_url"), final_url, json_dump(scan_metadata)))
            conn.execute("""INSERT INTO web_captures(url_id,capture_status,captured_at,final_url,
                html_path,dom_path,screenshot_path,metadata) VALUES(?,?,?,?,?,?,?,?)""",
                (url_id, metadata["capture_status"], record.get("finished_at") or record.get("captured_at") or now,
                 final_url, artifact["paths"]["page.html"], artifact["paths"]["dom.json"],
                 artifact["paths"]["screenshot.png"], json_dump(metadata)))
            imported.append({"url_id": url_id, "normalized_url": normalized,
                "site": metadata["source_site"], "source_staging_run": record["_run_id"],
                "candidate_id": record.get("candidate_id"), "capture_status": metadata["capture_status"],
                "artifact_paths": artifact["paths"], "artifact_hashes": artifact["hashes"],
                "artifact_sizes": artifact["sizes"], "new_url_record": is_new_url})

        # Reopen A/B queues for the newly added unlabeled members. Existing per-sample labels/history stay untouched.
        completion_before = [tuple(row) for row in conn.execute("""SELECT evaluation_stage,completed,completed_at
            FROM review_stage_completions WHERE collection_run_id=? ORDER BY evaluation_stage""", (TARGET_RUN,))]
        conn.execute("""UPDATE review_stage_completions SET completed=0,completed_at=NULL
            WHERE collection_run_id=? AND evaluation_stage IN ('QUALITY','VIETNAM')""", (TARGET_RUN,))

        post_tx = database_snapshot(conn)
        if post_tx["member_count"] != snapshot["member_count"] + len(additions):
            raise RuntimeError(f"Membership count không đúng trong transaction: {snapshot['member_count']} -> {post_tx['member_count']}")
        if post_tx["review_labels_sha256"] != snapshot["review_labels_sha256"] or post_tx["review_history_sha256"] != snapshot["review_history_sha256"]:
            raise RuntimeError("Phát hiện thay đổi nhãn/lịch sử review trong transaction")
        conn.commit()
        return {"idempotent_noop": False, "capture_cycle_id": cycle_id,
            "imported": imported, "pre_import": snapshot, "post_transaction": post_tx,
            "completion_before": completion_before, "added_count": len(imported),
            "status_counts": dict(status_counts), "artifact_counts": dict(artifact_counts)}
    except BaseException:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def write_json_atomic(path: Path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temp, path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=Path(MAIN_DATABASE))
    parser.add_argument("--execute", action="store_true", help="Tạo backup rồi thực hiện import")
    parser.add_argument("--backup-dir", type=Path, help="Thư mục backup; mặc định tự tạo trong data/backups")
    parser.add_argument("--report-json", type=Path, default=REPORT_ROOT / "trusted_safe_staging_import_manifest.json")
    args = parser.parse_args()
    database = args.database.resolve()
    records, source_files = read_staging()
    by_url, status_counts, classifications = classify(records)
    cycle_id = make_cycle_id(by_url, source_files)
    if not database.is_file():
        raise RuntimeError(f"Không tìm thấy database: {database}")
    if active_tasks():
        raise RuntimeError(f"Có task manager/review đang chạy: {active_tasks()}")
    with closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True, timeout=10)) as conn:
        conn.row_factory = sqlite3.Row
        preflight = database_snapshot(conn)
        existing = {row[0] for row in conn.execute("""SELECT u.normalized_url FROM urls u JOIN url_scans s
            ON s.url_id=u.id WHERE s.run_id=?""", (TARGET_RUN,))}
        db_urls = {row[0] for row in conn.execute("SELECT normalized_url FROM urls")}
    already_target = sorted(set(by_url) & existing)
    new_to_target = sorted(set(by_url) - existing)
    already_elsewhere = sorted((set(by_url) & db_urls) - existing)
    for item in classifications:
        if item["outcome"] == "ELIGIBLE_SOURCE_CAPTURE":
            item["outcome"] = "SKIPPED_ALREADY_IN_TARGET" if item["normalized_url"] in existing else "SELECTED_FOR_IMPORT"
    summary = {
        "target_collection_run": TARGET_RUN,
        "target_collection_name": "TRUSTED SAFE COLLECTION",
        "capture_cycle_id": cycle_id,
        "source_runs": [row["run_id"] for row in source_files],
        "source_files": source_files,
        "attempt_record_count": len(records),
        "capture_status_row_counts": dict(status_counts),
        "usable_partial_rows": sum(status_counts[s] for s in ("CAPTURED_USABLE", "CAPTURED_PARTIAL")),
        "unique_usable_partial_urls": len({row["_normalized_url"] for row in records
            if record_status(row) in ("CAPTURED_USABLE", "CAPTURED_PARTIAL")}),
        "duplicate_source_url_attempts_collapsed": sum(status_counts[s] for s in ("CAPTURED_USABLE", "CAPTURED_PARTIAL"))
            - len({row["_normalized_url"] for row in records if record_status(row) in ("CAPTURED_USABLE", "CAPTURED_PARTIAL")}),
        "unique_quality_gate_urls": len(by_url),
        "quality_gate_existing_in_target": len(already_target),
        "quality_gate_missing_target_membership": len(new_to_target),
        "quality_gate_urls_existing_in_other_collection_only": len(already_elsewhere),
        "partial_urls_selected": sum(record_status(record) == "CAPTURED_PARTIAL" for record in by_url.values()),
        "collection_members_before": preflight["member_count"],
        "review_labels_before": preflight["review_labels_count"],
        "review_labels_sha256_before": preflight["review_labels_sha256"],
        "review_history_before": preflight["review_history_count"],
        "review_history_sha256_before": preflight["review_history_sha256"],
        "stage_completions_before": preflight["stage_completions"],
        "campaign_checkpoint": {"candidates_processed": 500, "useful_unique_checkpoint": 270,
                                "target_useful_unique": 300, "remaining_to_old_target": 30},
        "records": classifications,
    }
    if args.execute:
        timestamp = datetime.now(ZoneInfo("Asia/Bangkok")).strftime("%Y%m%dT%H%M%S%z")
        backup_dir = args.backup_dir or (ROOT / "data/backups" / f"trusted_safe_agent_staging_{timestamp}")
        backup_path = backup_dir / "viphish_pre_import.sqlite3"
        with closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True, timeout=10)) as conn:
            conn.row_factory = sqlite3.Row
            existing_cycle = current_import_state(conn, cycle_id)
            if existing_cycle:
                report_path = args.report_json.resolve()
                current_snapshot = database_snapshot(conn)
                prior_report = None
                if report_path.is_file():
                    try:
                        prior_report = json.loads(report_path.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError):
                        prior_report = None
                # An idempotent re-run must not replace the original import's
                # before/after evidence with a new preflight snapshot. Preserve
                # the first execution report and append this verification.
                if isinstance(prior_report, dict) and prior_report.get("backup"):
                    prior_report["idempotence_check"] = {
                        "idempotent_noop": True,
                        "capture_cycle_id": cycle_id,
                        "added_count": 0,
                        "current": existing_cycle,
                        "current_snapshot": current_snapshot,
                        "verified_at": datetime.now(timezone.utc).isoformat(),
                    }
                    write_json_atomic(report_path, prior_report)
                    print(json.dumps({"mode": "execute-idempotent-noop",
                        "capture_cycle_id": cycle_id, "imported": 0,
                        "membership": current_snapshot["member_count"],
                        "report_json": str(report_path)}, ensure_ascii=False, indent=2))
                    return
                summary["execution"] = {"idempotent_noop": True, "capture_cycle_id": cycle_id,
                    "current": existing_cycle, "added_count": 0}
                summary["post_import"] = current_snapshot
                summary["mode"] = "execute-idempotent-noop"
                summary["duplicate_source_url_attempts_collapsed"] = summary["usable_partial_rows"] - summary["unique_usable_partial_urls"]
                write_json_atomic(report_path, summary)
                print(json.dumps({"mode": summary["mode"], "capture_cycle_id": cycle_id,
                    "imported": 0, "membership": summary["post_import"]["member_count"],
                    "report_json": str(report_path)}, ensure_ascii=False, indent=2))
                return
        summary["backup"] = backup_database(database, backup_path)
        # Re-check selected sources against the manifest hashes just before publishing artifacts.
        for source in source_files:
            path = ROOT / source["manifest_path"]
            if sha256_file(path) != source["manifest_sha256"]:
                raise RuntimeError(f"Manifest thay đổi sau preflight: {path}")
        import_candidates = {url: by_url[url] for url in new_to_target}
        published = publish_artifacts(import_candidates, cycle_id)
        try:
            result = execute_import(database, import_candidates, published, cycle_id, preflight)
        except BaseException:
            # Remove only files this invocation created if its DB transaction did not commit.
            for item in published.values():
                for created in item["created_paths"]:
                    created.unlink(missing_ok=True)
                directories = {path.parent for path in item["created_paths"]}
                for directory in sorted(directories, key=lambda value: len(value.parts), reverse=True):
                    try:
                        directory.rmdir()
                    except OSError:
                        pass
            raise
        summary["execution"] = result
        with closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True, timeout=10)) as conn:
            conn.row_factory = sqlite3.Row
            summary["post_import"] = database_snapshot(conn)
            summary["post_import_capture_rows"] = [dict(row) for row in conn.execute("""SELECT cp.capture_status,count(*) n
                FROM web_captures cp WHERE json_extract(cp.metadata,'$.capture_cycle')=? GROUP BY cp.capture_status""",
                (cycle_id,)).fetchall()]
            if not result.get("idempotent_noop"):
                sample_ids = [item["url_id"] for item in result["imported"]]
                placeholders = ",".join("?" for _ in sample_ids)
                summary["new_sample_review_label_count"] = conn.execute(
                    f"SELECT count(*) FROM review_labels WHERE collection_run_id=? AND sample_id IN ({placeholders})",
                    [TARGET_RUN, *sample_ids]).fetchone()[0]
                summary["new_sample_review_history_count"] = conn.execute(
                    f"SELECT count(*) FROM review_label_history WHERE collection_run_id=? AND sample_id IN ({placeholders})",
                    [TARGET_RUN, *sample_ids]).fetchone()[0]
        write_json_atomic(args.report_json.resolve(), summary)
        print(json.dumps({"mode": "execute", "capture_cycle_id": cycle_id,
            "backup": summary["backup"], "imported": result.get("added_count", 0),
            "membership_before": preflight["member_count"],
            "membership_after": summary["post_import"]["member_count"],
            "partial_imported": result.get("status_counts", {}).get("PARTIAL", 0),
            "labels_preserved": summary["post_import"]["review_labels_sha256"] == preflight["review_labels_sha256"],
            "history_preserved": summary["post_import"]["review_history_sha256"] == preflight["review_history_sha256"],
            "report_json": str(args.report_json.resolve())}, ensure_ascii=False, indent=2))
    else:
        summary["mode"] = "dry-run"
        print(json.dumps({k: summary[k] for k in (
            "target_collection_run", "capture_cycle_id", "source_runs", "attempt_record_count",
            "capture_status_row_counts", "usable_partial_rows", "unique_usable_partial_urls",
            "unique_quality_gate_urls", "quality_gate_existing_in_target",
            "quality_gate_missing_target_membership", "quality_gate_urls_existing_in_other_collection_only",
            "partial_urls_selected", "collection_members_before", "review_labels_before",
            "review_history_before", "stage_completions_before", "duplicate_source_url_attempts_collapsed",
            "campaign_checkpoint")}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise
