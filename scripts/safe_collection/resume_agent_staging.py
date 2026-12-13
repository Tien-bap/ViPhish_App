#!/usr/bin/env python3
"""Resume a SAFE agent-staging run without touching ViPhish production data.

This deliberately supports only appending to an existing, interrupted staging
manifest. It uses the hardened Playwright collector and writes one atomic record
after each candidate so an interrupted run can be audited and resumed safely.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import json
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from backend.modules.collection.playwright.artifacts import Bundle  # noqa: E402
from backend.modules.collection.playwright.collector import PlaywrightCollector  # noqa: E402
from backend.modules.collection.playwright.network import Broker, target  # noqa: E402
from backend.modules.collection.playwright.safe_storage import (  # noqa: E402
    _atomic_json,
    redact_text,
    redact_url,
    sanitize_artifact,
    sanitize_html,
    publish_safe_bundle,
)
from backend.modules.collection.playwright.quality import screenshot_diagnostics  # noqa: E402
from scripts.safe_collection.collect import (  # noqa: E402
    _capture_status,
    _extract_forms,
    _relative_paths,
    _url_features,
    _validate_artifacts,
)
from backend.repositories.ml_artifacts import html_profile  # noqa: E402

RUN_ID = "agent-diversity-20261209-09a813db1219"
STAGING_ROOT = ROOT / "data/web_collection/agent_staging"
RUN_DIR = STAGING_ROOT / RUN_ID
PLAN_CONFIG = ROOT / "reports/safe_collection_plan/trusted_safe_collection_config.json"
PRODUCTION_MANIFEST = ROOT / "reports/safe_collection_plan/trusted_safe_capture_manifest.csv"
STATUSES = ("CAPTURED_USABLE", "CAPTURED_PARTIAL", "FAILED", "CHALLENGE")
# These defaults cover the interrupted #16 run. New manifests can override the
# baseline through their `cumulative_before` and `resume_base_attempt_count` fields.
CUMULATIVE_BASE_CANDIDATES = 459
CUMULATIVE_BASE_USEFUL = 254
CHALLENGE_TEXT = re.compile(
    r"captcha|recaptcha|hcaptcha|verify you are human|are you human|robot check|"
    r"security challenge|unusual traffic|access denied|browser verification",
    re.IGNORECASE,
)

OFFICIAL_SOURCES = {
    "VD013": "https://www.sunphuquocairways.com/vn/vi/ticket-info/booking-information/booking-instruction",
    "VD014": "https://www.vietnamairlines.com/content/dam/legacy-site-assets/FilesDownload/coditions%20of%20carriage-%20-final-20jun24.pdf",
    "VD015": "https://www.homecredit.vn/",
    "VD016": "https://www.fecredit.com.vn/ve-chung-toi/",
    "VD017": "https://shinhanfinance.com.vn/en/news/post/104313/how-to-know-the-reliability-of-a-credit-institution",
    "VD018": "https://tuyendung.mcredit.com.vn/",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def write_text_atomic(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with temporary.open("x", encoding="utf-8", newline="") as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def candidate_roster() -> list[dict]:
    raw = read_json(RUN_DIR / "candidates.json")["candidates"]
    return [{**candidate, "candidate_key": candidate.get("candidate_key") or f"VD{index:03d}"}
            for index, candidate in enumerate(raw, 1)]


def canonical_url(value: str) -> str:
    parsed = urlsplit(value.strip())
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("candidate URL must be an absolute HTTP(S) URL")
    host = parsed.hostname.lower().rstrip(".")
    if parsed.username or parsed.password:
        raise ValueError("candidate URL cannot contain credentials")
    return f"{parsed.scheme.lower()}://{host}{parsed.path or '/'}" + (f"?{parsed.query}" if parsed.query else "")


def host_in_domain(url: str, domain: str) -> bool:
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    domain = domain.lower().rstrip(".")
    return host == domain or host.endswith("." + domain)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def relative(path: Path) -> str:
    return path.resolve().relative_to(RUN_DIR.resolve()).as_posix()


def existing_candidate_sets(candidates: list[dict], manifest: dict) -> tuple[set[str], set[str]]:
    urls: set[str] = set()
    domains: set[str] = set()
    if PRODUCTION_MANIFEST.is_file():
        with PRODUCTION_MANIFEST.open(encoding="utf-8-sig", newline="") as stream:
            for row in csv.DictReader(stream):
                url = row.get("original_url") or row.get("proposed_url") or ""
                domain = row.get("registered_domain") or ""
                if url:
                    try:
                        urls.add(canonical_url(url))
                    except ValueError:
                        pass
                if domain:
                    domains.add(domain.lower().rstrip("."))
    for path in STAGING_ROOT.glob("*/manifest.json"):
        if path.parent == RUN_DIR:
            continue
        try:
            other = read_json(path)
        except (OSError, ValueError):
            continue
        for record in other.get("captures", []):
            url = record.get("requested_url") or ""
            domain = record.get("registered_domain") or ""
            if url:
                try:
                    urls.add(canonical_url(url))
                except ValueError:
                    pass
            if domain:
                domains.add(domain.lower().rstrip("."))
    for record in manifest.get("captures", []):
        url = record.get("requested_url") or ""
        domain = record.get("registered_domain") or ""
        if url:
            urls.add(canonical_url(url))
        if domain:
            domains.add(domain.lower().rstrip("."))
    return urls, domains


def atomic_state(manifest: dict, quality: dict, *, checkpoint: bool = False) -> None:
    now = utc_now()
    manifest["finished_at"] = now
    manifest["candidate_attempt_count"] = len(manifest.get("captures", []))
    manifest["candidate_not_attempted_count"] = max(0, int(manifest.get("candidate_count", 0)) - len(manifest["captures"]))
    manifest["sample_count"] = int(manifest.get("candidate_count", 0))
    if (manifest.get("batch_state") == "PLANNED_NOT_STARTED" and not manifest["captures"]
            and not manifest.get("in_progress_attempt")):
        manifest["batch_state"] = "PLANNED_NOT_STARTED"
        manifest["completion_note"] = "Staging-only batch initialized; no target has been contacted yet."
    elif manifest["candidate_not_attempted_count"] == 0 and not manifest.get("in_progress_attempt"):
        manifest["batch_state"] = "COMPLETED"
        manifest["completion_note"] = "All planned candidates have one recorded attempt; staging only."
    elif manifest.get("in_progress_attempt"):
        manifest["batch_state"] = "IN_PROGRESS"
        manifest["completion_note"] = "A candidate attempt is in progress; use this script to reconcile before continuing."
    else:
        manifest["batch_state"] = "INTERRUPTED_BEFORE_ALL_CANDIDATES_ATTEMPTED"
        manifest["completion_note"] = "Run is resumable; completed candidate records and artifacts are preserved."

    counts = Counter(record.get("agent_review_status", "FAILED") for record in manifest["captures"])
    for status in STATUSES:
        counts.setdefault(status, 0)
    content_count = sum(bool(record.get("captured_content_bearing")) for record in manifest["captures"])
    artifact_records = [record for record in manifest["captures"] if record.get("artifact_paths")]
    verified = sum(
        bool(record.get("artifact_integrity")) and all(record["artifact_integrity"].values())
        for record in artifact_records
    )
    quality.update({
        "run_id": RUN_ID,
        "batch_state": manifest["batch_state"],
        "planned_candidates": int(manifest.get("candidate_count", 0)),
        "candidate_attempts": len(manifest["captures"]),
        "not_attempted": manifest["candidate_not_attempted_count"],
        "generated_at_utc": now,
        "status_counts": dict(counts),
        "content_bearing_count": content_count,
        "new_domain_count": len({r.get("registered_domain") for r in manifest["captures"] if r.get("registered_domain")}),
        "duplicate_count": 0,
        "artifact_capture_count": len(artifact_records),
        "verified_artifact_bundle_count": verified,
    })
    _atomic_json(RUN_DIR / "manifest.json", manifest)
    _atomic_json(RUN_DIR / "quality_report.json", quality)
    write_text_atomic(RUN_DIR / "report.md", build_report(manifest, quality))
    if checkpoint:
        base_attempts = int(manifest.get("resume_base_attempt_count", 12))
        baseline = manifest.get("cumulative_before", {})
        base_candidates = int(baseline.get("candidates", CUMULATIVE_BASE_CANDIDATES))
        base_useful = int(baseline.get("useful", CUMULATIVE_BASE_USEFUL))
        new_records = manifest["captures"][base_attempts:]
        cumulative_candidates = base_candidates + len(new_records)
        cumulative_useful = base_useful + sum(bool(record.get("captured_content_bearing")) for record in new_records)
        item = {
            "run_id": RUN_ID,
            "checkpointed_at_utc": now,
            "candidate_attempt_count": len(manifest["captures"]),
            "completed_candidate_ids": [r["candidate_id"] for r in manifest["captures"]],
            "not_attempted_candidate_ids": [
                f"{RUN_ID}-{c['candidate_key']}" for c in candidate_roster()
                if c["candidate_key"] not in {r["candidate_key"] for r in manifest["captures"]}
            ],
            "in_progress_candidate": manifest.get("in_progress_attempt"),
            "cumulative_candidate_count": cumulative_candidates,
            "cumulative_useful_unique_count": cumulative_useful,
            "remaining_to_target_300": max(0, 300 - cumulative_useful),
            "remaining_candidates_to_checkpoint_500": max(0, 500 - cumulative_candidates),
            "artifact_status": {
                "bundles": len(artifact_records),
                "verified_bundles": verified,
                "all_hashes_valid": verified == len(artifact_records),
            },
        }
        _atomic_json(RUN_DIR / f"checkpoint-{len(manifest['captures']):02d}.json", item)


def build_report(manifest: dict, quality: dict) -> str:
    captures = manifest.get("captures", [])
    lines = [
        "# Báo cáo batch agent-driven: trang công khai đa dạng",
        "",
        f"- Run: `{RUN_ID}`",
        "- Lưu trữ staging độc lập; không ghi production DB, không đổi nhãn/stage.",
        f"- Danh sách batch: {manifest.get('candidate_count', 0)} domain; đã truy cập {len(captures)}; chưa truy cập {manifest.get('candidate_not_attempted_count', 0)}.",
        f"- Trạng thái batch: `{manifest.get('batch_state')}`",
        f"- Kết quả QC: {quality.get('status_counts', {})}",
        f"- Có nội dung thực tế: {quality.get('content_bearing_count', 0)}",
        f"- Bundle có artifact: {quality.get('artifact_capture_count', 0)}; hash xác minh: {quality.get('verified_artifact_bundle_count', 0)}/{quality.get('artifact_capture_count', 0)}",
        "- HTML nguồn và artifact chữ được khử dữ liệu nhạy cảm trước khi lưu.",
        "- Không đăng nhập, gửi biểu mẫu, đặt lịch, đặt vé, mua hàng, thanh toán, xử lý CAPTCHA hoặc né kiểm soát truy cập.",
        "",
        "## Kết quả các URL đã thử",
        "",
        "| Website | Trang | Domain | HTTP | Ký tự text | Kết quả | Ghi chú |",
        "|---|---|---|---:|---:|---|---|",
    ]
    for record in captures:
        dom = record.get("dom_inspection", {})
        lines.append(
            f"| {record.get('site','')} | {record.get('page_kind','')} | {record.get('registered_domain','')} | "
            f"{record.get('navigation_status') or ''} | {dom.get('visible_text_chars', 0)} | "
            f"{record.get('agent_review_status','')} | {record.get('agent_review_reason','')} |"
        )
    if manifest.get("candidate_not_attempted_count", 0):
        lines += ["", "## Chưa được thử", ""]
        attempted = {r.get("candidate_key") for r in captures}
        for candidate in candidate_roster():
            if candidate.get("candidate_key") not in attempted:
                lines.append(f"- {candidate['site']} — `{candidate['requested_url']}`")
    return "\n".join(lines) + "\n"


class RecordingBroker(Broker):
    last_document = None

    async def navigation(self, url, headers):
        final = await super().navigation(url, headers)
        cached = self.cache.get(final)
        if cached:
            status, response_headers, body = cached
            self.__class__.last_document = (final, status, dict(response_headers), body)
        return final


def record_interrupted_attempt(manifest: dict, quality: dict) -> None:
    attempt = manifest.get("in_progress_attempt")
    if not attempt:
        return
    sample_id = int(attempt["sample_id"])
    candidate_id = attempt["candidate_id"]
    candidates = candidate_roster()
    candidate = next(c for c in candidates if f"{RUN_ID}-{c['candidate_key']}" == candidate_id)
    recovered = None
    for sidecar_path in (RUN_DIR / str(sample_id)).glob("capture_*/capture.json"):
        try:
            sidecar = read_json(sidecar_path)
        except (OSError, ValueError):
            continue
        if sidecar.get("candidate_id") != candidate_id:
            continue
        recovered = dict(sidecar)
        break
    if recovered:
        recovered.pop("schema_version", None)
        recovered.pop("capture_id", None)
        recovered.pop("artifact_alignment", None)
        recovered["recovered_after_interruption"] = True
        recovered["finished_at"] = utc_now()
        paths = {}
        hashes = {}
        sizes = {}
        integrity = {}
        for name in ("page.html", "dom.json", "text.txt", "screenshot.png", "original.html"):
            path = sidecar_path.parent / name
            if path.is_file():
                paths[name] = relative(path)
                hashes[name] = sha256(path)
                sizes[name] = path.stat().st_size
                expected = sidecar.get("artifacts", {}).get(name, {}).get("sha256")
                integrity[name] = expected == hashes[name] if expected else True
        recovered.update({"artifact_paths": paths, "artifact_hashes": hashes, "artifact_sizes": sizes,
                          "artifact_integrity": integrity, "artifact_directory": relative(sidecar_path.parent),
                          "artifact_metadata": relative(sidecar_path)})
        manifest["captures"].append(recovered)
    else:
        # The site may already have received the single bounded GET. Never replay it
        # automatically after an interruption with an uncertain request outcome.
        orphan_files = []
        parent = RUN_DIR / str(sample_id)
        if parent.is_dir():
            for path in sorted(parent.rglob("*")):
                if path.is_file() and not path.is_symlink():
                    orphan_files.append({
                        "path": relative(path), "size_bytes": path.stat().st_size,
                        "sha256": sha256(path),
                    })
        manifest["captures"].append({
            "run_id": RUN_ID,
            "collection_id_target": manifest.get("collection_id_target"),
            "site": candidate["site"], "brand": candidate.get("brand"),
            "industry": candidate.get("industry"), "page_kind": candidate.get("page_kind"),
            "candidate_key": candidate["candidate_key"], "candidate_id": candidate_id,
            "sample_id": sample_id, "sample_id_kind": "staging_local_id_not_production_sample_id",
            "requested_url": redact_url(candidate["requested_url"]),
            "registered_domain": candidate["registered_domain"],
            "official_source_evidence": candidate.get("official_source_evidence") or OFFICIAL_SOURCES.get(candidate["candidate_key"]),
            "source_verification_status": "FIRST_PARTY_DOMAIN_AND_ROUTE_CHECKED",
            "attempt_count": 1, "started_at": attempt.get("started_at"), "finished_at": utc_now(),
            "writes_to_production_database": False, "review_or_stage_mutations": False,
            "navigation_status": None, "collector_status": "INTERRUPTED",
            "agent_review_status": "FAILED",
            "agent_review_reason": "interrupted_during_attempt; outcome uncertain; not retried",
            "collector_errors": ["interrupted_during_attempt"], "artifact_paths": {},
            "artifact_hashes": {}, "artifact_sizes": {}, "artifact_integrity": {},
            "orphan_staging_directory": relative(parent) if parent.exists() else None,
            "orphan_artifact_files": orphan_files,
            "captured_content_bearing": False,
        })
        quality.setdefault("website_results", []).append(website_quality_entry(manifest["captures"][-1]))
        print(json.dumps({"candidate_id": candidate_id, "site": candidate["site"],
                          "status": "FAILED", "reason": "orphan_staging_directory; result uncertain; not retried",
                          "orphan_files_checked": len(orphan_files)}, ensure_ascii=False), flush=True)
    manifest["in_progress_attempt"] = None
    atomic_state(manifest, quality)


def make_collector_config(base: dict) -> dict:
    browser = base["browser"]
    config = json.loads((ROOT / "backend/modules/collection/playwright/config.json").read_text(encoding="utf-8"))
    config.update({
        "concurrent_contexts": 1,
        "navigation_timeout": int(browser["navigation_timeout_seconds"]),
        "capture_timeout": int(browser["capture_timeout_seconds"]),
        "render_wait": 5.0,
        "attempt_total_timeout": int(browser["navigation_timeout_seconds"] + browser["capture_timeout_seconds"] + 15),
        "total_timeout": int(browser["navigation_timeout_seconds"] + browser["capture_timeout_seconds"] + 25),
        "navigation_retry_limit": 0,
        "retry": 0,
        "thfr_enabled": False,
        "thfr_max_concurrency": 1,
        "viewport_width": int(browser["viewport"]["width"]),
        "viewport_height": int(browser["viewport"]["height"]),
        "device_scale_factor": float(browser.get("device_scale_factor", 1)),
        "locale": browser["locale"], "timezone_id": browser["timezone_id"],
        "collection_run_id": RUN_ID, "check_id": RUN_ID + "-resume",
    })
    return config


def inspect_dom_and_artifacts(bundle, result, candidate, config, final_url):
    raw, forms, text, image_diag, checks, complete = _validate_artifacts(
        bundle, result, {"browser": {"viewport": {"width": config["viewport_width"], "height": config["viewport_height"]}}}
    )
    text = redact_text(text or "")
    dom = {}
    if "dom.json" in raw:
        try:
            dom = json.loads(sanitize_artifact("dom.json", raw["dom.json"]).decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            dom = {}
    try:
        profile = html_profile(Path(bundle.files["page.html"])) if "page.html" in bundle.files else {}
    except Exception:
        profile = {}
    out_of_scope = bool(final_url and not host_in_domain(final_url, candidate["registered_domain"]))
    successful_http = bool(
        result.get("navigation_success") and
        isinstance(result.get("navigation_status"), int) and
        200 <= result["navigation_status"] < 300
    )
    challenge = bool(
        checks.get("html_challenge_only") or
        (result.get("navigation_status") in (401, 403, 429, 503) and
         (CHALLENGE_TEXT.search(text) or len(text.strip()) < 240))
    )
    substantive = bool(
        not out_of_scope and successful_http and not challenge and len(text.strip()) >= 240 and
        checks.get("html_useful") and checks.get("dom_valid") and
        "page.html" in raw and "dom.json" in raw
    )
    if out_of_scope:
        status, reason = "FAILED", "redirect_outside_verified_registered_domain"
    elif challenge:
        status, reason = "CHALLENGE", "challenge_or_access_block_detected; no retry"
    elif result.get("navigation_status") is not None and not successful_http:
        status, reason = "FAILED", "non_successful_http_status; not useful content"
    elif substantive and checks.get("screenshot_valid") and not checks.get("screenshot_near_blank"):
        status, reason = "CAPTURED_USABLE", "first-party public content; meaningful text, valid DOM and nonblank screenshot"
    elif substantive:
        status, reason = "CAPTURED_PARTIAL", "meaningful public text and DOM captured; screenshot quality gate incomplete"
    elif result.get("navigation_success") and bundle.files:
        status, reason = "CAPTURED_PARTIAL", "some artifacts captured but substantive content gate not met"
    elif bundle.files:
        status, reason = "CAPTURED_PARTIAL", "partial artifacts captured without enough visible content to count as useful"
    else:
        status, reason = "FAILED", "no usable artifact captured"
    if not result.get("navigation_success") and status not in ("CHALLENGE",) and not substantive:
        status, reason = "FAILED", "navigation_or_collector_failure"
    dom_info = {
        "title": redact_text(str(dom.get("title") or ""))[:500],
        "visible_text_chars": len(text),
        "form_count": len(dom.get("forms", [])) if isinstance(dom.get("forms"), list) else 0,
        "input_count": len(dom.get("inputs", [])) if isinstance(dom.get("inputs"), list) else 0,
        "input_types": dict(sorted(Counter(str(item.get("type", "text")) for item in dom.get("inputs", []) if isinstance(item, dict)).items())),
        "password_field_count": sum(1 for item in dom.get("inputs", []) if isinstance(item, dict) and item.get("type") == "password"),
        "text_preview": text[:500],
    }
    quality = dict(result.get("evidence_quality") or {})
    quality["screenshot_diagnostics"] = image_diag
    quality["html_validity"] = {key: checks.get(key) for key in ("html_valid", "html_useful", "html_challenge_only")}
    quality["content_bearing"] = substantive
    return {
        "status": status, "reason": reason, "text": text, "raw": raw, "forms": forms,
        "image_diag": image_diag, "checks": checks, "complete": complete,
        "dom_info": dom_info, "quality": quality, "profile": profile,
        "content_bearing": substantive,
    }


def website_quality_entry(record: dict) -> dict:
    return {
        "site": record.get("site"), "brand": record.get("brand"), "industry": record.get("industry"),
        "page_kind": record.get("page_kind"), "registered_domain": record.get("registered_domain"),
        "requested_url": record.get("requested_url"), "final_url": record.get("final_url"),
        "navigation_status": record.get("navigation_status"), "collector_status": record.get("collector_status"),
        "agent_review_status": record.get("agent_review_status"), "agent_review_reason": record.get("agent_review_reason"),
        "dom_inspection": record.get("dom_inspection"), "artifact_paths": record.get("artifact_paths"),
        "artifact_hashes": record.get("artifact_hashes"), "artifact_integrity": record.get("artifact_integrity"),
        "captured_content_bearing": record.get("captured_content_bearing"),
    }


async def capture_one(index: int, candidate: dict, manifest: dict, quality: dict, collector) -> dict:
    candidate_key = candidate["candidate_key"]
    candidate_id = f"{RUN_ID}-{candidate_key}"
    sample_id = int(candidate.get("sample_id", 2200000 + index))
    started_at = utc_now()
    parent = RUN_DIR / str(sample_id)
    if parent.exists() and any(parent.iterdir()):
        raise RuntimeError(f"refusing to overwrite or duplicate candidate artifact directory: {parent}")
    try:
        target(candidate["requested_url"])
    except Exception as exc:
        raise RuntimeError(f"candidate failed safe public-target check ({type(exc).__name__})") from exc

    in_progress = {
        "candidate_id": candidate_id, "candidate_key": candidate_key, "sample_id": sample_id,
        "requested_url": redact_url(candidate["requested_url"]),
        "registered_domain": candidate["registered_domain"], "started_at": started_at,
        "attempt_number": 1,
    }
    manifest["in_progress_attempt"] = in_progress
    atomic_state(manifest, quality)
    RecordingBroker.last_document = None
    began = time.monotonic()
    result = None
    bundle = None
    collector_error = None
    try:
        result = await collector.capture({"id": sample_id, "capture_url": candidate["requested_url"]})
        bundle = result.get("bundle")
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        collector_error = type(exc).__name__
        bundle = Bundle(RUN_DIR, sample_id)
        result = {"final_url": None, "redirect_chain": [], "navigation_status": None,
                  "navigation_success": False, "capture_status": "FAILED",
                  "errors": {"collector": collector_error}, "elapsed": time.monotonic() - began,
                  "evidence_quality": {}, "capture_diagnostics": {}}
    if bundle is None:
        raise RuntimeError("collector returned no artifact bundle")

    final_url = redact_url(result["final_url"]) if result.get("final_url") else None
    inspected = inspect_dom_and_artifacts(bundle, result, candidate, collector.config, final_url)
    if inspected["status"] == "FAILED" and inspected["reason"] == "redirect_outside_verified_registered_domain":
        if bundle.files:
            bundle.discard()
        inspected = inspect_dom_and_artifacts(bundle, {**result, "evidence_quality": {}}, candidate, collector.config, final_url)
        inspected["status"] = "FAILED"
        inspected["reason"] = "redirect_outside_verified_registered_domain; artifacts discarded"

    record = {
        "run_id": RUN_ID, "collection_id_target": manifest.get("collection_id_target"),
        "site": candidate["site"], "brand": candidate.get("brand"),
        "industry": candidate.get("industry"), "page_kind": candidate.get("page_kind"),
        "requested_function": candidate.get("requested_function"),
        "candidate_key": candidate_key, "candidate_id": candidate_id,
        "sample_id": sample_id, "sample_id_kind": "staging_local_id_not_production_sample_id",
        "revision": "new public-route capture; production unchanged",
        "requested_url": redact_url(candidate["requested_url"]),
        "registered_domain": candidate["registered_domain"],
        "official_source_evidence": candidate.get("official_source_evidence") or OFFICIAL_SOURCES.get(candidate_key),
        "source_verification_status": "FIRST_PARTY_DOMAIN_AND_ROUTE_CHECKED",
        "capture_method": "ViPhish hardened Playwright Chromium; fresh context; isolated staging; one bounded public-route attempt; no access-control bypass",
        "interaction": ["single public GET via isolated broker", "waited for DOMContentLoaded and configured render window", "no clicks, login, form submission, download, or purchase"],
        "prohibited_actions_performed": [], "attempt_count": 1,
        "started_at": started_at, "finished_at": utc_now(),
        "writes_to_production_database": False, "review_or_stage_mutations": False,
        "browser_config": {"engine": "ViPhish hardened Playwright Chromium", "viewport": {"width": collector.config["viewport_width"], "height": collector.config["viewport_height"]},
                           "locale": collector.config["locale"], "timezone_id": collector.config["timezone_id"],
                           "fresh_context_per_candidate": True, "cookies_persisted": False,
                           "custom_user_agent": False, "proxy_rotation": False, "downloads_blocked": True,
                           "service_workers": "blocked", "navigation_timeout_seconds": collector.config["navigation_timeout"],
                           "capture_timeout_seconds": collector.config["capture_timeout"], "render_wait_seconds": collector.config["render_wait"],
                           "navigation_retries": 0, "network_policy": "ViPhish pinned public-destination broker; GET/HEAD only; DNS/TLS validation; stop on restrictions",
                           "browser_version": str(getattr(collector.browser, "version", "UNKNOWN"))},
        "network_policy": {"reject_private_loopback_link_local_and_metadata_addresses": True,
                           "validate_dns_and_every_redirect_hop": True, "stop_on_captcha_or_anti_bot": True,
                           "allow_login_or_form_submission": False, "allow_downloads": False,
                           "proxy_rotation": False, "max_concurrent_pages": 1},
        "final_url": final_url,
        "redirect_chain": [redact_url(url) for url in result.get("redirect_chain", [])],
        "redirect_outside_registered_domain": bool(final_url and not host_in_domain(final_url, candidate["registered_domain"])),
        "navigation_status": result.get("navigation_status"),
        "collector_status": result.get("capture_status", "FAILED"),
        "agent_review_status": inspected["status"], "agent_review_reason": inspected["reason"],
        "collector_errors": [redact_text(str(v))[:200] for v in (result.get("errors") or {}).values()],
        "capture_diagnostics": result.get("capture_diagnostics", {}),
        "evidence_quality": inspected["quality"], "dom_inspection": inspected["dom_info"],
        "artifact_paths": {}, "artifact_hashes": {}, "artifact_sizes": {}, "artifact_integrity": {},
        "captured_content_bearing": inspected["content_bearing"],
        "duration_seconds": round(time.monotonic() - began, 3),
    }

    artifact_dir = None
    if bundle.files:
        capture_id = f"{RUN_ID}-{int(candidate_key[-3:]):02d}-{candidate['site']}"
        published = publish_safe_bundle(bundle, capture_id, record)
        artifact_dir = Path(published["directory"])
        original_source = None
        if RecordingBroker.last_document and not record["redirect_outside_registered_domain"]:
            original_url, status_code, headers, body = RecordingBroker.last_document
            content_type = next((str(v) for k, v in headers.items() if str(k).lower() == "content-type"), "")
            if "text/html" in content_type.lower() and body:
                original_path = artifact_dir / "original.html"
                clean_original = sanitize_html(body)
                with original_path.open("xb") as stream:
                    stream.write(clean_original)
                    stream.flush()
                    os.fsync(stream.fileno())
                original_source = {
                    "meaning": "HTTP document response before JavaScript rendering; sanitized before storage",
                    "response_status": status_code,
                    "content_type": redact_text(content_type)[:160],
                    "final_url": redact_url(original_url),
                    "sha256": hashlib.sha256(clean_original).hexdigest(),
                    "size_bytes": len(clean_original),
                }
        artifact_paths = {name: relative(Path(path)) for name, path in published["artifacts"].items()}
        if artifact_dir and (artifact_dir / "original.html").is_file():
            artifact_paths["original.html"] = relative(artifact_dir / "original.html")
        artifact_hashes = {name: sha256(RUN_DIR / path) for name, path in artifact_paths.items()}
        artifact_sizes = {name: (RUN_DIR / path).stat().st_size for name, path in artifact_paths.items()}
        record["artifact_paths"] = artifact_paths
        record["artifact_hashes"] = artifact_hashes
        record["artifact_sizes"] = artifact_sizes
        record["artifact_integrity"] = {name: True for name in artifact_paths}
        record["artifact_directory"] = relative(artifact_dir)
        record["artifact_metadata"] = relative(artifact_dir / "capture.json")
        if original_source:
            record["original_html_source"] = original_source
        sidecar_path = artifact_dir / "capture.json"
        sidecar = read_json(sidecar_path)
        sidecar.update(record)
        sidecar.setdefault("artifacts", {})
        for name, path in artifact_paths.items():
            sidecar["artifacts"][name] = {"path": name, "size_bytes": artifact_sizes[name], "sha256": artifact_hashes[name]}
        _atomic_json(sidecar_path, sidecar)
    else:
        try:
            bundle.discard_empty()
        except OSError:
            pass
    record["finished_at"] = utc_now()
    record["duration_seconds"] = round(time.monotonic() - began, 3)
    manifest["captures"].append(record)
    manifest["in_progress_attempt"] = None
    quality.setdefault("website_results", []).append(website_quality_entry(record))
    new_attempts = len(manifest["captures"]) - int(manifest.get("resume_base_attempt_count", 12))
    atomic_state(manifest, quality, checkpoint=(new_attempts > 0 and new_attempts % 5 == 0))
    print(json.dumps({
        "candidate_id": candidate_id, "site": candidate["site"],
        "status": record["agent_review_status"], "navigation_status": record["navigation_status"],
        "visible_text_chars": record["dom_inspection"]["visible_text_chars"],
        "content_bearing": record["captured_content_bearing"],
        "artifact_count": len(record["artifact_paths"]),
        "duration_seconds": record["duration_seconds"],
    }, ensure_ascii=False), flush=True)
    return record


async def main_async(limit: int) -> None:
    manifest_path = RUN_DIR / "manifest.json"
    candidates_path = RUN_DIR / "candidates.json"
    quality_path = RUN_DIR / "quality_report.json"
    manifest = read_json(manifest_path)
    candidates_doc = read_json(candidates_path)
    quality = read_json(quality_path)
    if manifest.get("run_id") != RUN_ID or candidates_doc.get("run_id") != RUN_ID:
        raise RuntimeError("run ID mismatch; refusing to write")
    if not manifest.get("staging_only") or manifest.get("database_writes") or manifest.get("stage_mutations"):
        raise RuntimeError("manifest is not staging-only; refusing to continue")
    if manifest.get("batch_state") == "COMPLETED":
        print("Batch đã hoàn tất; không có ứng viên nào được truy cập lại.")
        return
    candidates = [{**candidate, "candidate_key": candidate.get("candidate_key") or f"VD{index:03d}"}
                  for index, candidate in enumerate(candidates_doc["candidates"], 1)]
    captures = manifest.setdefault("captures", [])
    if len(captures) != len({r.get("candidate_id") for r in captures}):
        raise RuntimeError("duplicate candidate IDs already exist in manifest")
    attempted = {r.get("candidate_key") for r in captures}
    remaining = [(i, c) for i, c in enumerate(candidates, 1) if c.get("candidate_key") not in attempted]
    if manifest.get("in_progress_attempt"):
        record_interrupted_attempt(manifest, quality)
        attempted = {r.get("candidate_key") for r in manifest["captures"]}
        remaining = [(i, c) for i, c in enumerate(candidates, 1) if c.get("candidate_key") not in attempted]
    # An unpublished .staging directory without a manifest entry is evidence that
    # capture execution started. Reconcile it as uncertain and never replay it.
    for index, candidate in list(remaining):
        sample_id = int(candidate.get("sample_id", 2200000 + index))
        parent = RUN_DIR / str(sample_id)
        if parent.exists():
            timestamp = datetime.fromtimestamp(parent.stat().st_mtime, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            manifest["in_progress_attempt"] = {
                "candidate_id": f"{RUN_ID}-{candidate['candidate_key']}",
                "candidate_key": candidate["candidate_key"], "sample_id": sample_id,
                "requested_url": redact_url(candidate["requested_url"]),
                "registered_domain": candidate["registered_domain"],
                "started_at": timestamp, "attempt_number": 1,
            }
            record_interrupted_attempt(manifest, quality)
    attempted = {r.get("candidate_key") for r in manifest["captures"]}
    remaining = [(i, c) for i, c in enumerate(candidates, 1) if c.get("candidate_key") not in attempted]
    if not remaining:
        atomic_state(manifest, quality)
        print("Batch đã hoàn tất; không có ứng viên nào được truy cập lại.")
        return
    urls, domains = existing_candidate_sets(candidates, manifest)
    batch_domains: set[str] = set()
    for index, candidate in remaining:
        key = candidate.get("candidate_key", "")
        expected_id = f"{RUN_ID}-{key}"
        if not key or (OFFICIAL_SOURCES.get(key) is None and not candidate.get("official_source_evidence")):
            raise RuntimeError(f"candidate order or provenance mismatch at index {index}")
        url = canonical_url(candidate["requested_url"])
        domain = candidate["registered_domain"].lower().rstrip(".")
        if not host_in_domain(url, domain):
            raise RuntimeError(f"URL/domain mismatch for {expected_id}")
        if url in urls or domain in batch_domains:
            raise RuntimeError(f"duplicate URL or repeated registered domain within batch for {expected_id}")
        urls.add(url)
        domains.add(domain)
        batch_domains.add(domain)
    if manifest.get("candidate_attempt_count") != len(captures):
        raise RuntimeError("manifest attempt counter does not match capture records")
    if len(candidates) != int(manifest.get("candidate_count", -1)):
        raise RuntimeError("candidate roster count mismatch")
    if not PLAN_CONFIG.is_file():
        raise RuntimeError("SAFE collection configuration is missing")
    safe_config = read_json(PLAN_CONFIG)
    if safe_config.get("network_policy", {}).get("allow_login_or_form_submission") is not False:
        raise RuntimeError("form-submission policy is not disabled")
    selected = remaining[:max(1, limit)]
    config = make_collector_config(safe_config)
    async with PlaywrightCollector(config, RUN_DIR, broker_factory=RecordingBroker) as collector:
        for index, candidate in selected:
            await capture_one(index, candidate, manifest, quality, collector)
    atomic_state(manifest, quality)
    if manifest["batch_state"] == "COMPLETED":
        print(f"Batch {manifest.get('batch_number', '#16')} hoàn tất; {len(manifest['captures'])}/{len(candidates)} ứng viên đã có một lượt duy nhất.", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=6, help="maximum unattempted candidates to capture in this invocation")
    args = parser.parse_args()
    if args.limit < 1:
        raise SystemExit("--limit must be positive")
    asyncio.run(main_async(args.limit))


if __name__ == "__main__":
    main()
