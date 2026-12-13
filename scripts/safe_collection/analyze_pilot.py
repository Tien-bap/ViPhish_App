#!/usr/bin/env python3
"""Offline quality review for the latest staged SAFE pilot run.

Reads the capture run and its sidecars only. It never opens a browser, makes a
network request, changes labels, or writes to the collection database.
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean, median
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "reports/safe_collection_plan"
STAGE = ROOT / "data/web_collection/safe_staging"
REPORT = OUT / "safe_pilot_quality_report.json"

# Set after visual review of the staged screenshot contact sheet. These are
# technical/content observations, never a SAFE label decision.
VISUAL_QC = {
    "SF005": ("USABLE_VISIBLE_CONTENT", "Google sign-in shell and identifier control are visible."),
    "SF002": ("USABLE_VISIBLE_CONTENT", "LinkedIn recovery text is visible; some fallback controls are unstyled and resources failed."),
    "SF009": ("PARTIAL_CONTENT", "Only the Vietnamese home breadcrumb and recovery heading rendered; recovery controls are absent."),
    "SF011": ("USABLE_VISIBLE_CONTENT", "BIDV Vietnamese FAQ and accordion rows are visible."),
    "SF014": ("USABLE_VISIBLE_CONTENT", "Shopee help article and search area are visible; some resources failed."),
    "SF015": ("BLANK_OR_LOADING_SHELL", "Help Center title only; empty text and low-detail blank screenshot."),
    "SF016": ("USABLE_VISIBLE_CONTENT", "Traveloka Vietnamese help content and search area are visible; some resources failed."),
    "SF017": ("USABLE_VISIBLE_CONTENT", "VNPAY payment-method information is visible."),
    "SF020": ("USABLE_VISIBLE_CONTENT", "Vietnam Airlines booking UI is visible; DOM contains one password input that needs feature review."),
    "SF023": ("USABLE_VISIBLE_CONTENT", "MOET admissions portal content and one search input are visible."),
    "SF044": ("USABLE_VISIBLE_CONTENT", "Microsoft sign-in shell and email input are visible; some resources failed."),
    "SF003": ("USABLE_VISIBLE_CONTENT", "GitHub sign-in form and password field are visible; some resources failed."),
    "SF049": ("BLANK_OR_LOADING_SHELL", "Dropbox app shell is blank; text is empty and screenshot is a generic blank frame."),
    "SF053": ("BLANK_OR_LOADING_SHELL", "Discord app shell is blank; text is empty and screenshot is a generic blank frame."),
    "SF055": ("NAVIGATION_FAILED", "Navigation did not complete; final document is about:blank and no screenshot was produced. No retry."),
    "SF060": ("PROTECTION_INTERSTITIAL_HTTP_403", "HTTP 403 Canva protection interstitial; stop here and exclude this page from feature use."),
    "SF061": ("BLANK_OR_LOADING_SHELL", "Zoom is mostly blank; DOM contains hidden infrastructure inputs, not a usable sign-in screen."),
    "SF063": ("BLANK_OR_LOADING_SHELL", "Notion shows a loading spinner after redirect; visible text is empty."),
}

OBSERVED_LANGUAGE = {
    "SF005": "EN", "SF002": "VI", "SF009": "VI", "SF011": "VI", "SF014": "VI",
    "SF015": "UNKNOWN", "SF016": "VI", "SF017": "VI", "SF020": "VI", "SF023": "VI",
    "SF044": "EN", "SF003": "EN", "SF049": "UNKNOWN", "SF053": "UNKNOWN",
    "SF055": "UNKNOWN", "SF060": "EN", "SF061": "UNKNOWN", "SF063": "UNKNOWN",
}


def read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        return list(reader.fieldnames or []), list(reader)


def write_csv(path: Path, fields: list[str], rows: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def safe_host_path(url: str | None) -> str:
    if not url:
        return ""
    if url == "about:blank":
        return url
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return "NON_HTTP_FINAL_DOCUMENT"
        return f"{parsed.scheme}://{parsed.hostname}{parsed.path or '/'}"
    except ValueError:
        return "INVALID_FINAL_DOCUMENT"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def latest_run() -> tuple[Path, dict]:
    paths = sorted(STAGE.glob("safe-pilot-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not paths:
        raise SystemExit("No safe-pilot run record found in staging.")
    path = paths[0]
    return path, json.loads(path.read_text(encoding="utf-8"))


def main() -> None:
    run_path, run = latest_run()
    pilot_path = OUT / "safe_pilot_plan.csv"
    fields, pilot_rows = read_csv(pilot_path)
    pilot_by_id = {row["candidate_id"]: row for row in pilot_rows}
    captures = run.get("captures", [])
    capture_by_id = {row["candidate_id"]: row for row in captures}
    if len(capture_by_id) != len(captures):
        raise SystemExit("Run has repeated candidate IDs; refusing to reconcile ambiguous results.")

    by_modality: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    per_candidate: dict[str, dict] = {}
    raw_feature_types: dict[str, Counter] = {}
    for capture in captures:
        candidate_id = capture["candidate_id"]
        if candidate_id not in VISUAL_QC:
            raise SystemExit(f"No human screenshot-QC disposition recorded for {candidate_id}.")
        sidecar_rel = capture.get("artifact_metadata")
        sidecar_path = STAGE / sidecar_rel if sidecar_rel else None
        sidecar = None
        if sidecar_path and sidecar_path.exists():
            sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
        artifact_meta = (sidecar or {}).get("artifacts", {})
        artifact_dir = sidecar_path.parent if sidecar_path else None
        artifact_details = {}
        integrity_ok = True
        for name, record in artifact_meta.items():
            artifact_path = (artifact_dir / record.get("path", name)) if artifact_dir else None
            exists = bool(artifact_path and artifact_path.is_file())
            raw = artifact_path.read_bytes() if exists else b""
            matches = bool(exists and len(raw) == record.get("size_bytes") and sha256(raw) == record.get("sha256"))
            if not matches:
                integrity_ok = False
            artifact_details[name] = {
                "exists": exists,
                "size_bytes": len(raw) if exists else 0,
                "sha256": sha256(raw) if exists else None,
                "sidecar_integrity_match": matches,
            }
            if exists and (name != "text.txt" or len(raw) > 0):
                by_modality[name][sha256(raw)].append(candidate_id)

        expected_files = {"page.html", "dom.json", "text.txt", "screenshot.png"}
        present_files = set(artifact_meta)
        qc_class, qc_notes = VISUAL_QC[candidate_id]
        dom = {}
        if artifact_dir and (artifact_dir / "dom.json").exists():
            dom = json.loads((artifact_dir / "dom.json").read_text(encoding="utf-8"))
        input_types = Counter(str(item.get("type") or "text").lower() for item in (dom.get("inputs") or []))
        raw_feature_types[candidate_id] = input_types
        html = ""
        if artifact_dir and (artifact_dir / "page.html").exists():
            html = (artifact_dir / "page.html").read_text(encoding="utf-8", errors="replace")
        html_lang_match = re.search(r"<html\b[^>]*\blang=[\"']([^\"']+)", html, re.I)
        text_bytes = artifact_details.get("text.txt", {}).get("size_bytes", 0)
        feature_usable = qc_class == "USABLE_VISIBLE_CONTENT"
        domain = pilot_by_id.get(candidate_id, {}).get("registered_domain", "")
        original_url = capture.get("original_url") or pilot_by_id.get(candidate_id, {}).get("proposed_url", "")
        final_safe = safe_host_path(capture.get("final_url"))

        candidate_report = {
            "candidate_id": candidate_id,
            "slot_id": capture.get("slot_id"),
            "registered_domain": domain,
            "page_function": pilot_by_id.get(candidate_id, {}).get("page_function"),
            "country_market": pilot_by_id.get(candidate_id, {}).get("country_market"),
            "expected_language": pilot_by_id.get(candidate_id, {}).get("expected_language"),
            "observed_language": OBSERVED_LANGUAGE[candidate_id],
            "original_url_length": len(original_url),
            "final_url_host_path_no_query": final_safe,
            "navigation_status": capture.get("navigation_status"),
            "capture_status": capture.get("capture_status"),
            "capture_error_fields": capture.get("error_fields", []),
            "evidence_quality": {
                key: capture.get("evidence_quality", {}).get(key)
                for key in ("html_available", "dom_available", "text_available", "screenshot_available",
                            "screenshot_valid", "likely_blank_screenshot", "core_errors", "resource_failure",
                            "optional_resource_failure")
            },
            "technical_qc_status": qc_class,
            "technical_qc_notes": qc_notes,
            "redirect_guard_outside_candidate_domain": capture.get("redirect_outside_candidate_domain", False),
            "html_lang_attribute": html_lang_match.group(1) if html_lang_match else None,
            "page_title": dom.get("title"),
            "features_usable_for_pilot_distribution": feature_usable,
            "form_count": len(dom.get("forms") or []) if feature_usable else None,
            "input_count": sum(input_types.values()) if feature_usable else None,
            "password_field_count": input_types.get("password", 0) if feature_usable else None,
            "input_type_counts": dict(input_types) if feature_usable else None,
            "raw_dom_form_count_even_if_page_incomplete": len(dom.get("forms") or []),
            "raw_dom_input_type_counts_even_if_page_incomplete": dict(input_types),
            "visible_text_bytes": text_bytes,
            "artifact_completeness": {
                "present_files": sorted(present_files),
                "missing_files": sorted(expected_files - present_files),
                "file_complete_four_artifact_bundle": expected_files.issubset(present_files),
                "sidecar_hash_size_integrity_ok": integrity_ok,
                "artifacts": artifact_details,
            },
        }
        per_candidate[candidate_id] = candidate_report

    duplicate_groups = []
    for modality, hashes in sorted(by_modality.items()):
        for digest, ids in hashes.items():
            if len(ids) > 1:
                classes = {VISUAL_QC[cid][0] for cid in ids}
                duplicate_groups.append({
                    "modality": modality,
                    "sha256": digest,
                    "candidate_ids": sorted(ids),
                    "same_blank_or_loading_artifact": all(label == "BLANK_OR_LOADING_SHELL" for label in classes),
                })

    captured_ids = set(capture_by_id)
    for row in pilot_rows:
        candidate_id = row["candidate_id"]
        if row.get("capture_status") == "BLOCKED_NO_RETRY":
            continue
        capture = capture_by_id.get(candidate_id)
        if not capture:
            row["capture_status"] = "NOT_CAPTURED_NOT_IN_LATEST_RUN"
            continue
        detail = per_candidate[candidate_id]
        artifact_status = detail["artifact_completeness"]
        artifacts = artifact_status["artifacts"]
        row.update({
            "capture_run_id": run["run_id"],
            "capture_status": capture.get("capture_status", "UNKNOWN"),
            "navigation_status": "NONE" if capture.get("navigation_status") is None else str(capture["navigation_status"]),
            "final_url_host_path": detail["final_url_host_path_no_query"],
            "technical_qc_status": detail["technical_qc_status"],
            "artifact_completeness": f"{len(artifact_status['present_files'])}/4_FILES; HASH_SIZE_OK={artifact_status['sidecar_hash_size_integrity_ok']}",
            "artifact_file_count": str(len(artifact_status["present_files"])),
            "observed_language": detail["observed_language"],
            "observed_form_count": "UNKNOWN_INCOMPLETE_PAGE" if detail["form_count"] is None else str(detail["form_count"]),
            "observed_input_count": "UNKNOWN_INCOMPLETE_PAGE" if detail["input_count"] is None else str(detail["input_count"]),
            "observed_password_field_count": "UNKNOWN_INCOMPLETE_PAGE" if detail["password_field_count"] is None else str(detail["password_field_count"]),
            "observed_input_type_counts": "UNKNOWN_INCOMPLETE_PAGE" if detail["input_type_counts"] is None else json.dumps(detail["input_type_counts"], sort_keys=True),
            "observed_url_length": str(detail["original_url_length"]),
            "html_sha256": artifacts.get("page.html", {}).get("sha256", ""),
            "dom_sha256": artifacts.get("dom.json", {}).get("sha256", ""),
            "text_sha256": artifacts.get("text.txt", {}).get("sha256", ""),
            "screenshot_sha256": artifacts.get("screenshot.png", {}).get("sha256", ""),
            "duplicate_notes": "; ".join(
                f"{group['modality']} exact hash shared with {','.join(i for i in group['candidate_ids'] if i != candidate_id)}"
                for group in duplicate_groups if candidate_id in group["candidate_ids"]
            ) or "NO_EXACT_NONEMPTY_ARTIFACT_DUPLICATE",
            "qc_notes": detail["technical_qc_notes"],
        })
    write_csv(pilot_path, fields, pilot_rows)

    # Reflect the measured feasibility in both manifests while keeping source
    # verification, feature expectations and label review independent.
    duplicate_ids = {
        candidate_id
        for group in duplicate_groups
        if group["modality"] == "screenshot.png" and group["same_blank_or_loading_artifact"]
        for candidate_id in group["candidate_ids"]
    }
    outcome_updates = {}
    for candidate_id, capture in capture_by_id.items():
        qc_class, _ = VISUAL_QC[candidate_id]
        if qc_class == "NAVIGATION_FAILED":
            feasibility = "PILOT_CAPTURE: NAVIGATION_FAILED_NO_RETRY_UNTIL_ROUTE_REVIEW"
        elif qc_class == "PROTECTION_INTERSTITIAL_HTTP_403":
            feasibility = "PILOT_CAPTURE: HTTP_403_PROTECTION_STOP_NO_BYPASS"
        elif qc_class == "BLANK_OR_LOADING_SHELL":
            feasibility = "PILOT_CAPTURE: BLANK_OR_LOADING_SHELL_NOT_FEATURE_USABLE"
        elif qc_class == "PARTIAL_CONTENT":
            feasibility = "PILOT_CAPTURE: PARTIAL_CONTENT_FEATURES_UNKNOWN"
        elif capture.get("capture_status") == "PARTIAL":
            feasibility = "PILOT_CAPTURE: VISIBLE_CONTENT_WITH_RESOURCE_FAILURE_REVIEW_REQUIRED"
        else:
            feasibility = "PILOT_CAPTURE: VISIBLE_CONTENT_CAPTURED_TECHNICAL_REVIEW_COMPLETE"
        duplicate_risk = (
            "PILOT_CAPTURE: IDENTICAL_BLANK_SCREENSHOT_ARTIFACT; SOURCE_PAGE_DUPLICATE_NOT_ESTABLISHED"
            if candidate_id in duplicate_ids
            else "PILOT_CAPTURE: NO_EXACT_NONEMPTY_PAGE_ARTIFACT_DUPLICATE; NEAR_TEMPLATE_REVIEW_PENDING"
        )
        outcome_updates[candidate_id] = {
            "access_status": f"PLAYWRIGHT_CAPTURED; {qc_class}",
            "capture_feasibility": feasibility,
            "duplicate_risk": duplicate_risk,
        }

    for name in ("safe_verified_candidates.csv", "safe_master_plan_348.csv"):
        manifest_path = OUT / name
        manifest_fields, manifest_rows = read_csv(manifest_path)
        for row in manifest_rows:
            update = outcome_updates.get(row.get("candidate_id", ""))
            if update:
                row.update(update)
        write_csv(manifest_path, manifest_fields, manifest_rows)

    usable_ids = [cid for cid, detail in per_candidate.items() if detail["features_usable_for_pilot_distribution"]]
    usable_forms = [per_candidate[cid]["form_count"] for cid in usable_ids]
    usable_languages = Counter(per_candidate[cid]["observed_language"] for cid in per_candidate if VISUAL_QC[cid][0] in {"USABLE_VISIBLE_CONTENT", "PARTIAL_CONTENT"})
    feature_input_types = Counter()
    for cid in usable_ids:
        feature_input_types.update(raw_feature_types[cid])
    url_lengths = [detail["original_url_length"] for detail in per_candidate.values()]
    visual_counts = Counter(detail["technical_qc_status"] for detail in per_candidate.values())
    capture_counts = Counter(row.get("capture_status", "UNKNOWN") for row in captures)
    navigation_counts = Counter("NONE" if row.get("navigation_status") is None else str(row["navigation_status"]) for row in captures)
    artifact_file_counts = Counter(
        str(len(detail["artifact_completeness"]["present_files"]))
        for detail in per_candidate.values()
    )
    completeness_ok = all(detail["artifact_completeness"]["sidecar_hash_size_integrity_ok"] for detail in per_candidate.values())
    canonical_urls = [
        (urlsplit(row.get("original_url") or "").scheme.lower(),
         (urlsplit(row.get("original_url") or "").hostname or "").lower(),
         urlsplit(row.get("original_url") or "").path.rstrip("/") or "/",
         urlsplit(row.get("original_url") or "").query)
        for row in captures
    ]
    exact_url_duplicate_count = len(canonical_urls) - len(set(canonical_urls))
    report = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "run_id": run["run_id"],
        "run_record": str(run_path.relative_to(ROOT)),
        "capture_count": len(captures),
        "planned_audit_rows": len(pilot_rows),
        "blocked_rows_not_requested": sum(row.get("capture_status") == "BLOCKED_NO_RETRY" for row in pilot_rows),
        "database_writes": run.get("database_writes", False),
        "stage_mutations": run.get("stage_mutations", False),
        "capture_status_counts": dict(capture_counts),
        "navigation_status_counts": dict(navigation_counts),
        "manual_screenshot_qc_counts": dict(visual_counts),
        "artifact_summary": {
            "four_file_sets_present": dict(artifact_file_counts),
            "sidecar_hash_size_integrity_ok_for_every_record": completeness_ok,
            "html_artifacts": sum("page.html" in d["artifact_completeness"]["present_files"] for d in per_candidate.values()),
            "dom_artifacts": sum("dom.json" in d["artifact_completeness"]["present_files"] for d in per_candidate.values()),
            "nonempty_text_artifacts": sum((d["visible_text_bytes"] or 0) > 0 for d in per_candidate.values()),
            "screenshot_artifacts": sum("screenshot.png" in d["artifact_completeness"]["present_files"] for d in per_candidate.values()),
            "screenshot_qc_valid": sum(bool(c.get("evidence_quality", {}).get("screenshot_valid")) for c in captures),
            "nonempty_visible_text": sum((d["visible_text_bytes"] or 0) > 0 for d in per_candidate.values()),
        },
        "feature_observations": {
            "usable_content_pages": len(usable_ids),
            "usable_content_candidate_ids": usable_ids,
            "language_counts_on_usable_or_partial_content_pages": dict(usable_languages),
            "feature_counts_population": "Only pages visually assessed USABLE_VISIBLE_CONTENT; incomplete shells/protection/error pages stay UNKNOWN rather than zero.",
            "form_count_distribution": dict(Counter(str(n) for n in usable_forms)),
            "pages_with_at_least_one_form": sum(n > 0 for n in usable_forms),
            "total_forms": sum(usable_forms),
            "pages_with_no_form": sum(n == 0 for n in usable_forms),
            "pages_with_password_input": sum((per_candidate[cid]["password_field_count"] or 0) > 0 for cid in usable_ids),
            "password_field_total": sum(per_candidate[cid]["password_field_count"] or 0 for cid in usable_ids),
            "input_type_counts": dict(feature_input_types),
            "per_candidate_features": {
                cid: {
                    "form_count": per_candidate[cid]["form_count"],
                    "input_count": per_candidate[cid]["input_count"],
                    "password_field_count": per_candidate[cid]["password_field_count"],
                    "input_type_counts": per_candidate[cid]["input_type_counts"],
                }
                for cid in per_candidate
            },
        },
        "url_length_observation": {
            "measure": "original candidate URL character count; no query values copied to this report",
            "n": len(url_lengths), "min": min(url_lengths), "max": max(url_lengths),
            "mean": round(mean(url_lengths), 2), "median": median(url_lengths),
        },
        "duplicate_review": {
            "exact_candidate_url_duplicates": exact_url_duplicate_count,
            "exact_html_dom_or_nonempty_text_duplicate_groups": [g for g in duplicate_groups if g["modality"] != "screenshot.png"],
            "exact_artifact_duplicate_groups": duplicate_groups,
            "template_similarity_method": "SHA-256 exact artifact comparison plus visual review of all 18 screenshots in one contact sheet.",
            "screenshot_contact_sheet": "reports/safe_collection_plan/safe_pilot_screenshot_qc.png",
            "template_similarity_finding": "No repeated content template was visible among the 10 usable pages plus 1 partial-content page. One identical 4,254-byte screenshot group is a generic blank app shell (SF015, SF049, SF053), not source-page similarity. No numeric near-template score was computed.",
        },
        "issues": [
            "Capture engine reports 13 PARTIAL and 5 SUCCESS results; SUCCESS is transport/capture status, not human page-quality approval.",
            "Five app routes rendered blank/loading shells: SF015, SF049, SF053, SF061 and SF063.",
            "SF060 Canva returned HTTP 403 protection interstitial; the page was not bypassed.",
            "SF055 Reddit navigation did not complete and ended at about:blank; no retry was made.",
            "SF009 Viettel recovery page rendered only its heading/breadcrumb; form features remain unknown.",
            "SF002, SF009, SF014, SF016, SF020, SF044, SF003 and SF061 report resource errors; use their feature evidence with per-row QC notes.",
            "Three identical screenshots correspond to blank app shells; exclude these screenshot hashes from visual model features.",
        ],
        "candidate_results": list(per_candidate.values()),
        "label_policy": "All rows remain NOT_REVIEWED_NOT_SAFE_APPROVED; this report assigns no SAFE label or Stage C/D decision.",
    }
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    feature_path = OUT / "safe_feature_targets.json"
    feature = json.loads(feature_path.read_text(encoding="utf-8"))
    obs = report["feature_observations"]
    artifacts = report["artifact_summary"]
    feature["safe_pilot_observations"] = {
        "run_id": report["run_id"],
        "reviewed_at_utc": report["generated_at_utc"],
        "capture_count": report["capture_count"],
        "planned_audit_rows": report["planned_audit_rows"],
        "blocked_rows_not_requested": report["blocked_rows_not_requested"],
        "capture_status_counts": report["capture_status_counts"],
        "technical_qc_counts": report["manual_screenshot_qc_counts"],
        "artifact_summary": {
            "four_file_sets_present": artifacts["four_file_sets_present"],
            "nonempty_text_artifacts": artifacts["nonempty_text_artifacts"],
            "valid_screenshots": artifacts["screenshot_qc_valid"],
            "all_sidecar_hash_size_checks_pass": artifacts["sidecar_hash_size_integrity_ok_for_every_record"],
        },
        "feature_population": "10 pages with usable visible page content; incomplete shells, protection and failed pages retain UNKNOWN features.",
        "form_count_distribution": obs["form_count_distribution"],
        "pages_with_form": obs["pages_with_at_least_one_form"],
        "pages_without_form": obs["pages_with_no_form"],
        "password_fields": obs["password_field_total"],
        "pages_with_password_fields": obs["pages_with_password_input"],
        "input_type_counts": obs["input_type_counts"],
        "observed_language_counts_on_usable_or_partial_content_pages": obs["language_counts_on_usable_or_partial_content_pages"],
        "candidate_url_length": report["url_length_observation"],
        "duplicate_review": report["duplicate_review"],
        "safe_label_approved": 0,
    }
    feature_path.write_text(json.dumps(feature, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"report": str(REPORT), "run_id": run["run_id"], "captures": len(captures),
                      "manifest_capture_outcomes_updated": len(outcome_updates),
                      "feature_targets_updated": str(feature_path),
                      "visual_qc_counts": dict(visual_counts), "artifact_summary": report["artifact_summary"],
                      "feature_observations": {k: v for k, v in report["feature_observations"].items() if k != "per_candidate_features"}},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
