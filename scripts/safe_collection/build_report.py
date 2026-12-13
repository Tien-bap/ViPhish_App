#!/usr/bin/env python3
"""Build the SAFE readiness JSON and an OOXML DOCX from the prepared artifacts."""
from __future__ import annotations

import csv
import json
import math
import sys
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "reports/safe_collection_plan"
sys.path.insert(0, str(ROOT / "scripts/safe_collection"))
import plan


def read_csv(name):
    with (OUT / name).open("r", encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def latest_pilot_capture():
    stage = ROOT / "data/web_collection/safe_staging"
    paths = sorted(stage.glob("safe-pilot-*.json"), key=lambda path: path.stat().st_mtime, reverse=True) if stage.exists() else []
    for path in paths:
        try:
            return path, json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
    return None, None


def latest_pilot_quality(run_id):
    path = OUT / "safe_pilot_quality_report.json"
    if not path.exists():
        return None
    try:
        quality = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return quality if quality.get("run_id") == run_id else None


def pilot_artifact_summary(run):
    if not run:
        return {"capture_records": 0, "complete_four_artifact_bundles": 0, "missing_or_unreadable_sidecars": 0}
    stage = ROOT / "data/web_collection/safe_staging"
    expected = {"page.html", "dom.json", "text.txt", "screenshot.png"}
    complete = 0
    unreadable = 0
    details = []
    for capture in run.get("captures", []):
        metadata_rel = capture.get("artifact_metadata")
        metadata = None
        if metadata_rel:
            try:
                metadata = json.loads((stage / metadata_rel).read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError, TypeError):
                unreadable += 1
        if metadata is None:
            names = set()
        else:
            names = set((metadata.get("artifacts") or {}).keys())
        missing = sorted(expected - names)
        if not missing:
            complete += 1
        details.append({"candidate_id": capture.get("candidate_id"), "artifact_names": sorted(names), "missing": missing})
    return {
        "capture_records": len(run.get("captures", [])),
        "complete_four_artifact_bundles": complete,
        "missing_or_unreadable_sidecars": unreadable,
        "required_artifacts": sorted(expected),
        "by_candidate": details,
    }


def p_xml(text="", style=None, bold=False, size=None, color=None):
    ppr = f'<w:pPr><w:pStyle w:val="{style}"/></w:pPr>' if style else ""
    rpr_parts = []
    if bold:
        rpr_parts.append("<w:b/>")
    if size:
        rpr_parts.append(f'<w:sz w:val="{int(size)}"/><w:szCs w:val="{int(size)}"/>')
    if color:
        rpr_parts.append(f'<w:color w:val="{color}"/>')
    rpr = f"<w:rPr>{''.join(rpr_parts)}</w:rPr>" if rpr_parts else ""
    chunks = str(text).split("\n")
    runs = []
    for index, chunk in enumerate(chunks):
        if index:
            runs.append("<w:r><w:br/></w:r>")
        runs.append(f'<w:r>{rpr}<w:t xml:space="preserve">{escape(chunk)}</w:t></w:r>')
    return f"<w:p>{ppr}{''.join(runs)}</w:p>"


def table_xml(headers, rows, font_size=16):
    count = max(1, len(headers))
    width = 15300
    col = width // count
    borders = "".join(f'<w:{edge} w:val="single" w:sz="4" w:space="0" w:color="9BAFC3"/>' for edge in ("top", "left", "bottom", "right", "insideH", "insideV"))
    parts = [f'<w:tbl><w:tblPr><w:tblW w:w="{width}" w:type="dxa"/><w:tblLayout w:type="fixed"/><w:tblBorders>{borders}</w:tblBorders><w:tblCellMar><w:top w:w="50" w:type="dxa"/><w:left w:w="60" w:type="dxa"/><w:bottom w:w="50" w:type="dxa"/><w:right w:w="60" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>{''.join(f"<w:gridCol w:w=\"{col}\"/>" for _ in headers)}</w:tblGrid>']
    for row_index, row in enumerate([headers, *rows]):
        parts.append("<w:tr>")
        for cell in row:
            fill = '<w:shd w:fill="DCE6F1"/>' if row_index == 0 else ""
            value = str(cell) if cell is not None else ""
            parts.append(f'<w:tc><w:tcPr><w:tcW w:w="{col}" w:type="dxa"/>{fill}</w:tcPr>{p_xml(value, bold=(row_index == 0), size=font_size)}</w:tc>')
        parts.append("</w:tr>")
    parts.append("</w:tbl>")
    return "".join(parts)


def h1(text):
    return p_xml(text, style="Heading1")


def h2(text):
    return p_xml(text, style="Heading2")


def bullet(text):
    return p_xml("• " + text)


def pct(x, den):
    return f"{x}/{den} ({100*x/den:.1f}%)" if den else "0/0"


def summarize():
    feature = json.loads((OUT / "safe_feature_targets.json").read_text(encoding="utf-8"))
    candidates = read_csv("safe_verified_candidates.csv")
    master = read_csv("safe_master_plan_348.csv")
    pilot = read_csv("safe_pilot_plan.csv")
    config = plan.read_config(OUT / "safe_collection_config.example.json")
    dry = plan.validate_manifest(OUT / "safe_master_plan_348.csv", config)
    status_counts = Counter(row["verification_status"] for row in candidates)
    verified = [row for row in candidates if row["verification_status"] in plan.ELIGIBLE_VERIFICATION]
    verified_domains = sorted({row["registered_domain"] for row in verified})
    all_domains = sorted({row["registered_domain"] for row in candidates if row["registered_domain"]})
    by_tier = {tier: [row for row in master if row["dataset_tier"] == tier] for tier in "ABC"}
    assigned_by_tier = {tier: [row for row in by_tier[tier] if row["candidate_id"]] for tier in "ABC"}
    assigned_cumulative = {}
    running = []
    for tier in "ABC":
        running.extend(assigned_by_tier[tier])
        assigned_cumulative[tier] = list(running)
    max_concentrations = {}
    for tier, rows in assigned_cumulative.items():
        max_concentrations[tier] = {
            "registered_domain": max(Counter(r["registered_domain"] for r in rows).values(), default=0),
            "hostname": max(Counter(r["hostname"] for r in rows).values(), default=0),
            "provisional_template_group": max(Counter(r["provisional_template_group"] for r in rows).values(), default=0),
        }
    snapshot = feature["snapshot"]
    p = feature["population"]
    return feature, candidates, verified, master, pilot, dry, status_counts, verified_domains, all_domains, by_tier, assigned_by_tier, assigned_cumulative, max_concentrations


def build_readiness(data):
    feature, candidates, verified, master, pilot, dry, statuses, verified_domains, all_domains, by_tier, assigned_by_tier, assigned_cumulative, concentration = data
    p = feature["population"]
    snap = feature["snapshot"]
    run_path, run = latest_pilot_capture()
    artifact_summary = pilot_artifact_summary(run)
    capture_records = (run or {}).get("captures", [])
    quality = latest_pilot_quality((run or {}).get("run_id")) if run else None
    capture_status_counts = Counter(row.get("capture_status", "UNKNOWN") for row in capture_records)
    disposition_counts = Counter(row.get("candidate_disposition", "UNVERIFIED") for row in candidates)
    authentication_relevance_counts = Counter(row.get("authentication_relevance", "UNKNOWN") for row in verified)
    active_expected_language = Counter(row["expected_language"] for row in verified)
    active_industry = Counter(row["industry"] for row in verified)
    active_function = Counter(row["page_function"] for row in verified)
    market_routes = Counter(row.get("country_market", "UNKNOWN") for row in verified)
    market_domains = {market: sorted({row["registered_domain"] for row in verified
                                     if row.get("country_market") == market and row["registered_domain"]})
                      for market in market_routes}
    pilot_capture_rows = [row for row in pilot if row.get("capture_status") != "BLOCKED_NO_RETRY"]
    blocked_pilot_rows = [row for row in pilot if row.get("capture_status") == "BLOCKED_NO_RETRY"]
    readiness = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "status": "PILOT_CAPTURED_REVIEW_PENDING" if run else "PREPARED_NO_LIVE_CAPTURE",
        "snapshot": {
            "database_path": snap["database_path"],
            "database_size_bytes": snap["database_size_bytes"],
            "database_mtime_local": snap["database_mtime_local"],
            "read_only_query_only": snap["read_only_query_only"],
            "artifact_root": snap["artifact_root"],
            "representatives": snap["stage_c_representatives"],
            "stage_d_decisions_by_label": snap["read_only_stage_d_decisions_by_label"],
            "snapshot_rows": snap["row_count_in_snapshot"],
            "completed_collection_runs": snap["completed_collection_runs"],
        },
        "phishing_baseline": {
            "population_rule": p["rule"], "n": p["n"], "label_conflicts": p["conflicted_labels"],
            "source_distribution": feature["source_distribution"],
            "unique_registered_domains": len({r["registered_domain"] for r in feature["sample_profiles"] if r["registered_domain"]}),
            "unique_hostnames": len({r["hostname"] for r in feature["sample_profiles"]}),
            "form_count_distribution": feature["distributions"]["form_count"],
            "function_heuristic_distribution": feature["distributions"]["function_inferred"],
            "language_heuristic_distribution": feature["distributions"]["language"],
            "url_numeric_distributions": feature["numeric_distributions"],
            "artifact_readiness_counts": feature["artifact_readiness_counts"],
            "noise_counts": feature["noise_counts"],
            "prior_report_manual_audit": feature["prior_report_manual_audit"],
            "flagged_ids_preserved": p["flagged_ids_preserved"],
            "flagged_holdout_impact": p["if_flagged_rows_held_out_for_review"],
        },
        "safe_candidate_research": {
            "routes_listed": len(candidates),
            "verified_url_or_function_routes": len(verified),
            "verified_registered_domains": len(verified_domains),
            "all_researched_registered_domains_including_holds": len(all_domains),
            "status_counts": dict(statuses),
            "candidate_disposition_counts": dict(disposition_counts),
            "international_verified_routes": sum(count for market, count in market_routes.items() if market != "VIETNAM"),
            "international_verified_domains": len({domain for market, domains in market_domains.items() if market != "VIETNAM" for domain in domains}),
            "vietnam_verified_routes": market_routes.get("VIETNAM", 0),
            "vietnam_verified_domains": len(market_domains.get("VIETNAM", [])),
            "verified_route_counts_by_country_market": dict(market_routes),
            "verified_domain_counts_by_country_market": {market: len(domains) for market, domains in market_domains.items()},
            "expected_language_counts_not_observed": dict(active_expected_language),
            "industry_counts_not_observed": dict(active_industry),
            "function_counts_not_observed": dict(active_function),
            "authentication_relevance_counts": dict(authentication_relevance_counts),
            "captured": len(capture_records),
            "capture_status_counts": dict(capture_status_counts),
            "safe_label_approved": 0,
            "candidate_urls_are_not_safe_labels": True,
        },
        "master_plan": {
            "target_slots": {"A": 116, "B_additions": 116, "C_additions": 116, "total": 348},
            "assigned_candidate_slots_by_addition_tier": {tier: len(rows) for tier, rows in assigned_by_tier.items()},
            "unfilled_slots_by_addition_tier": {tier: 116-len(rows) for tier, rows in assigned_by_tier.items()},
            "cumulative_candidate_counts": {tier: len(rows) for tier, rows in assigned_cumulative.items()},
            "cumulative_unfilled_targets": {tier: ({"A":116,"B":232,"C":348}[tier] - len(rows)) for tier, rows in assigned_cumulative.items()},
            "quota_caps": dry["quota_caps_and_current_checks"],
            "concentration_observed_in_assigned_candidates": concentration,
            "actual_template_family_quota": dry["actual_template_family_quota"],
            "unknown_template_rows": dry["assigned_rows_with_unknown_template_family"],
            "safe_a_subset_safe_b_subset_safe_c": True,
            "relationship_definition": "Tier A rows are included in cumulative B and C; B and C rows are additions only.",
        },
        "pilot": {
            "planned_urls": len(pilot),
            "distinct_registered_domains": len({row["registered_domain"] for row in pilot}),
            "capture_eligible_urls": len(pilot_capture_rows),
            "blocked_rows_not_requested": len(blocked_pilot_rows),
            "capture_started": run is not None,
            "capture_run_id": (run or {}).get("run_id"),
            "capture_record_count": len(capture_records),
            "capture_status_counts": dict(capture_status_counts),
            "artifact_completeness": artifact_summary,
            "quality_review": ({
                "report": "reports/safe_collection_plan/safe_pilot_quality_report.json",
                "manual_screenshot_qc_counts": quality.get("manual_screenshot_qc_counts"),
                "navigation_status_counts": quality.get("navigation_status_counts"),
                "sidecar_hash_size_integrity_ok_for_every_record": quality.get("artifact_summary", {}).get("sidecar_hash_size_integrity_ok_for_every_record"),
                "nonempty_text_artifacts": quality.get("artifact_summary", {}).get("nonempty_text_artifacts"),
                "valid_screenshots": quality.get("artifact_summary", {}).get("screenshot_qc_valid"),
                "feature_observations": {
                    key: quality.get("feature_observations", {}).get(key)
                    for key in ("usable_content_pages", "form_count_distribution", "pages_with_at_least_one_form",
                                "pages_without_form", "password_field_total", "pages_with_password_input",
                                "input_type_counts", "language_counts_on_usable_or_partial_content_pages")
                },
                "duplicate_review": quality.get("duplicate_review"),
                "issues": quality.get("issues"),
            } if quality else None),
            "run_record": str(run_path.relative_to(ROOT)) if run_path else None,
            "user_approval_required": True,
            "candidate_ids": [row["candidate_id"] for row in pilot],
        },
        "playwright_readiness": {
            "existing_collector": "backend.modules.collection.playwright.collector.PlaywrightCollector",
            "linux_user_and_network_namespace_check": "PRESENT_FAIL_CLOSED",
            "network_broker": "Pinned public IP/TLS connector; DNS and redirects checked; GET/HEAD only; bounded request and byte limits.",
            "redirect_hops": "Sanitized per-hop chain added to capture result; sensitive query values and opaque path values redacted.",
            "browser_policy": "Fresh context per URL, TLS verification on, downloads off, service workers blocked, WebSockets blocked, no custom user agent.",
            "configurable_context": ["viewport", "device_scale_factor", "locale", "timezone_id"],
            "wait_strategy": "domcontentloaded followed by bounded configured fixed wait",
            "artifact_bundle": ["page.html", "dom.json", "text.txt", "screenshot.png"],
            "safe_artifact_storage": "DB-free, append-only per-slot Bundle plus capture.json sidecar under data/web_collection/safe_staging; privacy redaction before publish.",
            "existing_capture_store_or_database_used": False,
            "dry_run": {key: dry[key] for key in ("collection_started", "database_opened", "browser_started", "network_used", "artifacts_created", "safe_label_or_stage_changes")},
            "dry_run_scope": "scripts/safe_collection/plan.py imports only standard-library CSV/JSON/path/URL parsing; it does not import browser, network, or SQLite code.",
        },
        "gaps_before_next_batch": [
            f"{dry['unfilled_slots_total']} of the 348 target URL slots remain unfilled; {len(verified)} source/function routes are verified and assigned.",
            "Actual template similarity has only been reviewed for this pilot; concentration caps still use a provisional page-function proxy until more content-visible captures are available.",
            "Pilot feature observations cover only visually usable content pages; incomplete shells, the 403 protection page and the failed navigation retain UNKNOWN feature values.",
            "All candidate URLs remain NOT_REVIEWED for SAFE labels and none is Stage D INCLUDE.",
            "Further captures should follow review of the blank/loading shells and resource failures; no blocked URL should be retried or worked around.",
            "A source verification result does not override CAPTCHA, anti-bot, login, personal-data, or terms restrictions encountered at capture time.",
        ],
        "authorization": {
            "live_collection_started": run is not None,
            "pilot_capture_started": run is not None,
            "requires_explicit_user_approval_before_capture": True,
            "approval_scope": "one pilot run only" if run else "not yet used",
            "database_or_production_stage_changes": False,
            "pilot_artifacts_written_to_dedicated_staging": run is not None,
        },
    }
    (OUT / "safe_collection_readiness.json").write_text(json.dumps(readiness, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return readiness


def report_blocks(data, readiness):
    feature, candidates, verified, master, pilot, dry, statuses, verified_domains, all_domains, by_tier, assigned_by_tier, assigned_cumulative, concentration = data
    quality = readiness["pilot"].get("quality_review") or {}
    quality_features = quality.get("feature_observations") or {}
    usable_content_pages = quality_features.get("usable_content_pages", 0)
    samples = feature["sample_profiles"]
    form = Counter("UNKNOWN" if r["form_features"]["form_count"] is None else str(r["form_features"]["form_count"]) for r in samples)
    has_form = sum(r["form_features"]["has_form"] is True for r in samples)
    has_form_known = sum(r["form_features"]["has_form"] is not None for r in samples)
    password_yes = sum((r["form_features"]["password_input_count"] or 0) > 0 for r in samples if r["form_features"]["password_input_count"] is not None)
    email_type = sum((r["form_features"]["email_type_input_count"] or 0) > 0 for r in samples if r["form_features"]["email_type_input_count"] is not None)
    email_or_user = sum((r["form_features"]["email_input_count"] or 0) > 0 for r in samples if r["form_features"]["email_input_count"] is not None)
    phone_type = sum((r["form_features"]["phone_type_input_count"] or 0) > 0 for r in samples if r["form_features"]["phone_type_input_count"] is not None)
    phone_inferred = sum((r["form_features"]["phone_input_count"] or 0) > 0 for r in samples if r["form_features"]["phone_input_count"] is not None)
    hidden_yes = sum((r["form_features"]["hidden_input_count"] or 0) > 0 for r in samples if r["form_features"]["hidden_input_count"] is not None)
    known_controls = sum(r["form_features"]["input_count"] or 0 for r in samples if r["form_features"]["input_count"] is not None)
    method_counts = Counter()
    for r in samples:
        method_counts.update(r["form_features"]["form_methods"])
    url_stats = feature["numeric_distributions"]
    def numfmt(x):
        return "—" if x is None else (f"{x:.2f}" if isinstance(x, (int, float)) else str(x))
    blocks = []
    add = blocks.append
    add(p_xml("ViPhish – SAFE 348 Master Plan", style="Title"))
    add(p_xml("Research snapshot, trusted-source candidate plan and offline collection readiness", style="Subtitle"))
    report_status = "Pilot captured; technical and label review pending" if readiness["pilot"]["capture_started"] else "Planning only; no live capture"
    prepared_date = datetime.now(ZoneInfo("Asia/Bangkok")).strftime("%d %B %Y").lstrip("0")
    add(p_xml(f"Prepared {prepared_date} | {report_status}; no SAFE label or Stage C/D change", bold=True, color="9C0006"))
    add(p_xml("Executive summary", style="Heading1"))
    add(p_xml(
        f"Current baseline: {feature['population']['n']} PHISHING rows satisfy the read-only rule Stage C=PHISHING and Stage D=INCLUDE. "
        f"Fresh resolver-based profiling found {has_form}/{has_form_known} pages with a readable selected HTML form and {password_yes}/114 with a password input. "
        f"The official-source investigation lists {len(verified)} verified-function URLs across {len(verified_domains)} registered domains, up from 43 routes across 25 domains, plus {statuses.get('BLOCKED',0)} blocked, {statuses.get('DEFERRED',0)} deferred and {sum(r.get('candidate_disposition') == 'UNVERIFIED' for r in candidates)} unverified routes. "
        f"The 348-slot plan assigns {len(assigned_by_tier['A'])} A additions, {len(assigned_by_tier['B'])} B additions and {len(assigned_by_tier['C'])} C additions; {dry['unfilled_slots_total']} URL slots remain unfilled. "
        f"The pilot capture status is {readiness['pilot']['capture_record_count']}/{readiness['pilot']['capture_eligible_urls']} attempted URLs, with {readiness['pilot']['artifact_completeness']['complete_four_artifact_bundles']} file-complete four-artifact bundles and {usable_content_pages} pages with visually usable content. "
        "No candidate is a SAFE label; no database, Stage C/D label or existing P artifact was changed."
    ))
    add(p_xml("There are four previously flagged P IDs (92920, 92945, 92928 and 92923). They remain in the 116-row INCLUDE baseline. If all four are later held out pending review, the effective training P count becomes 112 (3.4% fewer); this report makes no label or training decision."))

    add(h1("1. Snapshot and method"))
    snap = feature["snapshot"]
    add(p_xml(f"Database snapshot: {snap['database_size_bytes']:,} bytes; mtime {snap['database_mtime_local']}. CAPTURE_ROOT used: {snap['artifact_root']}. The labeled snapshot contains {snap['row_count_in_snapshot']:,} rows from {snap['completed_collection_runs']} completed collection runs; representative counts are {', '.join(f'{k} {v:,}' for k,v in snap['stage_c_representatives'].items())}."))
    add(p_xml("Read-only Stage D join: PHISHING INCLUDE 116, PHISHING EXCLUDE 126; SAFE INCLUDE 0, SAFE pending 1 and SAFE with no Stage D decision 3,148. This plan does not promote any of those SAFE representatives."))
    add(p_xml("Stage D decisions were read with SELECT only. The profile calls the existing repository snapshot SQL and MLArtifactResolver; it does not call review reconciliation. The resolver’s original, same-observation derived and recaptured artifact provenance is retained in safe_feature_targets.json."))
    add(table_xml(["Resolver readiness", "Rows"], [[k, v] for k, v in feature["artifact_readiness_counts"].items()], 17))
    add(p_xml("Availability means the resolver can locate a modality; it does not assert that every file is useful. HISTORICAL_MULTIMODAL_READY requires aligned historical visual and usable content; 114/116 pass. No semantic screenshot similarity score was computed."))

    add(h1("2. PHISHING feature targets"))
    add(h2("Forms and inputs"))
    add(table_xml(["Feature", "Observed", "Definition / caveat"], [
        ["Form count", "; ".join(f"{k}: {form[k]}" for k in sorted(form, key=lambda x: (x == "UNKNOWN", int(x) if x.isdigit() else 0))), "Selected resolved HTML; two rows have no selected HTML."],
        ["Any form", f"{has_form}/{has_form_known} known; 2 UNKNOWN", "84 observed with ≥1 <form>; count differs from older report and is recalculated from current resolver output."],
        ["Password input", f"{password_yes}/114 known ({100*password_yes/116:.1f}% of all 116)", "Exact type=password count; 2 UNKNOWN."],
        ["Email input type", f"{email_type}/114 known", "Exact type=email. Text username/email heuristics are separate."],
        ["Email or username inferred", f"{email_or_user}/114 known", "Includes exact email type and text fields with username/email identifiers."],
        ["Phone input type / inferred", f"{phone_type} exact tel; {phone_inferred} exact or name-hint inferred", "Two counts are kept distinct in the JSON."],
        ["Hidden input", f"{hidden_yes}/114 known", "At least one input type=hidden."],
        ["Form method", "; ".join(f"{k} {v}" for k,v in sorted(method_counts.items())), "Observed method attributes, defaulted to GET when absent."],
        ["Form purpose", "; ".join(f"{k}: {v}" for k,v in sorted(feature["distributions"]["function_inferred"].items())), "Heuristic from selected HTML visible text and input structure; not a human label."],
    ], 16))
    prior = feature["prior_report_manual_audit"]
    add(h2("Sector, brand evidence and function annotation from the prior audit"))
    add(p_xml("These are copied from the existing full research report’s manual audit tables for the same unchanged DB snapshot. They remain separate from the fresh HTML function heuristic above; the taxonomies are not equivalent."))
    add(table_xml(["Prior sector audit", "n"], [[k, v] for k, v in prior["sector_audit_counts"].items()], 16))
    add(table_xml(["Prior function annotation", "n"], [[k, v] for k, v in prior["function_annotation_counts"].items()], 15))
    brand = prior["brand_evidence"]
    add(p_xml(f"The prior audit says {brand['notes_with_brand_mention']}/116 review notes mention an explicit brand and {brand['notes_with_no_explicit_brand']}/116 do not. Overlapping content/DOM keyword counts: " + "; ".join(f"{k} {v}" for k,v in brand["overlapping_keyword_mentions"].items()) + ". These mentions do not adjudicate impersonation."))
    add(p_xml("Saved, overlapping technique signals in the prior audit: " + "; ".join(f"{k} {v}" for k,v in prior["saved_technique_signal_counts_overlapping"].items()) + ". The prior human evidence review categories are 76 confirmed, 36 likely, 2 insufficient and 2 suspected mislabels; no label is changed here."))
    add(h2("Language"))
    lang = feature["distributions"]["language"]
    known_lang = sum(v for k,v in lang.items() if k != "UNKNOWN")
    old_lang = feature["prior_report_manual_audit"]["language_classifier_counts"]
    add(p_xml(f"Fresh resolver-based visible-text heuristic: Vietnamese {lang.get('VI',0)}, English {lang.get('EN',0)}, bilingual {lang.get('BILINGUAL',0)}, other {lang.get('OTHER',0)}, unknown {lang.get('UNKNOWN',0)}. The prior report counted VI {old_lang['VI']}, EN {old_lang['EN']}, OTHER {old_lang['OTHER']}, UNKNOWN {old_lang['UNKNOWN']}; those totals are retained as a separate prior method because selected content and heuristic differ. The fresh method ignores hostname and HTML lang; it requires ≥100 letters and ≥20 words and uses script/word markers. The 46 fresh UNKNOWN pages need a post-capture visible-text pass, and this conservative classifier may under-call other Latin-script languages."))
    add(h2("URL numeric distributions"))
    metric_rows = []
    for key, value in url_stats.items():
        metric_rows.append([key, value["n"], numfmt(value["min"]), numfmt(value["max"]), numfmt(value["mean"]), numfmt(value["median"]), numfmt(value["stddev"]), numfmt(value["p25"]), numfmt(value["p75"]), numfmt(value["p90"])])
    add(table_xml(["Feature", "n", "Min", "Max", "Mean", "Median", "Stddev", "P25", "P75", "P90"], metric_rows, 14))
    add(p_xml("URL query values are never copied into the profile. One IP literal has no registered domain/TLD; registered-domain metrics have n=115. HTTPS is 88/116. The observed URL-length maximum (749) is a long outlier; model evaluation should use robust summaries and grouped splits."))

    add(h1("3. Noise and label uncertainty"))
    noise = feature["noise_counts"]
    add(table_xml(["Noise dimension", "Measured result", "Interpretation / next check"], [
        ["Label", f"Stage C conflict: {feature['population']['conflicted_labels']}; flagged P IDs: 4", "The four audit IDs stay INCLUDE. Prior report’s human audit classified 76 confirmed, 36 likely, 2 insufficient evidence, 2 suspected mislabels; independently review before any train set freeze."],
        ["Content", f"{noise['low_text_lt_80']} pages <80 visible chars; {noise['html_parse_unavailable']} HTML unavailable; {noise['partial_challenge']} resolver challenge flags", "Markup-derived text is not browser-computed visibility. Review short/challenge pages."],
        ["Structure", "Forms/inputs measured for 114 selected HTML files", "Resolver HTML profiles and the new parser agree on form counts; large outliers (13 forms, 150 button-like controls) need manual structural QC."],
        ["URL", f"{feature['numeric_distributions']['query_count']['n']} URLs; max query count {feature['numeric_distributions']['query_count']['max']}; query values not stored", "Tracking keys counted by name only; no token values included."],
        ["Visual", "Screenshot bytes available for all 116; dimensions: 1280×720 78, 1600×1200 30, 1365×768 8", "Blankness and semantic layout not scored. Existing capture configuration differences may be predictive shortcuts."],
        ["Exact duplicates", f"HTML duplicate rows beyond first: {noise['selected_html_duplicate_rows_beyond_first']}; screenshot duplicates beyond first: {noise['historical_screenshot_duplicate_rows_beyond_first']}", "Hashes come from resolver-selected HTML/historical screenshot. Near-template similarity remains unmeasured."],
        ["Capture provenance", "56 SUCCESS, 38 IMPORTED, 22 PARTIAL", "Source and capture process differ: Blacklist 59, F0 38, VN collection 19. Balance or group by source/capture policy during evaluation."],
    ], 15))
    add(p_xml("No combined noise score is reported. Content, structural, URL, visual, duplicate, capture and label noise remain separate so a challenge artifact is not treated like label uncertainty."))

    add(h1("4. Official-source investigation"))
    dispositions = Counter(row.get("candidate_disposition", "UNVERIFIED") for row in candidates)
    add(p_xml(f"The source pool contains {len(verified)} routes marked VERIFIED_FUNCTION across {len(verified_domains)} registered domains. Across {len(candidates)} route records and {len(all_domains)} domains, dispositions are " + "; ".join(f"{key} {value}" for key, value in sorted(dispositions.items())) + ". These statuses describe source/function research, not SAFE label approval or capture feasibility."))
    market_routes = Counter(row.get("country_market", "UNKNOWN") for row in verified)
    market_domains = {market: len({r["registered_domain"] for r in verified if r.get("country_market") == market}) for market in market_routes}
    add(p_xml("Verified-route market coverage: " + "; ".join(f"{market}: {market_routes[market]} routes / {market_domains[market]} registered domains" for market in sorted(market_routes)) + "."))
    add(p_xml("Industries in the verified pool: " + "; ".join(f"{k} {v}" for k,v in sorted(Counter(r['industry'] for r in verified).items())) + "."))
    auth_counts = readiness["safe_candidate_research"]["authentication_relevance_counts"]
    add(p_xml(f"Authentication relevance: {auth_counts.get('DIRECT_AUTHENTICATION',0)} direct sign-in/member routes; {auth_counts.get('ACCOUNT_RECOVERY',0)} recovery routes or guides; {auth_counts.get('ACCOUNT_CREATION',0)} registration routes; {auth_counts.get('ACCOUNT_ACCESS_SUPPORT',0)} account-access support pages; and {auth_counts.get('ACCOUNT_ACCESS_GUIDANCE',0)} sign-in guidance pages."))
    add(p_xml("Expected locale labels in the candidate manifest are proposals inferred from first-party page locale/path. The pilot CSV separately records observed features for 10 visually usable pages and preserves UNKNOWN for incomplete shells, the protection interstitial and failed navigation; see safe_pilot_quality_report.json."))
    add(p_xml("Representative first-party source checks include LinkedIn recovery https://www.linkedin.com/passwordReset; Viettel password recovery https://www.vietteltelecom.vn/quen-mat-khau; BIDV SmartBanking FAQ https://omni.bidv.com.vn/static/bidv/smartbanking-qa/vi.html; MOET admissions portal https://tuyensinh.moet.gov.vn/ts/; TopCV job search https://www.topcv.vn/viec-lam/; and Roblox login support https://en.help.roblox.com/hc/en-us/articles/360000495826-Logging-In-with-Your-Email. The candidate CSV stores the precise first-party evidence URL and 2026-12-08 check date for each route."))
    add(p_xml("Facebook and Instagram were recorded in the pilot audit as BLOCKED and were not requested again. Netflix and Spotify login are DEFERRED due reCAPTCHA; PayPal remains DEFERRED; Amazon's exact sign-in route remains UNVERIFIED. Other holds remain outside the master slots and capture queue."))

    add(h1("5. Source mix and selection strategy"))
    add(table_xml(["Option", "A target (116)", "Assessment"], [
        ["Trust-first 60/25/15", "≈70 direct / 29 existing verified / 17 trusted functional", "Not feasible as written: current Stage D has 0 SAFE INCLUDE; categories overlap unless primary source is exclusive. Do not fill the existing-verified share with SAFE_LIKELY."],
        ["Strong official 70/20/10", "≈81 direct / 23 existing verified / 12 trusted functional", "Also infeasible until verified existing SAFE are separately audited; official candidates are the present priority."],
        ["Distribution-matched", "Optimize after candidate capture/QC", "Recommended as the selection objective. Keep source as a monitored covariate; do not force source ratios that encode class."],
    ], 16))
    add(p_xml("Recommendation: use the official-first candidate pool for later batches, selecting from observed form/language/URL/industry and diversity gaps. Do not count URL verification as SAFE verification. If existing SAFE later passes owner, artifact and independent label review, evaluate it as an optional source rather than an automatic quota."))

    add(h1("6. Matching and bias controls"))
    add(p_xml("Match distributions rather than forcing brand pairs. Current P function heuristics are credential/login 72, recovery 19, payment/checkout 8, support 4, information/landing 6, search/tracking 2, other form 3 and unknown 2. Candidate page functions include account recovery, login guidance, support/help, payment information, warranty/search, booking, government/education information, recruitment search and gaming support."))
    add(p_xml("Proposed match score after SAFE capture: function .25; form count .10; input type/purpose .15; language .10; URL/path/query .10; domain .10; HTML/DOM structure .10; visual .05; noise/readiness .05. Normalize weights across observed features only, report coverage, and require coverage ≥.60 plus source and label gates. No SAFE score is computed now."))
    form_rate = 84 / 114
    password_rate = 75 / 114
    target_rows = []
    for tier, target in (("A", 116), ("B", 232), ("C", 348)):
        target_rows.append([tier, target, round(form_rate * target), round(password_rate * target), "Monitoring target only; confirm observed SAFE features after capture"])
    add(table_xml(["Tier", "SAFE target", "Form-present guide", "Password-input guide", "Use"], target_rows, 16))
    add(p_xml("The guide counts use known P artifacts only: 84/114 form-present and 75/114 password-present. They are not per-page requirements or collection quotas; unknowns stay missing, and support/information pages remain valid sources when they improve overall coverage."))
    add(p_xml("For categorical features report smoothed Jensen–Shannon divergence; for numeric URL/form features report Wasserstein distance and standardized mean difference; report missingness separately. Evaluate A, B and C independently. Do not use brand as the sole match criterion."))
    add(p_xml("Bias controls: keep capture configuration and screenshots comparable; measure source/capture metadata by class; use grouped split on registered domain, brand, template, campaign and capture session; report known-brand and brand-held-out tracks. Exact hash duplicates and reviewed near-templates must stay in one split. No shortcut features such as TLD or source should become the only separating signal."))

    add(h1("7. Dataset A/B/C plan"))
    dataset_rows = []
    for tier, target in (("A",116),("B",232),("C",348)):
        candidates_n = len(assigned_cumulative[tier])
        dataset_rows.append([tier, 116, target, len(assigned_by_tier[tier]), candidates_n, target-candidates_n, 0, "NOT_CAPTURED / 0 SAFE INCLUDE"])
    add(table_xml(["Dataset", "P fixed", "SAFE target", "New candidates in tier", "Cumulative candidate URLs", "Cumulative URL gap", "SAFE approved", "Status"], dataset_rows, 15))
    add(p_xml(f"A assigns {len(assigned_by_tier['A'])} candidate URLs and has {116-len(assigned_by_tier['A'])} unfilled additions. B adds {len(assigned_by_tier['B'])} URLs ({len(assigned_cumulative['B'])} cumulative, {232-len(assigned_cumulative['B'])} short). C adds {len(assigned_by_tier['C'])} URLs ({len(assigned_cumulative['C'])} cumulative, {348-len(assigned_cumulative['C'])} short). `safe_master_plan_348.csv` has exactly 116 rows in each tier; the 348 positions are capacity, not 348 confirmed URLs."))
    add(p_xml("Initial concentration caps use floor(target×10%) for registered domain and provisional template group, and floor(target×5%) for hostname: A 11/5/11, cumulative B 23/11/23, cumulative C 34/17/34. Current assigned-candidate maxima: " + "; ".join(f"{tier}: RD {values['registered_domain']}, host {values['hostname']}, function proxy {values['provisional_template_group']}" for tier,values in concentration.items()) + ". Actual template caps cannot be certified before capture."))
    add(p_xml("SAFE_A ⊆ SAFE_B ⊆ SAFE_C is represented by tier additions: B includes A+B and C includes A+B+C. No candidate URL repeats across tiers. Candidate row numbers are not Stage D records."))

    add(h1("8. Playwright and artifact readiness"))
    add(p_xml("The existing PlaywrightCollector already uses Chromium behind Linux user/network namespace isolation and a broker that resolves public destinations, verifies pinned public IP/TLS peers, checks every redirect, allows only GET/HEAD, limits requests/bytes and blocks private, loopback and metadata targets. It also blocks downloads, service workers and WebSockets; contexts are fresh per URL. The existing pipeline’s CaptureStore writes SQLite and stage transitions, so the SAFE adapter does not use it."))
    add(p_xml("Changes in this preparation: locale, timezone and device scale are now validated as bounded context options; the browser version and fixed wait settings are part of the SAFE run metadata; the broker returns a query-redacted redirect chain; the gated SAFE pilot path publishes sanitized Bundle artifacts and capture.json under a dedicated staging root, without SQLite. Existing form values are removed by the DOM extractor; SAFE storage additionally redacts sensitive URL query values and sensitive DOM keys before publishing."))
    add(p_xml("The offline dry-run is separate from the capture executor. It reads only CSV/JSON with standard-library code and validates schema, status, URL syntax, duplicates, tier counts, concentration proxy and config. It does not open SQLite, resolve DNS, import Playwright, create artifact folders or write the DB."))
    add(p_xml("The provisional template group is a page-function planning proxy, not an observed HTML template. Pilot exact-hash and screenshot review found no duplicate page content among usable pages; three identical screenshots came from generic blank app shells and are excluded from template analysis. Near-template similarity still needs review as the next diverse content pages are captured."))

    add(h1("9. Pilot list and capture"))
    pilot_rows = [[r["pilot_order"], r["candidate_id"], r["country_market"], r["expected_language"], r["registered_domain"], r["page_function"], r["capture_status"], r["proposed_url"]] for r in pilot]
    add(table_xml(["Order", "ID", "Market", "Lang.", "Registered domain", "Function", "Capture status", "Candidate URL"], pilot_rows, 12))
    capture = readiness["pilot"]
    qc_counts = (capture.get("quality_review") or {}).get("manual_screenshot_qc_counts") or {}
    quality_artifacts = capture.get("quality_review") or {}
    text_artifacts = quality_artifacts.get("nonempty_text_artifacts", 0)
    screenshot_artifacts = quality_artifacts.get("valid_screenshots", 0)
    add(p_xml(f"The pilot plan contains {capture['planned_urls']} audit rows: {capture['capture_eligible_urls']} public URLs were eligible for one capture and {capture['blocked_rows_not_requested']} previously blocked routes were retained as audit rows and not requested. All {capture['capture_record_count']} eligible routes have a run record; {capture['artifact_completeness']['complete_four_artifact_bundles']} have all four artifact files, {text_artifacts} have nonempty text and {screenshot_artifacts} have a valid screenshot. Manual screenshot QC: {qc_counts}. No input, submit, account creation, identity-provider continuation, payment or booking action was performed; the Canva 403 protection page was stopped and Reddit navigation was not retried."))
    if quality_features:
        add(p_xml(f"Feature observations from {quality_features.get('usable_content_pages', 0)} usable pages: forms per page {quality_features.get('form_count_distribution')}; {quality_features.get('pages_with_at_least_one_form')} pages had a form, {quality_features.get('pages_without_form')} had none, and {quality_features.get('pages_with_password_input')} pages contained a password input ({quality_features.get('password_field_total')} fields). Observed content language across usable/partial pages: {quality_features.get('language_counts_on_usable_or_partial_content_pages')}. Incomplete pages remain UNKNOWN; this small mixed-function pilot is descriptive, not a quota."))

    add(h1("10. Quality gates"))
    add(table_xml(["Gate", "Pass condition"], [
        ["1 Source", "First-party organization/domain and exact route evidence recorded; check date and status present."],
        ["2 Eligibility", "Public HTTP(S), public-IP broker passes every hop; no login, submit, CAPTCHA bypass, anti-bot or private content."],
        ["3 Capture", "Fresh context; same-session HTML, DOM, text and screenshot; status, time, browser config, redirect chain and hashes recorded."],
        ["4 Label", "Human SAFE rationale from page content, owner evidence and provenance; candidate status alone never sets SAFE or Stage D."],
        ["5 Features", "Form/input/language/function features extracted from content with UNKNOWN preserved and method recorded."],
        ["6 Balance", "Compare P/SAFE distributions for form, language, URL, function, domain and artifacts; review differences by tier."],
        ["7 Dedup", "Exact URL/HTML/DOM/text/screenshot hashes and near-template review; duplicates remain grouped."],
        ["8 Leakage", "Group train/test split by domain, brand, template, campaign and capture; report known-brand and unseen-brand evaluation."],
    ], 16))

    add(h1("11. Risks and open questions"))
    add(bullet(f"Only {len(verified)} of 348 candidate positions have an exact first-party function route; {dry['unfilled_slots_total']} slots remain unfilled. Do not synthesize routes or mark placeholders verified."))
    add(bullet("The pilot yielded 10 usable content pages, 1 partial page, 5 blank/loading shells, 1 HTTP 403 protection interstitial and 1 failed navigation. Broader template similarity remains uncertain until more content-visible pages are captured."))
    add(bullet("Language and page-function heuristics are conservative. Unknown counts remain explicit; review actual visible text after capture."))
    add(bullet("The old report says 86/116 P pages have forms; the current resolver-based selected HTML profile sees 84/114 with forms and 2 unknown. Use the current figures with the stated method, then reconcile extractor definitions before training."))
    add(bullet("Source bias is substantial: P sources are Blacklist 59, F0 38, VN collection 19; existing SAFE Stage D INCLUDE is 0. The approved candidate pool is official direct. Keep capture pipeline, browser config and artifact QC identical where possible; log source as metadata and test grouped/source-held-out results."))
    add(bullet("The 4 audit-flagged P IDs are not modified. If a reviewer holds them out later, the effective P population is 112; this must be visible in any training manifest."))

    add(h1("12. Execution order and approval conditions"))
    add(p_xml("The expanded pilot ran once and was reviewed for artifact integrity, visible content, features and exact duplicates. Before a later batch, review the remaining blank/loading shells and resource failures, verify source routes again, retain UNKNOWN for incomplete evidence, and make any SAFE rationale and Stage C/D decision manually. Re-run the offline dry-run before a separately approved batch."))
    if readiness["pilot"]["capture_started"]:
        add(p_xml(f"This session explicitly requested and ran the expanded pilot once. Run ID: {readiness['pilot']['capture_run_id']}. Review the staged bundles before any larger batch. The example config remains capture-disabled; no SAFE label or Stage C/D decision was assigned."))
    else:
        add(p_xml("The capture executor is prepared but remains disabled. Live collection has not started."))

    add(h1("Appendix A. Verified-function URL inventory"))
    for tier in "ABC":
        add(h2(f"Tier {tier} additions"))
        for row in [r for r in verified if r["slot_tier"] == tier]:
            add(p_xml(f"{row['candidate_id']} | {row['proposed_url']} | {row['brand']} | {row['industry']} / {row['page_function']} | expected {row['expected_language']} | {row['registered_domain']} | {row['verification_status']}" , size=16))
            add(p_xml(f"  Evidence: {row['verification_evidence']}", size=14, color="666666"))
    add(h1("Appendix B. Blocked and deferred routes"))
    for row in candidates:
        if row["verification_status"] in {"BLOCKED", "DEFERRED", "REJECTED"}:
            add(p_xml(f"{row['candidate_id']} | {row['verification_status']} | {row['proposed_url']} | {row['notes']}"))
    add(h1("Appendix C. Schemas, statuses and reproducibility"))
    add(p_xml("Candidate verification_status values: VERIFIED_URL (URL source confirmed, exact function not fully verified), VERIFIED_FUNCTION (first-party route/function evidence), NEEDS_VERIFICATION, BLOCKED, DEFERRED, REJECTED. Status describes source/route research only; it never means SAFE label approved. Slots without a candidate use slot_status=UNFILLED, verification_status=NEEDS_VERIFICATION, blank proposed_url and collection_status=UNFILLED."))
    add(p_xml("Master manifest fields include all requested fields plus slot_status, provisional_template_group, confidence_basis, expected_language_basis and template_group_basis. Expected page features remain UNKNOWN_NOT_CAPTURED. Confidence is source/function evidence only. `template_family` is UNKNOWN_PRECAPTURE."))
    add(p_xml("Reproducible commands: `python scripts/safe_collection/profile_phishing.py`; `python scripts/safe_collection/build_master_plan.py`; `python scripts/safe_collection/plan.py --dry-run`; `python scripts/safe_collection/analyze_pilot.py` (offline, latest staged run); `python scripts/safe_collection/build_report.py`. Tests were not run for this task. See scripts/safe_collection/README.md."))
    add(p_xml("First-party checks are recorded with dates and URLs in the CSV; examples include LinkedIn help, GitHub account docs, Viettel recovery, BIDV FAQ, Vietnam Post help, MOET admissions, TopCV jobs and Roblox support. Search/crawl evidence is not a substitute for rechecking a route immediately before a later approved capture."))
    return blocks


def styles_xml():
    return '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
 <w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="Calibri"/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="100" w:line="260" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>
 <w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>
 <w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:pPr><w:spacing w:after="180"/></w:pPr><w:rPr><w:b/><w:color w:val="17365D"/><w:sz w:val="40"/><w:szCs w:val="40"/></w:rPr></w:style>
 <w:style w:type="paragraph" w:styleId="Subtitle"><w:name w:val="Subtitle"/><w:basedOn w:val="Normal"/><w:rPr><w:color w:val="666666"/><w:i/><w:sz w:val="24"/></w:rPr></w:style>
 <w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="260" w:after="100"/></w:pPr><w:rPr><w:b/><w:color w:val="1F4E79"/><w:sz w:val="28"/><w:szCs w:val="28"/></w:rPr></w:style>
 <w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="180" w:after="70"/></w:pPr><w:rPr><w:b/><w:color w:val="365F91"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:style>
</w:styles>'''


def make_docx(path: Path, blocks):
    body = "".join(blocks)
    body += '''<w:sectPr><w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/><w:pgMar w:top="650" w:right="720" w:bottom="650" w:left="720" w:header="300" w:footer="300" w:gutter="0"/></w:sectPr>'''
    document = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>{body}</w:body></w:document>'''
    content_types = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/><Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/></Types>'''
    root_rels = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/></Relationships>'''
    document_rels = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>'''
    core = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>ViPhish SAFE 348 Master Plan</dc:title><dc:subject>Trusted SAFE data collection planning</dc:subject><dc:creator>ViPhish Research</dc:creator><dc:description>Read-only research and staged SAFE pilot review; no SAFE label or Stage C/D decision assigned.</dc:description></cp:coreProperties>'''
    app = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><Application>Microsoft Office Word</Application></Properties>'''
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("word/document.xml", document)
        zf.writestr("word/styles.xml", styles_xml())
        zf.writestr("word/_rels/document.xml.rels", document_rels)
        zf.writestr("docProps/core.xml", core)
        zf.writestr("docProps/app.xml", app)


def main():
    data = summarize()
    readiness = build_readiness(data)
    path = OUT / "ViPhish_SAFE_348_Master_Plan.docx"
    make_docx(path, report_blocks(data, readiness))
    print(json.dumps({"readiness": str(OUT / "safe_collection_readiness.json"), "report": str(path),
                      "bytes": path.stat().st_size, "verified_routes": readiness["safe_candidate_research"]["verified_url_or_function_routes"],
                      "pilot": readiness["pilot"]["planned_urls"]}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
