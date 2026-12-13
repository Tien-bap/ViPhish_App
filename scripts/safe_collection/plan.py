#!/usr/bin/env python3
"""Offline SAFE manifest validator. Uses CSV/JSON only; no DB, browser or network."""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "reports/safe_collection_plan/safe_master_plan_348.csv"
DEFAULT_CONFIG = ROOT / "reports/safe_collection_plan/safe_collection_config.example.json"
ALLOWED_VERIFICATION = {"VERIFIED_URL", "VERIFIED_FUNCTION", "NEEDS_VERIFICATION", "BLOCKED", "DEFERRED", "REJECTED"}
ELIGIBLE_VERIFICATION = {"VERIFIED_URL", "VERIFIED_FUNCTION"}
TIERS = ("A", "B", "C")
EXPECTED_COLUMNS = {
    "slot_id", "dataset_tier", "candidate_id", "proposed_url", "expected_final_url",
    "registered_domain", "hostname", "verification_status", "verification_evidence",
    "verification_checked_at", "collection_status", "review_status", "slot_status",
    "template_family", "provisional_template_group",
}


class PlanError(ValueError):
    pass


def parse_http_url(value: str):
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower().rstrip(".")
        # Access .port here so malformed ports fail in the syntax-only parser.
        _ = parsed.port
    except (TypeError, ValueError) as exc:
        raise PlanError("malformed URL") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not host:
        raise PlanError("URL must use http(s) and include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise PlanError("URL must not contain user information")
    return parsed, host


def read_config(path: Path) -> dict:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PlanError(f"cannot read JSON config: {type(exc).__name__}") from exc
    if not isinstance(config, dict):
        raise PlanError("config must be a JSON object")
    for forbidden in ("database", "database_path", "db_path", "capture_store", "stage_c_updates", "stage_d_updates"):
        if forbidden in config:
            raise PlanError(f"config contains DB/label mutation setting: {forbidden}")
    if not isinstance(config.get("capture_enabled"), bool):
        raise PlanError("config.capture_enabled must be boolean")
    browser = config.get("browser")
    if not isinstance(browser, dict):
        raise PlanError("config.browser must be an object")
    viewport = browser.get("viewport")
    if not isinstance(viewport, dict) or not all(isinstance(viewport.get(k), int) and viewport[k] > 0 for k in ("width", "height")):
        raise PlanError("browser.viewport needs positive integer width and height")
    if browser.get("javascript_enabled") is not True or browser.get("accept_downloads") is not False:
        raise PlanError("config must keep JavaScript enabled and downloads disabled for collector compatibility")
    if browser.get("custom_user_agent") not in (None, False, ""):
        raise PlanError("custom user-agent overrides are unsupported")
    if config.get("database_writes") is not False or config.get("stage_mutations") is not False:
        raise PlanError("database_writes and stage_mutations must both be false")
    network = config.get("network_policy")
    if not isinstance(network, dict):
        raise PlanError("config.network_policy must be an object")
    if network.get("schemes") != ["http", "https"]:
        raise PlanError("network schemes must be exactly HTTP and HTTPS")
    for key in ("reject_private_loopback_link_local_and_metadata_addresses", "validate_dns_and_every_redirect_hop", "stop_on_captcha_or_anti_bot"):
        if network.get(key) is not True:
            raise PlanError(f"network policy must enable {key}")
    for key in ("allow_login_or_form_submission", "allow_downloads", "proxy_rotation"):
        if network.get(key) is not False:
            raise PlanError(f"network policy must disable {key}")
    privacy = config.get("privacy_policy")
    if not isinstance(privacy, dict) or privacy.get("store_cookies") is not False or privacy.get("store_auth_headers") is not False:
        raise PlanError("privacy policy must disable cookie and auth-header storage")
    if privacy.get("redact_sensitive_url_query_values_before_persist") is not True:
        raise PlanError("privacy policy must redact sensitive query values before persistence")
    quality = config.get("quality_gates")
    if not isinstance(quality, dict) or quality.get("stage_d_include_automatic") is not False:
        raise PlanError("quality gates must keep Stage D manual")
    return config


def validate_manifest(path: Path, config: dict | None = None) -> dict:
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            fields = set(reader.fieldnames or [])
            missing = EXPECTED_COLUMNS - fields
            if missing:
                raise PlanError("missing columns: " + ", ".join(sorted(missing)))
            rows = list(reader)
    except OSError as exc:
        raise PlanError(f"cannot read manifest: {type(exc).__name__}") from exc
    if len(rows) != 348:
        raise PlanError(f"manifest must contain 348 rows; found {len(rows)}")

    ids = [row["slot_id"] for row in rows]
    if any(not value for value in ids) or len(set(ids)) != len(ids):
        raise PlanError("slot_id values must be non-empty and unique")
    counts = Counter(row["dataset_tier"] for row in rows)
    if counts != Counter({"A": 116, "B": 116, "C": 116}):
        raise PlanError("dataset_tier must contain exactly 116 A, 116 B, and 116 C additions")

    assigned_by_tier = {tier: [] for tier in TIERS}
    candidate_ids = set()
    canonical_urls = set()
    unfilled = 0
    for row in rows:
        slot_id = row["slot_id"]
        tier = row["dataset_tier"]
        status = row["verification_status"]
        if tier not in TIERS:
            raise PlanError(f"{slot_id}: invalid tier")
        if status not in ALLOWED_VERIFICATION:
            raise PlanError(f"{slot_id}: invalid verification_status {status!r}")
        has_url = bool(row["proposed_url"].strip())
        has_candidate = bool(row["candidate_id"].strip())
        slot_status = row["slot_status"]
        if not has_url:
            if has_candidate or slot_status != "UNFILLED" or row["collection_status"] != "UNFILLED":
                raise PlanError(f"{slot_id}: blank URL must be explicitly UNFILLED with no candidate")
            unfilled += 1
            continue
        if not has_candidate or slot_status != "CANDIDATE_ASSIGNED":
            raise PlanError(f"{slot_id}: URL requires a candidate_id and CANDIDATE_ASSIGNED slot_status")
        if status not in ELIGIBLE_VERIFICATION:
            raise PlanError(f"{slot_id}: non-verified status cannot occupy a collection slot")
        if row["collection_status"] != "PLANNED_NOT_CAPTURED" or row["review_status"] != "NOT_REVIEWED":
            raise PlanError(f"{slot_id}: current plan rows must remain uncollected and unreviewed")
        if row["expected_final_url"] not in ("UNKNOWN_NOT_CHECKED", "UNKNOWN", ""):
            # A final URL has not been live-tested; do not accept a fabricated redirect.
            raise PlanError(f"{slot_id}: expected_final_url must remain unknown before capture")
        try:
            parsed, host = parse_http_url(row["proposed_url"].strip())
        except PlanError as exc:
            raise PlanError(f"{slot_id}: {exc}") from exc
        if host != row["hostname"].strip().lower():
            raise PlanError(f"{slot_id}: hostname does not match proposed_url")
        domain = row["registered_domain"].strip().lower()
        if not domain or not (host == domain or host.endswith("." + domain)):
            raise PlanError(f"{slot_id}: registered_domain must be a suffix of hostname")
        if not row["verification_evidence"].strip() or not row["verification_checked_at"].strip():
            raise PlanError(f"{slot_id}: verified candidate requires evidence and checked date")
        candidate_id = row["candidate_id"].strip()
        if candidate_id in candidate_ids:
            raise PlanError(f"duplicate candidate_id across all tiers: {candidate_id}")
        candidate_ids.add(candidate_id)
        canonical = (parsed.scheme.lower(), host, parsed.port, parsed.path or "/", parsed.query, "")
        if canonical in canonical_urls:
            raise PlanError(f"duplicate URL across all tiers: {candidate_id}")
        canonical_urls.add(canonical)
        assigned_by_tier[tier].append(row)

    # Cumulative quotas use conservative integer floors for the percentage caps.
    # template_family is unobservable before collection, so the planning proxy is
    # checked here and actual template caps remain an explicit post-capture gate.
    caps = {
        116: {"registered_domain": 11, "hostname": 5, "provisional_template_group": 11},
        232: {"registered_domain": 23, "hostname": 11, "provisional_template_group": 23},
        348: {"registered_domain": 34, "hostname": 17, "provisional_template_group": 34},
    }
    cumulative = []
    quota_report = {}
    for tier, target in zip(TIERS, (116, 232, 348), strict=True):
        cumulative.extend(assigned_by_tier[tier])
        cap = caps[target]
        group_checks = {}
        for field, max_count in cap.items():
            values = [r[field].strip().lower() for r in cumulative if r[field].strip() and r[field].strip().upper() not in {"UNKNOWN", "UNKNOWN_PRECAPTURE", "UNASSESSED"}]
            distribution = Counter(values)
            violating = {key: count for key, count in distribution.items() if count > max_count}
            if violating:
                raise PlanError(f"cumulative {tier} exceeds {field} quota {max_count}: {violating}")
            group_checks[field] = {
                "cap": max_count, "largest_group": max(distribution.values(), default=0),
                "groups": len(distribution), "verified_candidates_counted": len(values),
                "unknown_group_rows": len(cumulative) - len(values),
                "distribution": dict(sorted(distribution.items())),
            }
        quota_report[tier] = {"cumulative_target": target, **group_checks}

    if config is not None:
        # A dry-run is always inert, even when a later capture config is being reviewed.
        pass
    eligible = []
    cumulative_ids = []
    for tier in TIERS:
        cumulative_ids.extend(row["candidate_id"] for row in assigned_by_tier[tier])
        eligible.append({"dataset": tier, "candidate_ids": list(cumulative_ids)})
    observed_template_unknown = sum(row["template_family"].strip().upper() in {"UNKNOWN_PRECAPTURE", "UNKNOWN", "UNASSESSED"} for row in rows if row["candidate_id"].strip())
    return {
        "valid": True,
        "mode": "OFFLINE_DRY_RUN",
        "manifest_rows": len(rows),
        "slot_counts": dict(sorted(counts.items())),
        "assigned_verified_candidate_counts_by_addition_tier": {tier: len(assigned_by_tier[tier]) for tier in TIERS},
        "unfilled_slots_by_tier": {tier: 116 - len(assigned_by_tier[tier]) for tier in TIERS},
        "unfilled_slots_total": unfilled,
        "unique_candidate_ids": len(candidate_ids),
        "unique_candidate_urls": len(canonical_urls),
        "cumulative_datasets": eligible,
        "quota_caps_and_current_checks": quota_report,
        "actual_template_family_quota": "NOT_ASSESSABLE_PRECAPTURE",
        "assigned_rows_with_unknown_template_family": observed_template_unknown,
        "collection_started": False,
        "database_opened": False,
        "browser_started": False,
        "network_used": False,
        "artifacts_created": False,
        "safe_label_or_stage_changes": False,
        "configuration": {
            "capture_enabled_in_example": config.get("capture_enabled") if config else None,
            "database_writes": config.get("database_writes") if config else None,
            "stage_mutations": config.get("stage_mutations") if config else None,
        },
        "eligible_candidates": [
            {"slot_id": row["slot_id"], "candidate_id": row["candidate_id"], "url": row["proposed_url"], "verification_status": row["verification_status"]}
            for tier in TIERS for row in assigned_by_tier[tier]
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="validate only; this is the only supported mode")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    args = parser.parse_args(argv)
    if not args.dry_run:
        parser.error("only --dry-run is supported by this offline validator")
    try:
        config = read_config(args.config)
        report = validate_manifest(args.manifest, config)
    except PlanError as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
