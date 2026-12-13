#!/usr/bin/env python3
"""Build a clean, 10-route pilot manifest for the integrated trusted_safe run."""
from __future__ import annotations

import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PLAN_DIR = ROOT / "reports/safe_collection_plan"
MASTER_PATH = PLAN_DIR / "safe_master_plan_348.csv"
OUTPUT_PATH = PLAN_DIR / "trusted_safe_pilot_plan.csv"

PILOT_IDS = [
    "SF005", "SF002", "SF065", "SF010", "SF023",
    "SF018", "SF017", "SF038", "SF020", "SF024",
]

OBJECTIVES = {
    "SF005": ("login", "Public sign-in shell, locale, visible text and artifact integrity", "Never enter an identifier or credential."),
    "SF002": ("recovery", "Public recovery route without requesting a reset", "Do not enter an email, phone number or recovery code."),
    "SF065": ("registration", "Registration form structure without account creation", "Do not enter personal data or submit the form."),
    "SF010": ("support", "Vietnamese FAQ content, visible forms and artifact integrity", "Do not submit questions or account details."),
    "SF023": ("search", "Public admissions search UI and page content", "Do not submit a query or application data."),
    "SF018": ("product service lookup", "Public warranty lookup structure and input types", "Do not enter a phone number or IMEI; do not submit a lookup."),
    "SF017": ("payment information", "Public payment-method information and URL metadata", "Do not enter payment data or proceed to checkout."),
    "SF038": ("service information", "Public telecom service information and page language", "Do not activate or purchase a service."),
    "SF020": ("booking information", "Public booking information and redirect behavior", "Do not start a booking or enter passenger details."),
    "SF024": ("public service information", "Government portal information and page structure", "Do not sign in or start a government-service transaction."),
}

FIELDS = [
    "pilot_order", "candidate_id", "slot_id", "dataset_tier", "proposed_url",
    "registered_domain", "hostname", "brand", "industry", "page_function",
    "verification_status", "verification_evidence", "verification_checked_at",
    "candidate_disposition", "country_market", "expected_language",
    "pilot_objective", "measurements", "expected_features_not_observed", "risk",
    "acceptance_criteria", "stop_or_exclude_if", "capture_status", "label_status",
]


def read_csv(path: Path):
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def main():
    master = read_csv(MASTER_PATH)
    eligible = {
        row["candidate_id"]: row for row in master
        if row.get("candidate_id") and row.get("verification_status") == "VERIFIED_FUNCTION"
        and row.get("slot_status") == "CANDIDATE_ASSIGNED"
        and row.get("collection_status") == "PLANNED_NOT_CAPTURED"
    }
    if not 8 <= len(PILOT_IDS) <= 12 or len(set(PILOT_IDS)) != len(PILOT_IDS):
        raise ValueError("integrated pilot must contain 8 to 12 unique candidates")
    missing = sorted(set(PILOT_IDS) - set(eligible))
    if missing:
        raise ValueError(f"pilot candidates are not assigned verified master routes: {missing}")
    selected = [eligible[candidate_id] for candidate_id in PILOT_IDS]
    domains = {row["registered_domain"] for row in selected}
    functions = [row["page_function"].lower() for row in selected]
    required = {
        "login": any("login" in value for value in functions),
        "recovery": any("recovery" in value for value in functions),
        "registration": any("registration" in value for value in functions),
        "support": any(any(word in value for word in ("support", "faq", "help")) for value in functions),
        "search": any("search" in value for value in functions),
        "product_or_service_information": any(any(word in value for word in ("payment", "warranty", "service_information")) for value in functions),
    }
    if len(domains) < 8 or not all(required.values()):
        raise ValueError("pilot diversity constraints are not satisfied")

    rows = []
    for order, row in enumerate(selected, 1):
        objective, measurement, risk = OBJECTIVES[row["candidate_id"]]
        rows.append({
            "pilot_order": order,
            "candidate_id": row["candidate_id"],
            "slot_id": row["slot_id"],
            "dataset_tier": row["dataset_tier"],
            "proposed_url": row["proposed_url"],
            "registered_domain": row["registered_domain"],
            "hostname": row["hostname"],
            "brand": row["brand"],
            "industry": row["industry"],
            "page_function": row["page_function"],
            "verification_status": row["verification_status"],
            "verification_evidence": row["verification_evidence"],
            "verification_checked_at": row["verification_checked_at"],
            "candidate_disposition": row["candidate_disposition"],
            "country_market": row["country_market"],
            "expected_language": row["expected_language"],
            "pilot_objective": objective,
            "measurements": measurement,
            "expected_features_not_observed": "UNKNOWN_UNTIL_CAPTURE; do not infer forms, language or visual features from the brand or URL",
            "risk": risk,
            "acceptance_criteria": "Public HTTP(S) route; one isolated GET capture; same-session artifacts with verified hashes; no login, input, submit, CAPTCHA bypass, anti-bot evasion or transaction; source provenance retained.",
            "stop_or_exclude_if": "Stop on challenge/anti-bot; login or personal data requirement; redirect outside the verified registered domain; blank/error content; or any action would change account/service state.",
            "capture_status": "NOT_STARTED",
            "label_status": "NOT_REVIEWED_NOT_SAFE_APPROVED",
        })
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT_PATH.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {len(rows)} pilot routes across {len(domains)} registered domains: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
