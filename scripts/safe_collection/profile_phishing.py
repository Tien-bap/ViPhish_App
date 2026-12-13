#!/usr/bin/env python3
"""Read-only profile of current Stage C PHISHING / Stage D INCLUDE rows.

This command never reconciles Stage D and never writes to the project database.
It uses the canonical repository snapshot query and MLArtifactResolver, while
opening both SQLite files in read-only/query-only mode.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import statistics
import sys
from collections import Counter
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from backend.paths import CAPTURE_ROOT, MAIN_DATABASE  # noqa: E402
from backend.repositories.ml_artifacts import MLArtifactResolver, safe_artifact_path  # noqa: E402
from backend.repositories.research import ResearchRepository, ro  # noqa: E402


FLAGGED_IDS = {"92920", "92945", "92928", "92923"}
PRIOR_REPORT_AUDIT = {
    "source": "reports/ViPhish_Phishing_SAFE_Dataset_Research.docx, existing audit tables; same unchanged DB snapshot",
    "sector_audit_counts": {
        "business_or_tool": 38, "social_media": 35, "finance": 12, "ecommerce": 7,
        "other": 6, "unknown": 4, "digital_assets": 3, "government_public_service": 3,
        "banking": 2, "gaming": 2, "logistics": 2, "education": 1, "telecommunications": 1,
    },
    "function_annotation_counts": {
        "login_credential": 38,
        "login_plus_account_verification": 22,
        "payment_financial": 18,
        "login_plus_payment_financial": 11,
        "account_verification": 7,
        "verification_plus_payment": 7,
        "unclear_review": 7,
        "login_verification_payment": 4,
        "authentication_like_form_inferred": 2,
    },
    "language_classifier_counts": {"VI": 14, "EN": 34, "OTHER": 11, "UNKNOWN": 57},
    "brand_evidence": {
        "notes_with_no_explicit_brand": 105,
        "notes_with_brand_mention": 11,
        "overlapping_keyword_mentions": {
            "Meta": 50, "Google": 38, "Facebook": 36, "Apple": 27,
            "Instagram": 22, "Microsoft": 19, "Zalo": 9, "WordPress": 9,
        },
        "warning": "Keyword mentions overlap and do not establish verified impersonation; impersonation was not adjudicated for all 116.",
    },
    "saved_technique_signal_counts_overlapping": {
        "brand_impersonation": 109, "credential_harvesting": 75, "fake_login": 69,
        "account_verification_scam": 40, "financial_scam": 32, "fake_payment": 30,
        "reward_promotion_scam": 18,
    },
    "label_evidence_review": {
        "confirmed": 76, "likely": 36, "insufficient": 2, "suspected_mislabel": 2,
        "interpretation": "Prior human evidence review categories, not current automatic label changes.",
    },
}
VI_MARKERS = (
    "đăng nhập", "đăng ký", "mật khẩu", "tài khoản", "liên hệ", "sản phẩm",
    "dịch vụ", "thanh toán", "khách hàng", "điện thoại", "xác minh", "mã otp",
    "hỗ trợ", "quên mật khẩu", "nhập mã", "tiếp tục", "để", "và", "của",
    "cho", "không", "các", "một", "người", "được", "với", "trong", "này",
)
EN_MARKERS = (
    "sign in", "sign up", "log in", "password", "account", "contact", "products",
    "services", "payment", "customer", "phone number", "verify", "one-time code",
    "support", "forgot password", "continue", "the", "and", "your", "you", "for",
    "with", "this", "from", "have", "our", "are", "is", "to", "of", "in", "on",
)
OTHER_MARKERS = {
    "es": ("bienvenido", "inicio", "iniciar sesión", "cuenta", "servicios", "contacto", "para", "con", "una", "que", "los", "las", "del", "nosotros"),
    "pt": ("bem-vindo", "entrar", "conta", "serviços", "contato", "senha", "você", "para", "com", "uma", "que", "não", "cliente"),
    "fr": ("bienvenue", "connexion", "mot de passe", "compte", "services", "contact", "vous", "notre", "votre", "avec", "pour", "dans", "produits"),
    "de": ("willkommen", "anmelden", "passwort", "konto", "kontakt", "leistungen", "ihre", "wir", "nicht", "und", "für", "produkte"),
    "id": ("selamat datang", "masuk", "kata sandi", "layanan", "hubungi", "akun", "anda", "yang", "dengan", "untuk", "dan"),
    "tr": ("hoş geldiniz", "giriş yap", "şifre", "hesap", "hizmetler", "iletişim", "ürünler", "müşteri", "için", "ile", "şimdi"),
}
TRACKING_KEYS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "gclid", "fbclid", "msclkid", "yclid", "ref", "referrer", "source",
}


def pct(values: list[float], p: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * p
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def numeric_summary(values: list[float]) -> dict:
    values = [float(x) for x in values if x is not None]
    if not values:
        return {key: None for key in ("n", "min", "max", "mean", "median", "stddev", "p25", "p75", "p90")}
    return {
        "n": len(values), "min": min(values), "max": max(values),
        "mean": statistics.fmean(values), "median": statistics.median(values),
        "stddev": statistics.pstdev(values), "p25": pct(values, .25),
        "p75": pct(values, .75), "p90": pct(values, .90),
    }


def language_from_visible_text(text: str) -> tuple[str, dict]:
    """Conservative word/script heuristic; ignores hostnames and HTML lang."""
    compact = " ".join(text.split()).casefold()
    letters = [c for c in compact if c.isalpha()]
    words = re.findall(r"[\w’'-]+", compact, flags=re.UNICODE)
    evidence = {"method": "visible-text markers + script ratios", "letter_count": len(letters), "word_count": len(words)}
    if len(letters) < 100 or len(words) < 20:
        return "UNKNOWN", {**evidence, "confidence": 0.0, "reason": "insufficient_visible_text"}
    scripts = {
        "CJK": sum("\u4e00" <= c <= "\u9fff" or "\u3040" <= c <= "\u30ff" or "\uac00" <= c <= "\ud7af" for c in letters),
        "CYRILLIC": sum("\u0400" <= c <= "\u04ff" for c in letters),
        "ARABIC": sum("\u0600" <= c <= "\u06ff" for c in letters),
        "THAI": sum("\u0e00" <= c <= "\u0e7f" for c in letters),
        "DEVANAGARI": sum("\u0900" <= c <= "\u097f" for c in letters),
    }
    script, count = max(scripts.items(), key=lambda item: item[1])
    if count / len(letters) >= .30:
        return "OTHER", {**evidence, "confidence": min(.99, .65 + count / len(letters) * .34), "script": script}
    def marker_count(marker):
        return len(re.findall(r"(?<!\w)" + re.escape(marker) + r"(?!\w)", compact))
    vi_count = sum(marker_count(marker) for marker in VI_MARKERS)
    en_count = sum(marker_count(marker) for marker in EN_MARKERS)
    other_scores = {lang: sum(marker_count(marker) for marker in markers) for lang, markers in OTHER_MARKERS.items()}
    other_lang, other_count = max(other_scores.items(), key=lambda item: item[1])
    vi_accent = sum(c in "ăâđêôơưáàảãạấầẩẫậắằẳẵặéèẻẽẹếềểệíìỉĩịóòỏõọốồổộớờởỡợúùủụứừửữựýỳỷỹỵ" for c in compact)
    vi_score = vi_count + min(vi_accent, 20) * .15
    total = vi_score + en_count
    if vi_score >= 5 and en_count >= 5 and min(vi_score, en_count) / max(vi_score, en_count) >= .50:
        return "BILINGUAL", {**evidence, "confidence": .70, "vi_score": round(vi_score, 2), "en_score": en_count}
    if other_count >= 8 and other_count > max(vi_score, en_count) * 1.30:
        return "OTHER", {**evidence, "confidence": .72, "other_language_hint": other_lang, "other_score": other_count, "vi_score": round(vi_score, 2), "en_score": en_count}
    if vi_score >= 5 and vi_score >= en_count * 1.35:
        return "VI", {**evidence, "confidence": round(min(.95, .55 + vi_score / max(total, 1) * .4), 3), "vi_score": round(vi_score, 2), "en_score": en_count}
    if en_count >= 5 and en_count >= vi_score * 1.35:
        return "EN", {**evidence, "confidence": round(min(.95, .55 + en_count / max(total, 1) * .4), 3), "vi_score": round(vi_score, 2), "en_score": en_count}
    return "UNKNOWN", {**evidence, "confidence": .25, "reason": "ambiguous_marker_balance", "vi_score": round(vi_score, 2), "en_score": en_count}


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.inputs = Counter()
        self.hidden_inputs = 0
        self.textarea_count = 0
        self.select_count = 0
        self.button_count = 0
        self._skip = 0
        self._body = False
        self.visible_parts = []
        self.form_methods = Counter()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("script", "style", "noscript", "svg", "template"):
            self._skip += 1
        if tag == "body":
            self._body = True
        if tag == "form":
            method = (attrs.get("method") or "GET").strip().upper()
            self.forms.append(method)
            self.form_methods[method] += 1
        if tag == "input":
            kind = (attrs.get("type") or "text").strip().lower()
            self.inputs[kind] += 1
            self.hidden_inputs += int(kind == "hidden")
            if kind == "text":
                hints = " ".join(str(attrs.get(k) or "") for k in ("name", "id", "autocomplete", "placeholder", "aria-label")).lower()
                if any(word in hints for word in ("phone", "mobile", "tel")):
                    self.inputs["phone_inferred"] += 1
                if any(word in hints for word in ("email", "username", "user_name", "identifier")):
                    self.inputs["email_or_username_inferred"] += 1
        if tag == "textarea":
            self.textarea_count += 1
        if tag == "select":
            self.select_count += 1
        if tag in ("button", "input") and (tag == "button" or attrs.get("type", "").lower() in ("submit", "button")):
            self.button_count += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript", "svg", "template") and self._skip:
            self._skip -= 1
        if tag == "body":
            self._body = False

    def handle_data(self, data):
        if self._body and not self._skip:
            self.visible_parts.append(data)

    @property
    def visible_text(self):
        return " ".join(" ".join(self.visible_parts).split())


def infer_form_purpose(parser: PageParser, visible_text: str) -> tuple[str, str]:
    text = visible_text.casefold()
    if any(x in text for x in ("forgot password", "reset password", "quên mật khẩu", "khôi phục tài khoản", "recover account")):
        return "RECOVERY", "visible_text_keyword_rule"
    if parser.inputs.get("password", 0) or any(x in text for x in ("sign in", "log in", "đăng nhập", "mật khẩu")):
        return "LOGIN_OR_CREDENTIAL", "visible_text_and_input_rule"
    if any(x in text for x in ("checkout", "payment", "thanh toán", "nạp tiền", "pay now")):
        return "PAYMENT_OR_CHECKOUT", "visible_text_keyword_rule"
    if any(x in text for x in ("search", "tìm kiếm", "tra cứu", "track your", "tracking")):
        return "SEARCH_OR_TRACKING", "visible_text_keyword_rule"
    if any(x in text for x in ("support", "help center", "hỗ trợ", "liên hệ", "customer service")):
        return "SUPPORT", "visible_text_keyword_rule"
    if parser.forms:
        return "FORM_OTHER", "form_present_otherwise_unclassified"
    if visible_text:
        return "INFORMATION_OR_LANDING", "no_form_visible_text"
    return "UNKNOWN", "no_usable_content"


def _percentile_bins(rows: list[dict], key: str) -> dict:
    vals = [r[key] for r in rows if isinstance(r.get(key), (int, float))]
    return numeric_summary(vals)


def _resolve_capture_files(resolver, sample):
    result = resolver.resolve(sample["url_id"], sample["capture_id"], sample.get("source_sample_id"))
    capture_ids = {int(sample["capture_id"])}
    for descriptor in (result.get("selected_html"),
                       result.get("historical_capture", {}).get("dom"),
                       result.get("historical_capture", {}).get("screenshot"),
                       result.get("historical_capture", {}).get("text")):
        if descriptor:
            capture_ids.add(int(descriptor["capture_id"]))
    marks = ",".join("?" for _ in capture_ids)
    with ro(MAIN_DATABASE) as connection:
        captures = {int(row["id"]): dict(row) for row in connection.execute(
            f"SELECT id,url_id,capture_status,captured_at,final_url,html_path,dom_path,screenshot_path,metadata FROM web_captures WHERE id IN ({marks})",
            sorted(capture_ids),
        )}
    paths = {}
    for modality, descriptor in (("html", result.get("selected_html")),
                                 ("dom", result.get("historical_capture", {}).get("dom")),
                                 ("screenshot", result.get("historical_capture", {}).get("screenshot")),
                                 ("text", result.get("historical_capture", {}).get("text"))):
        if not descriptor:
            continue
        cap = captures.get(int(descriptor["capture_id"]))
        if not cap:
            continue
        stored = cap.get({"html": "html_path", "dom": "dom_path", "screenshot": "screenshot_path"}.get(modality, ""))
        if modality == "text":
            try:
                metadata = json.loads(cap.get("metadata") or "{}")
            except (TypeError, ValueError):
                metadata = {}
            stored = metadata.get("text_path")
        path = safe_artifact_path(CAPTURE_ROOT, stored)
        if path:
            paths[modality] = path
    return result, paths


def build_profile() -> dict:
    snapshot = object.__new__(ResearchRepository)
    snapshot.main_db = Path(MAIN_DATABASE).resolve()
    with ro(MAIN_DATABASE) as connection:
        runs = snapshot._labeled_dataset_runs(connection)
        run_ids = [run["run_id"] for run in runs]
        rows = [dict(row) for row in connection.execute(
            snapshot._labeled_dataset_ctes(run_ids) + " SELECT * FROM records_with_conflicts",
            {"run_ids": json.dumps(run_ids)},
        )]
        reviews = {row["normalized_url"]: dict(row) for row in connection.execute(
            "SELECT normalized_url,decision,reviewed_at FROM ml_dataset_reviews"
        )}
        representative = [r for r in rows if r["representative_rank"] == 1]
        stage_d_by_label = Counter((row["phishing_label"], reviews.get(row["normalized_url"], {}).get("decision", "NO_DECISION")) for row in representative)
        selected = []
        for row in representative:
            review = reviews.get(row["normalized_url"])
            if row["phishing_label"] == "PHISHING" and review and review["decision"] == "INCLUDE":
                row["stage_d_review"] = review
                selected.append(row)
        url_ids = {int(row["sample_id"]) for row in selected}
        urls = {int(row["id"]): dict(row) for row in connection.execute(
            "SELECT id,hostname,registered_domain,original_url,normalized_url FROM urls"
        ) if int(row["id"]) in url_ids}

    if len(selected) != 116:
        raise RuntimeError(f"Expected 116 current PHISHING INCLUDE rows; found {len(selected)}")

    resolver = MLArtifactResolver(MAIN_DATABASE, CAPTURE_ROOT)
    sample_profiles = []
    for row in selected:
        url_id = int(row["sample_id"])
        capture_id = int(row["capture_id"])
        sample_id = str(row.get("source_sample_id") or row["sample_id"])
        sample = {**row, "url_id": url_id, "capture_id": capture_id}
        resolved, paths = _resolve_capture_files(resolver, sample)
        url = urls[url_id]
        parsed = urlsplit(row["original_url"] or "")
        host = (url.get("hostname") or parsed.hostname or "").lower()
        registered = url.get("registered_domain")
        selected_html = paths.get("html")
        parser = PageParser()
        html_ok = False
        if selected_html:
            try:
                if selected_html.stat().st_size <= 32 * 1024 * 1024:
                    parser.feed(selected_html.read_text(encoding="utf-8-sig", errors="strict"))
                    parser.close()
                    html_ok = True
            except (OSError, UnicodeError, ValueError):
                pass
        visible = parser.visible_text if html_ok else ""
        language, lang_detail = language_from_visible_text(visible)
        purpose, purpose_method = infer_form_purpose(parser, visible)
        query = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=False)
        path_parts = [part for part in parsed.path.split("/") if part]
        ip_host = bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))
        tld = host.rsplit(".", 1)[-1] if "." in host and not ip_host else None
        flagged = sample_id in FLAGGED_IDS or str(url_id) in FLAGGED_IDS
        if ip_host:
            subdomain_count = None
        elif registered and host.endswith("." + registered):
            subdomain_count = max(0, len(host[:-(len(registered) + 1)].split(".")))
        elif host == registered:
            subdomain_count = 0
        else:
            subdomain_count = None
        modality = resolved["readiness"]
        selected_desc = resolved.get("selected_html") or {}
        screenshot_desc = resolved.get("historical_capture", {}).get("screenshot") or {}
        screenshot_size = None
        if paths.get("screenshot"):
            try:
                from PIL import Image
                with Image.open(paths["screenshot"]) as image:
                    screenshot_size = list(image.size)
            except Exception:
                screenshot_size = None
        marker_text = visible.casefold()
        noise = {
            "content_noise": {
                "visible_text_char_count": len(visible),
                "low_text_lt_80": bool(visible) and len(visible) < 80,
                "challenge_marker_present": bool(re.search(r"captcha|recaptcha|hcaptcha|verify.{0,20}human|security check", marker_text)),
                "html_parse_available": html_ok,
            },
            "capture_noise": {
                "capture_status": row.get("capture_status"),
                "partial_challenge": bool(modality.get("PARTIAL_CHALLENGE")),
                "all_historical_modalities_aligned": bool(modality.get("HISTORICAL_MULTIMODAL_READY")),
            },
            "structural_noise": {
                "html_available": html_ok,
                "form_count": len(parser.forms) if html_ok else None,
                "input_count": sum(parser.inputs.values()) if html_ok else None,
                "hidden_input_count": parser.hidden_inputs if html_ok else None,
            },
            "url_noise": {
                "query_parameter_count": len(query),
                "tracking_parameter_count": sum(key.casefold() in TRACKING_KEYS for key, _ in query),
                "query_values_recorded": False,
            },
            "visual_noise": {"screenshot_dimensions": screenshot_size, "blankness_assessed": False},
            "label_uncertainty": {
                "label_conflict": bool(row.get("label_conflict")),
                "manual_review_flagged": flagged,
                "stage_d_include_preserved": True,
            },
        }
        form_types = sorted({key for key, count in parser.inputs.items() if count})
        sample_profiles.append({
            "sample_id": sample_id,
            "url_sample_id": url_id,
            "capture_id": capture_id,
            "hostname": host,
            "registered_domain": registered,
            "source_collection": row.get("collection_source"),
            "capture_status": row.get("capture_status"),
            "final_url_host": (urlsplit(row.get("final_url") or "").hostname or "").lower(),
            "label_conflict": bool(row.get("label_conflict")),
            "url_features": {
                "url_length": len(row["original_url"] or ""),
                "hostname_length": len(host),
                "registered_domain_length": len(registered) if registered else None,
                "path_length": len(parsed.path or ""),
                "path_depth": len(path_parts),
                "query_count": len(query),
                "subdomain_count": subdomain_count,
                "digit_count_hostname": sum(char.isdigit() for char in host),
                "hyphen_count_hostname": host.count("-"),
                "tld": tld,
                "https": parsed.scheme.lower() == "https",
                "ip_literal_host": ip_host,
            },
            "form_features": {
                "form_count": len(parser.forms) if html_ok else None,
                "has_form": bool(parser.forms) if html_ok else None,
                "input_count": sum(parser.inputs.values()) if html_ok else None,
                "input_types": {key: parser.inputs[key] for key in sorted(parser.inputs)},
                "password_input_count": parser.inputs.get("password", 0) if html_ok else None,
                "email_input_count": parser.inputs.get("email", 0) + parser.inputs.get("email_or_username_inferred", 0) if html_ok else None,
                "email_type_input_count": parser.inputs.get("email", 0) if html_ok else None,
                "email_or_username_inferred_count": parser.inputs.get("email_or_username_inferred", 0) if html_ok else None,
                "phone_input_count": parser.inputs.get("tel", 0) + parser.inputs.get("phone_inferred", 0) if html_ok else None,
                "phone_type_input_count": parser.inputs.get("tel", 0) if html_ok else None,
                "phone_inferred_count": parser.inputs.get("phone_inferred", 0) if html_ok else None,
                "hidden_input_count": parser.hidden_inputs if html_ok else None,
                "textarea_count": parser.textarea_count if html_ok else None,
                "select_count": parser.select_count if html_ok else None,
                "button_count": parser.button_count if html_ok else None,
                "form_methods": dict(sorted(parser.form_methods.items())),
                "purpose": purpose,
                "purpose_method": purpose_method,
                "purpose_is_inferred": True,
            },
            "language": {"class": language, **lang_detail},
            "artifact_readiness": {
                "resolver": {key: bool(value) for key, value in modality.items()},
                "selected_html_type": selected_desc.get("artifact_type"),
                "selected_html_alignment": selected_desc.get("capture_alignment"),
                "selected_html_sha256": selected_desc.get("sha256"),
                "screenshot_sha256": screenshot_desc.get("sha256"),
                "screenshot_dimensions": screenshot_size,
                "selected_html_readable": html_ok,
                "historical_capture_id": resolved.get("historical_capture", {}).get("capture_id"),
            },
            "noise": noise,
            "audit_flag_ids": flagged,
        })

    categories = {
        "source_collection": Counter(str(r["source_collection"]) for r in sample_profiles),
        "language": Counter(r["language"]["class"] for r in sample_profiles),
        "function_inferred": Counter(r["form_features"]["purpose"] for r in sample_profiles),
        "form_count": Counter(str(r["form_features"]["form_count"]) if r["form_features"]["form_count"] is not None else "UNKNOWN" for r in sample_profiles),
        "capture_status": Counter(str(r["capture_status"]) for r in sample_profiles),
        "tld": Counter(r["url_features"]["tld"] or "UNKNOWN" for r in sample_profiles),
    }
    artifact_flags = sorted({key for r in sample_profiles for key in r["artifact_readiness"]["resolver"]})
    artifact_counts = {key: sum(bool(r["artifact_readiness"]["resolver"].get(key)) for r in sample_profiles) for key in artifact_flags}
    numeric_keys = (
        "url_length", "hostname_length", "registered_domain_length", "path_length", "path_depth",
        "query_count", "subdomain_count", "digit_count_hostname", "hyphen_count_hostname",
    )
    numeric = {key: _percentile_bins(sample_profiles, key) for key in ()}
    for key in numeric_keys:
        numeric[key] = numeric_summary([r["url_features"][key] for r in sample_profiles if r["url_features"][key] is not None])
    html_hashes = Counter(r["artifact_readiness"]["selected_html_sha256"] for r in sample_profiles if r["artifact_readiness"]["selected_html_sha256"])
    screen_hashes = Counter(r["artifact_readiness"]["screenshot_sha256"] for r in sample_profiles if r["artifact_readiness"]["screenshot_sha256"])
    flagged = [r for r in sample_profiles if r["audit_flag_ids"]]
    db_path = Path(MAIN_DATABASE)
    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "snapshot": {
            "database_path": str(db_path),
            "database_size_bytes": db_path.stat().st_size,
            "database_mtime_local": datetime.fromtimestamp(db_path.stat().st_mtime).astimezone().isoformat(),
            "artifact_root": str(resolver.artifact_root),
            "read_only_query_only": True,
            "resolver_class": "backend.repositories.ml_artifacts.MLArtifactResolver",
            "stage_c_representatives": {label: sum(r["representative_rank"] == 1 and r["phishing_label"] == label for r in rows) for label in ("PHISHING", "SAFE", "GAMBLING", "OTHER")},
            "read_only_stage_d_decisions_by_label": {f"{label}:{decision}": count for (label, decision), count in sorted(stage_d_by_label.items())},
            "row_count_in_snapshot": len(rows),
            "completed_collection_runs": len(runs),
        },
        "population": {
            "rule": "representative_rank=1 AND Stage C PHISHING AND read-only ml_dataset_reviews.decision=INCLUDE",
            "n": len(sample_profiles),
            "stage_d_include_rows": len(sample_profiles),
            "conflicted_labels": sum(r["label_conflict"] for r in sample_profiles),
            "flagged_ids_preserved": [str(r["url_sample_id"]) for r in flagged],
            "flagged_count": len(flagged),
            "if_flagged_rows_held_out_for_review": {
                "phishing_remaining": len(sample_profiles) - len(flagged),
                "change_to_current_include_population": -len(flagged),
                "safe_labels_or_database_changed": False,
                "training_action": "none; report impact only; keep INCLUDE state unchanged",
            },
        },
        "definitions": {
            "measured": "URL/HTML/screenshot/readiness values computed from the current selected row and safely resolved artifacts.",
            "inferred": "Page purpose uses visible-text/input heuristics; language uses visible text and script ratios, not host or HTML lang.",
            "unknown": "Artifact or feature not present, too short, ambiguous, or not observed is null/UNKNOWN.",
            "query_privacy": "Only query parameter count and tracking-key counts are recorded; query values are never copied.",
            "methodology_limits": [
                "HTML text extraction does not have browser-computed visibility; values are a reproducible markup heuristic.",
                "Form purpose and language are inferred, not human verified.",
                "Visual layout is not semantically scored; only screenshot availability, dimensions, hash, and resolver alignment are measured.",
                "Registered domain is read from the ViPhish urls table; IP literal has no registered domain.",
            ],
        },
        "safe_collection_strategy": {
            "source_scope": ["official_international", "official_vietnam"],
            "language_scope": "Vietnamese, English, multilingual and other languages are eligible; actual page language is measured after capture.",
            "stage_b_vietnam_relevance": "Adjudicated independently from page language, hostname TLD and candidate country_market metadata.",
            "brand_matching": "No one-to-one phishing-to-safe brand pairing is required.",
            "candidate_dispositions": ["VERIFIED", "UNVERIFIED", "BLOCKED", "DEFERRED", "DUPLICATE"],
            "candidate_features_to_observe": [
                "form_count", "password_fields", "input_types", "page_language", "url_length",
                "registered_domain", "page_function", "html_dom_structure", "screenshot_availability",
                "template_similarity", "capture_noise", "artifact_completeness",
            ],
            "phishing_reference_counts": {
                "include_rows": 116,
                "login_or_credential_function": 72,
                "account_recovery_function": 19,
                "form_count_known_rows": 114,
                "form_present_known_rows": 84,
                "password_input_known_rows": 114,
                "password_input_rows": 75,
            },
            "balance_policy": "Retain both credential-heavy pages and legitimate pages without forms; compare distributions after capture without forcing per-feature equality.",
            "label_policy": "Candidate verification is source/function evidence only. Stage A through D remain independent; Stage D INCLUDE is manual.",
        },
        "prior_report_manual_audit": PRIOR_REPORT_AUDIT,
        "distributions": {key: dict(sorted(value.items())) for key, value in categories.items()},
        "artifact_readiness_counts": artifact_counts,
        "noise_counts": {
            "label_conflict": sum(r["noise"]["label_uncertainty"]["label_conflict"] for r in sample_profiles),
            "manual_review_flagged": sum(r["noise"]["label_uncertainty"]["manual_review_flagged"] for r in sample_profiles),
            "partial_challenge": sum(r["noise"]["capture_noise"]["partial_challenge"] for r in sample_profiles),
            "low_text_lt_80": sum(r["noise"]["content_noise"]["low_text_lt_80"] for r in sample_profiles),
            "html_parse_unavailable": sum(not r["noise"]["content_noise"]["html_parse_available"] for r in sample_profiles),
            "same_selected_html_hash_groups": sum(count > 1 for count in html_hashes.values()),
            "selected_html_duplicate_rows_beyond_first": sum(count - 1 for count in html_hashes.values() if count > 1),
            "same_historical_screenshot_hash_groups": sum(count > 1 for count in screen_hashes.values()),
            "historical_screenshot_duplicate_rows_beyond_first": sum(count - 1 for count in screen_hashes.values() if count > 1),
        },
        "numeric_distributions": numeric,
        "source_distribution": dict(sorted(Counter(r["source_collection"] for r in sample_profiles).items())),
        "sample_profiles": sample_profiles,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=str(ROOT / "reports/safe_collection_plan/safe_feature_targets.json"))
    args = parser.parse_args()
    output = Path(args.output).resolve()
    profile = build_profile()
    if output.exists():
        try:
            previous = json.loads(output.read_text(encoding="utf-8"))
            if previous.get("safe_pilot_observations"):
                profile["safe_pilot_observations"] = previous["safe_pilot_observations"]
        except (OSError, json.JSONDecodeError):
            pass
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(profile, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(output), "phishing_include": profile["population"]["n"],
        "registered_domains": len({r["registered_domain"] for r in profile["sample_profiles"] if r["registered_domain"]}),
        "artifact_readiness_counts": profile["artifact_readiness_counts"],
        "language": profile["distributions"]["language"],
        "form_count": profile["distributions"]["form_count"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
