"""Versioned Collection statistics stored in the existing description column."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any


def empty_collection_statistics() -> dict[str, Any]:
    return {
        "version": 1,
        "discovery": {
            "provider": None,
            "requests": None,
            "urlscan_requests": None,
            "requests_succeeded": None,
            "requests_failed": None,
            "requests_unknown": None,
            "request_budget": None,
            "total_urls": None,
            "valid_urls": None,
            "unique_urls": None,
            "duplicate_urls": None,
            "rejected_urls": None,
            "selected_urls": None,
        },
        "live_check": {
            "checked_urls": None,
            "live_urls": None,
            "dead_urls": None,
            "timeout_urls": None,
            "unknown_urls": None,
            "accepted_urls": None,
        },
        "capture": {
            "capture_target": None,
            "processed": None,
            "samples": None,
            "sample_errors": None,
            "partial": None,
            "failed": None,
            "timeout": None,
            "unique_sample_urls": None,
            "artifact_counts": {"html": None, "dom": None, "text": None, "screenshot": None},
            "errors_by_status": {},
            "errors_by_code": {},
        },
        "timestamps": {
            "source_scan_start": None,
            "source_scan_end": None,
            "capture_start": None,
            "capture_end": None,
        },
    }


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _counts(value: Any) -> dict[str, int]:
    if not isinstance(value, dict):
        return {}
    return {str(key): count for key, raw in value.items()
            if (count := _count(raw)) is not None}


def _valid_v1(value: Any) -> bool:
    return (isinstance(value, dict) and type(value.get("version")) is int
            and value.get("version") == 1
            and isinstance(value.get("discovery"), dict)
            and isinstance(value.get("live_check", {}), dict)
            and isinstance(value.get("capture"), dict)
            and isinstance(value.get("timestamps"), dict))


def has_current_statistics_shape(value: Any) -> bool:
    """Identify v1 snapshots that already contain the normalized stage fields."""
    if not _valid_v1(value):
        return False
    required = {
        "discovery": ("provider", "requests", "urlscan_requests", "requests_succeeded", "requests_failed",
                      "requests_unknown", "request_budget", "total_urls", "valid_urls",
                      "unique_urls", "duplicate_urls", "rejected_urls", "selected_urls"),
        "live_check": ("checked_urls", "live_urls", "dead_urls", "timeout_urls",
                       "unknown_urls", "accepted_urls"),
        "capture": ("capture_target", "processed", "samples", "sample_errors", "partial",
                    "failed", "timeout", "unique_sample_urls", "artifact_counts",
                    "errors_by_status", "errors_by_code"),
        "timestamps": ("source_scan_start", "source_scan_end", "capture_start", "capture_end"),
    }
    if not all(isinstance(value.get(group), dict)
               and all(key in value[group] for key in keys)
               for group, keys in required.items()):
        return False
    capture = value["capture"]
    if not all(type(capture.get(key)) is int and capture[key] >= 0 for key in (
            "processed", "samples", "sample_errors", "partial", "failed", "timeout",
            "unique_sample_urls")):
        return False
    artifacts = capture.get("artifact_counts")
    return isinstance(artifacts, dict) and all(
        type(artifacts.get(key)) is int and artifacts[key] >= 0
        for key in ("html", "dom", "text", "screenshot")
    ) and isinstance(capture.get("errors_by_status"), dict) and isinstance(
        capture.get("errors_by_code"), dict
    )


def normalize_statistics(value: Any) -> dict[str, Any]:
    result = empty_collection_statistics()
    if not _valid_v1(value):
        return result

    discovery = value["discovery"]
    for key in ("provider", "requests", "urlscan_requests", "requests_succeeded", "requests_failed",
                "requests_unknown", "request_budget", "total_urls", "valid_urls",
                "unique_urls", "duplicate_urls", "rejected_urls", "selected_urls"):
        field = discovery.get(key)
        if key == "provider":
            result["discovery"][key] = field if isinstance(field, (str, list)) else None
        else:
            result["discovery"][key] = _count(field)

    live = value.get("live_check", {})
    for key in result["live_check"]:
        result["live_check"][key] = _count(live.get(key))

    capture = value["capture"]
    for key in ("capture_target", "processed", "samples", "sample_errors", "partial",
                "failed", "timeout", "unique_sample_urls"):
        result["capture"][key] = _count(capture.get(key))
    artifact_counts = capture.get("artifact_counts")
    if isinstance(artifact_counts, dict):
        result["capture"]["artifact_counts"] = {
            key: _count(artifact_counts.get(key))
            for key in result["capture"]["artifact_counts"]
        }
    result["capture"]["errors_by_status"] = _counts(capture.get("errors_by_status"))
    result["capture"]["errors_by_code"] = _counts(capture.get("errors_by_code"))

    timestamps = value["timestamps"]
    for key in result["timestamps"]:
        field = timestamps.get(key)
        result["timestamps"][key] = field if isinstance(field, str) and field else None
    return result


def decode_collection_description(value: str | None) -> tuple[dict[str, Any], str | None, bool]:
    """Return (statistics, legacy text, is_v1); malformed and old text stay safe."""
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            parsed = None
        if _valid_v1(parsed):
            legacy = parsed.get("legacy_description")
            return (normalize_statistics(parsed), legacy if isinstance(legacy, str) else None, True)
        return empty_collection_statistics(), value, False
    return empty_collection_statistics(), None, False


def merge_statistics(current: Any, update: Any) -> dict[str, Any]:
    """Merge only known, non-null updates; empty maps and zero are real values."""
    result = normalize_statistics(current)
    if not isinstance(update, dict):
        return result

    source = update.get("discovery")
    if isinstance(source, dict):
        for key in ("provider", "requests", "urlscan_requests", "requests_succeeded", "requests_failed",
                    "requests_unknown", "request_budget", "total_urls", "valid_urls",
                    "unique_urls", "duplicate_urls", "rejected_urls", "selected_urls"):
            value = source.get(key)
            if value is not None:
                if key == "provider":
                    if isinstance(value, (str, list)):
                        result["discovery"][key] = value
                else:
                    count = _count(value)
                    if count is not None:
                        result["discovery"][key] = count

    source = update.get("live_check")
    if isinstance(source, dict):
        for key in result["live_check"]:
            value = _count(source.get(key))
            if value is not None:
                result["live_check"][key] = value

    source = update.get("capture")
    if isinstance(source, dict):
        for key in ("capture_target", "processed", "samples", "sample_errors", "partial",
                    "failed", "timeout", "unique_sample_urls"):
            value = _count(source.get(key))
            if value is not None:
                result["capture"][key] = value
        artifact_counts = source.get("artifact_counts")
        if isinstance(artifact_counts, dict):
            for key in result["capture"]["artifact_counts"]:
                value = _count(artifact_counts.get(key))
                if value is not None:
                    result["capture"]["artifact_counts"][key] = value
        for key in ("errors_by_status", "errors_by_code"):
            if isinstance(source.get(key), dict):
                result["capture"][key] = _counts(source[key])

    source = update.get("timestamps")
    if isinstance(source, dict):
        replace_timestamps = update.get("_replace_timestamps", ())
        replace_timestamps = set(replace_timestamps) if isinstance(replace_timestamps, (list, tuple, set)) else set()
        for key in replace_timestamps:
            if key in result["timestamps"]:
                value = source.get(key)
                result["timestamps"][key] = value if isinstance(value, str) and value else None
        for key in ("source_scan_start", "capture_start"):
            if key in replace_timestamps:
                continue
            value = source.get(key)
            current_value = result["timestamps"][key]
            if isinstance(value, str) and value:
                result["timestamps"][key] = _extreme_timestamp(current_value, value, earliest=True)
        for key in ("source_scan_end", "capture_end"):
            if key in replace_timestamps:
                continue
            value = source.get(key)
            current_value = result["timestamps"][key]
            if isinstance(value, str) and value:
                result["timestamps"][key] = _extreme_timestamp(current_value, value, earliest=False)
    return result


def _extreme_timestamp(current: str | None, value: str, *, earliest: bool) -> str:
    if not current:
        return value
    try:
        def parse(timestamp: str):
            parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
        old, new = parse(current), parse(value)
    except (TypeError, ValueError):
        return current
    if (new < old) if earliest else (new > old):
        return value
    return current


def encode_collection_description(
    current: str | None, update: Any,
) -> tuple[str, dict[str, Any]]:
    statistics, legacy, valid = decode_collection_description(current)
    merged = merge_statistics(statistics, update)
    payload: dict[str, Any] = merged
    if legacy is not None:
        payload = {**merged, "legacy_description": legacy}
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return encoded, merged


def legacy_description(value: str | None) -> str | None:
    _statistics, legacy, valid = decode_collection_description(value)
    return legacy if valid or value is not None else None
