"""Bounded capture metadata helpers shared with the RAM-only capture queue."""

from __future__ import annotations

import json


MAX_CAPTURE_METADATA_BYTES = 64 * 1024


def bounded_capture_metadata(metadata: dict, limit: int = MAX_CAPTURE_METADATA_BYTES) -> dict:
    """Trim unbounded resource diagnostics while retaining aggregate evidence."""
    if type(limit) is not int or limit < 256:
        raise ValueError("Capture metadata limit must be an integer of at least 256 bytes")
    value = json.loads(json.dumps(metadata, ensure_ascii=False, allow_nan=False))

    def size() -> int:
        return len(json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                              allow_nan=False).encode("utf-8"))

    diagnostics = value.get("capture_diagnostics")
    network = diagnostics.get("network") if isinstance(diagnostics, dict) else None
    events = network.get("resource_events") if isinstance(network, dict) else None
    if isinstance(events, list):
        removed = 0
        while size() > limit and events:
            count = max(1, min(len(events), len(events) // 4 or 1))
            del events[:count]
            removed += count
        if removed:
            network["resource_events_truncated"] = (
                int(network.get("resource_events_truncated", 0)) + removed
            )
            diagnostics["diagnostics_truncated"] = True
    if size() > limit and isinstance(diagnostics, dict):
        diagnostics["diagnostics_truncated"] = True
        if isinstance(network, dict):
            network["resource_events"] = []
    if size() > limit:
        raise ValueError("Capture metadata exceeds bounded persistence limit")
    return value
