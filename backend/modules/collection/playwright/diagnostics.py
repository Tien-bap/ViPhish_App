"""Bounded, privacy-safe diagnostics for one Playwright capture lifecycle."""
from __future__ import annotations

import asyncio
from collections import Counter
from dataclasses import dataclass, field
import errno
import json
import re
import socket
import ssl
import threading
import time


BROKER_REASONS = frozenset({
    "resource_encoded_cap", "resource_decoded_cap", "page_encoded_cap", "page_decoded_cap",
    "request_cap", "unsupported_encoding", "invalid_compression", "ssrf_policy", "dns_policy",
    "redirect_policy", "tls_error", "connect_timeout", "read_timeout", "request_timeout",
    "http_protocol_error", "method_blocked", "connection_reset", "request_cancelled", "unknown_error",
    # Additional explicit policy categories; these avoid mislabeling as a byte/method failure.
    "download_blocked", "websocket_blocked",
})

EXTRACTION_FAILURE_REASONS = frozenset({
    "html_extraction_failed", "dom_extraction_failed", "text_extraction_failed",
    "javascript_evaluation_failed", "artifact_timeout", "context_closed",
    "serialization_failed", "unknown_extraction_error",
})

FAILURE_MESSAGES = {
    "resource_encoded_cap": "Encoded resource byte limit exceeded",
    "resource_decoded_cap": "Decoded resource byte limit exceeded",
    "page_encoded_cap": "Encoded page byte budget exceeded",
    "page_decoded_cap": "Decoded page byte budget exceeded",
    "request_cap": "Page request budget exceeded",
    "unsupported_encoding": "Unsupported content encoding",
    "invalid_compression": "Invalid or truncated compressed response",
    "ssrf_policy": "Target rejected by network policy",
    "dns_policy": "DNS result rejected or lookup failed",
    "redirect_policy": "Redirect target rejected by network policy",
    "tls_error": "TLS verification failed",
    "connect_timeout": "Broker connection timed out",
    "read_timeout": "Broker response read timed out",
    "request_timeout": "Broker request timed out",
    "http_protocol_error": "Invalid HTTP response framing",
    "method_blocked": "Non-read-only request blocked",
    "connection_reset": "Upstream connection reset",
    "request_cancelled": "Upstream request cancelled",
    "unknown_error": "Broker request failed",
    "download_blocked": "File download blocked",
    "websocket_blocked": "WebSocket blocked by capture policy",
}

_SAFE_CLASS = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_RESOURCE_TYPES = frozenset({"document", "stylesheet", "script", "image", "font", "fetch",
                             "xhr", "media", "websocket", "other"})
_ENCODINGS = frozenset({"identity", "gzip", "deflate", "br"})
_JS_MIME_TYPES = frozenset({"application/javascript", "text/javascript", "application/x-javascript",
                            "application/ecmascript", "text/ecmascript", "application/x-ecmascript"})
_SAFE_DESTINATIONS = frozenset({"document", "script", "style", "image", "font", "audio", "video",
                                "worker", "empty", "other"})
MAX_RESOURCE_EVENTS = 96
MAX_DIAGNOSTICS_BYTES = 32 * 1024


def safe_class_name(value) -> str | None:
    if value is None:
        return None
    name = value if isinstance(value, str) else type(value).__name__
    return name if _SAFE_CLASS.fullmatch(name) else "Exception"


def status_class(status) -> str | None:
    try:
        status = int(status)
    except (TypeError, ValueError):
        return None
    return f"{status // 100}xx" if 100 <= status <= 599 else None


def resource_type(value) -> str:
    value = str(value or "other").lower()
    return value if value in _RESOURCE_TYPES else "other"


def encoding_bucket(values) -> str:
    if not values:
        return "identity"
    parts = []
    for value in values:
        parts.extend(str(value).lower().split(","))
    parts = [part.strip() for part in parts if part.strip()]
    if not parts or parts == ["identity"]:
        return "identity"
    if len(parts) == 1 and parts[0] in _ENCODINGS:
        return parts[0]
    return "stacked" if len(parts) > 1 else "unsupported"


def mime_bucket(value) -> str:
    """Map an upstream MIME type to a small allowlisted category."""
    if not isinstance(value, str):
        return "unknown"
    value = value.split(";", 1)[0].strip().lower()
    if value in _JS_MIME_TYPES:
        return "javascript"
    if value in {"text/html", "application/xhtml+xml"}:
        return "html"
    if value == "text/css":
        return "css"
    if value in {"application/json", "text/json"} or value.endswith("+json"):
        return "json"
    if value.startswith("image/"):
        return "image"
    if value.startswith("font/") or value in {"application/font-woff", "application/font-woff2",
                                                "application/vnd.ms-fontobject"}:
        return "font"
    if value.startswith(("audio/", "video/")):
        return "media"
    if value.startswith("text/"):
        return "text"
    return "other" if value else "unknown"


def request_destination(value) -> str:
    value = str(value or "empty").strip().lower()
    if value == "style":
        return "style"
    if value in {"worker", "sharedworker", "serviceworker"}:
        return "worker"
    return value if value in _SAFE_DESTINATIONS else "other"


class BrokerFailure(ValueError):
    """A sanitized, categorized Broker failure; its text never contains a URL."""

    def __init__(self, reason: str, *, exception_class: str | None = None,
                 recorded: bool = False):
        if reason not in BROKER_REASONS:
            reason = "unknown_error"
        self.reason = reason
        self.exception_class = safe_class_name(exception_class)
        self.recorded = bool(recorded)
        super().__init__(FAILURE_MESSAGES[reason])


@dataclass
class UpstreamRequest:
    sequence: int
    attempt: int
    route_sequence: int | None
    resource_type: str
    started: float = field(default_factory=time.monotonic)
    status_class: str | None = None
    content_encoding: str = "identity"
    encoded_received_bytes: int = 0
    decoded_produced_bytes: int = 0
    http_started: bool = False
    mime_bucket: str = "unknown"
    declared_content_length: int | None = None
    attachment: bool = False
    resource_cap_bytes: int | None = None
    page_cap_bytes: int | None = None
    request_destination: str = "empty"


class CaptureDiagnostics:
    """Atomic aggregate counters plus a fixed-size tail of URL-free resource events."""

    def __init__(self):
        self._lock = threading.RLock()
        self._sequence = 0
        self._route_sequence = 0
        self._attempt = 0
        self._resource_events: list[dict] = []
        self._truncated_events = 0
        self._navigation_attempts: list[dict] = []
        self._browser_requests = Counter()
        self._browser_responses = Counter()
        self._upstream_responses = Counter()
        self._browser_failures = Counter()
        self._console = Counter()
        self._pageerrors = Counter()
        self._script_failures = Counter()
        self._broker_rejections = Counter()
        self._upstream_rejections_by_attempt = Counter()
        self._route_tasks = Counter()
        self._background_tasks = Counter()
        self._failure_stages = Counter()
        self._network = Counter()
        self._bytes = Counter()
        self._render: dict = {}
        self._render_attempts: dict[int,dict] = {}
        self._attempt_profiles: dict[int,dict] = {}
        self._screenshot: dict = {}
        self._screenshot_attempts: list[dict] = []
        self._cleanup: dict = {}
        self._warnings = Counter()
        self._started = time.monotonic()

    def begin_attempt(self, number: int) -> None:
        with self._lock:
            self._attempt = max(1, int(number))

    @property
    def attempt(self) -> int:
        with self._lock:
            return self._attempt

    def begin_route(self, kind: str) -> int:
        with self._lock:
            self._route_sequence += 1
            self._network["broker_route_callback_count"] += 1
            self._network[f"broker_route_{resource_type(kind)}"] += 1
            return self._route_sequence

    def begin_upstream(self, kind: str, route_sequence: int | None, destination="empty") -> UpstreamRequest:
        with self._lock:
            self._sequence += 1
            self._network["broker_fetch_attempt_count"] += 1
            return UpstreamRequest(self._sequence, self._attempt, route_sequence, resource_type(kind),
                                   request_destination=request_destination(destination))

    def mark_http_request_started(self, request: UpstreamRequest) -> None:
        with self._lock:
            if not request.http_started:
                request.http_started = True
                self._network["upstream_http_request_count"] += 1

    def record_response_headers(self, request: UpstreamRequest, status: int, encoding: str, *,
                               content_type=None, content_length=None, attachment=False,
                               resource_cap_bytes=None, page_cap_bytes=None) -> None:
        with self._lock:
            request.status_class = status_class(status)
            request.content_encoding = encoding if encoding in _ENCODINGS or encoding in ("stacked", "unsupported") else "unsupported"
            request.mime_bucket = mime_bucket(content_type)
            try:
                request.declared_content_length = max(0, int(content_length)) if content_length is not None else None
            except (TypeError, ValueError, OverflowError):
                request.declared_content_length = None
            request.attachment = bool(attachment)
            request.resource_cap_bytes = max(0, int(resource_cap_bytes)) if resource_cap_bytes is not None else None
            request.page_cap_bytes = max(0, int(page_cap_bytes)) if page_cap_bytes is not None else None
            self._network["upstream_http_response_count"] += 1
            self._upstream_responses[(request.resource_type, request.status_class or "unknown")] += 1

    def record_encoded_received(self, request: UpstreamRequest, count: int) -> None:
        count = max(0, int(count))
        with self._lock:
            request.encoded_received_bytes += count
            self._bytes["encoded_bytes_received"] += count

    def record_decoded_produced(self, request: UpstreamRequest, count: int) -> None:
        count = max(0, int(count))
        with self._lock:
            request.decoded_produced_bytes += count
            self._bytes["decoded_bytes_produced"] += count

    def record_upstream_finished(self, request: UpstreamRequest, *, reason: str | None = None,
                                 exception_class: str | None = None) -> None:
        with self._lock:
            if request.http_started:
                self._network["upstream_http_request_completed"] += 1
            if reason:
                if reason not in BROKER_REASONS:
                    reason = "unknown_error"
                self._broker_rejections[reason] += 1
                self._upstream_rejections_by_attempt[(request.attempt, f"{request.resource_type}:{reason}")] += 1
                if request.mime_bucket == "javascript":
                    key=f"mime:javascript:{request.request_destination}:{reason}"
                    self._upstream_rejections_by_attempt[(request.attempt, key)] += 1
                self._bytes["encoded_bytes_rejected"] += request.encoded_received_bytes
                self._bytes["decoded_bytes_rejected"] += request.decoded_produced_bytes
                self._network["resource_rejected"] += 1
            event = {
                "request_sequence": request.sequence,
                "capture_attempt": request.attempt,
                "route_sequence": request.route_sequence,
                "upstream_http_started": request.http_started,
                "resource_type": request.resource_type,
                "http_status_class": request.status_class,
                "content_encoding": request.content_encoding,
                "mime_bucket": request.mime_bucket,
                "declared_content_length": request.declared_content_length,
                "attachment": request.attachment,
                "resource_cap_bytes": request.resource_cap_bytes,
                "page_cap_bytes": request.page_cap_bytes,
                "request_destination": request.request_destination,
                "encoded_bytes_received": request.encoded_received_bytes,
                "decoded_bytes_produced": request.decoded_produced_bytes,
                "request_duration_ms": round(max(0.0, (time.monotonic() - request.started) * 1000), 2),
                "rejection_reason": reason,
                "exception_class": safe_class_name(exception_class),
            }
            if len(self._resource_events) < MAX_RESOURCE_EVENTS:
                self._resource_events.append(event)
            else:
                self._truncated_events += 1

    def record_request_rejection(self, reason: str, *, kind="other", exception_class=None) -> None:
        """Record failures that occur before an upstream attempt can be created."""
        if reason not in BROKER_REASONS:
            reason = "unknown_error"
        with self._lock:
            self._network["resource_rejected"] += 1
            self._broker_rejections[reason] += 1
            self._network[f"rejected_{resource_type(kind)}"] += 1
            self._upstream_rejections_by_attempt[(self._attempt, f"{resource_type(kind)}:{reason}")] += 1
            if len(self._resource_events) < MAX_RESOURCE_EVENTS:
                self._resource_events.append({
                    "request_sequence": None, "capture_attempt": self._attempt,
                    "route_sequence": None, "resource_type": resource_type(kind),
                    "http_status_class": None, "content_encoding": "identity",
                    "mime_bucket": "unknown", "declared_content_length": None,
                    "attachment": False, "resource_cap_bytes": None, "page_cap_bytes": None,
                    "request_destination": "empty",
                    "encoded_bytes_received": 0, "decoded_bytes_produced": 0,
                    "request_duration_ms": 0.0, "rejection_reason": reason,
                    "exception_class": safe_class_name(exception_class),
                })
            else:
                self._truncated_events += 1

    def record_fulfilled(self, response_bytes: int) -> None:
        with self._lock:
            self._network["response_fulfilled_count"] += 1
            self._bytes["decoded_bytes_forwarded"] += max(0, int(response_bytes))

    def record_route_rejected(self, response_bytes: int = 0) -> None:
        with self._lock:
            self._network["response_rejected_count"] += 1
            self._bytes["decoded_bytes_rejected"] += max(0, int(response_bytes))

    def record_redirect(self) -> None:
        with self._lock:
            self._network["redirect_count"] += 1

    def record_navigation(self, *, outcome, status, duration_ms, redirect_count,
                          error_category=None) -> None:
        if error_category is not None:
            category = str(error_category)
            if category not in BROKER_REASONS and category not in {
                    "success", "http_status", "response_received", "unknown_warning"}:
                category = safe_class_name(category) or "unknown_error"
        else:
            category = None
        with self._lock:
            self._navigation_attempts.append({
                "attempt": self._attempt,
                "outcome": str(outcome)[:32],
                "http_status": status if isinstance(status, int) and 100 <= status <= 599 else None,
                "http_status_class": status_class(status),
                "navigation_ms": round(max(0.0, float(duration_ms or 0)), 2),
                "redirect_count": max(0, int(redirect_count or 0)),
                "error_category": category,
            })

    def browser_request(self, kind) -> None:
        with self._lock:
            self._browser_requests[resource_type(kind)] += 1

    def browser_response(self, kind, status) -> None:
        with self._lock:
            self._browser_responses[(resource_type(kind), status_class(status) or "unknown")] += 1

    def browser_failure(self, kind, category="unknown_error") -> None:
        if category not in BROKER_REASONS:
            category = "unknown_error"
        with self._lock:
            self._browser_failures[(resource_type(kind), category)] += 1
            if resource_type(kind) == "script":
                self._script_failures[category] += 1

    def browser_console(self, level) -> None:
        level = str(level).lower()
        if level not in {"error", "warning", "warn", "info", "debug", "log"}:
            level = "other"
        if level == "warn":
            level = "warning"
        with self._lock:
            self._console[level] += 1

    def browser_pageerror(self, exception_class) -> None:
        with self._lock:
            self._pageerrors[safe_class_name(exception_class) or "Exception"] += 1

    def record_failure(self, stage: str, exception_class=None, reason=None) -> None:
        allowed = {"navigation", "network", "javascript", "rendering", "screenshot",
                   "artifact_extraction", "browser_cleanup", "capture"}
        if stage not in allowed:
            stage = "capture"
        reason_allowed = (reason in BROKER_REASONS or
                          stage == "artifact_extraction" and reason in EXTRACTION_FAILURE_REASONS)
        key = f"{stage}:{reason}" if reason_allowed else f"{stage}:{safe_class_name(exception_class) or 'Failure'}"
        with self._lock:
            self._failure_stages[key] += 1

    def route_task_event(self, event: str, kind: str = "http", count: int = 1) -> None:
        if event not in {"started", "completed", "cancelled", "errored", "pending_at_cleanup", "still_pending"}:
            return
        kind = "websocket" if kind == "websocket" else "http"
        with self._lock:
            amount = max(0, int(count))
            self._route_tasks[f"{kind}_{event}"] += amount
            if event == "started":
                self._route_tasks[f"{kind}_active"] += amount
            elif event in {"completed", "cancelled", "errored"}:
                self._route_tasks[f"{kind}_active"] = max(0, self._route_tasks[f"{kind}_active"] - amount)

    def background_task_event(self, event: str, count: int = 1) -> None:
        if event not in {"started", "completed", "cancelled", "errored", "pending_at_cleanup", "still_pending"}:
            return
        with self._lock:
            amount = max(0, int(count))
            self._background_tasks[event] += amount
            if event == "started":
                self._background_tasks["active"] += amount
            elif event in {"completed", "cancelled", "errored"}:
                self._background_tasks["active"] = max(0, self._background_tasks["active"] - amount)

    def browser_event_count(self, name: str, count: int = 1) -> None:
        if name not in {"dialog_dismissed", "download_cancelled", "popup_closed"}:
            return
        with self._lock:
            self._network[name] += max(0, int(count))

    def warning(self, category: str) -> None:
        if category not in {"dynamic_navigation_redirect_origin_mismatch"}:
            category = "unknown_warning"
        with self._lock:
            self._warnings[category] += 1

    def set_render(self, **values) -> None:
        allowed = {"render_wait_ms", "extraction_started_at", "extraction_completed_at",
                   "extraction_ms", "screenshot_started_at", "screenshot_completed_at",
                   "visible_text_length", "dom_node_count", "loader_indicator_count",
                   "ready_state", "mutation_count", "first_mutation_ms", "last_mutation_ms",
                   "first_contentful_paint_ms", "visible_in_viewport", "domcontentloaded_ms",
                   "load_ms", "navigation_ms", "screenshot_diagnostics_ms"}
        with self._lock:
            for key, value in values.items():
                if key in allowed and isinstance(value, (int, float, str, bool, type(None))):
                    if isinstance(value, float):
                        value = round(value, 2) if value >= 0 else None
                    self._render[key] = value
                    self._render_attempts.setdefault(self._attempt,{})[key]=value

    def set_attempt_profile(self, attempt: int, profile: str, resource_cap_bytes: int) -> None:
        if profile not in {"standard", "high_fidelity"}:
            profile = "standard"
        with self._lock:
            self._attempt_profiles[int(attempt)] = {
                "profile": profile,
                "resource_cap_bytes": max(0, int(resource_cap_bytes)),
            }

    def select_attempt(self, attempt: int) -> None:
        """Expose the chosen attempt in legacy top-level render/screenshot fields."""
        with self._lock:
            self._render = dict(self._render_attempts.get(int(attempt), {}))
            selected = next((item for item in self._screenshot_attempts
                             if item.get("capture_attempt") == int(attempt)), None)
            self._screenshot = {k: v for k, v in (selected or {}).items() if k != "capture_attempt"}

    def set_screenshot(self, **values) -> None:
        allowed = {"screenshot_timestamp", "screenshot_completed_at", "screenshot_bytes",
                   "image_valid", "image_width", "image_height", "image_variance",
                   "near_white_ratio", "near_black_ratio", "dominant_color_ratio",
                   "edge_density", "entropy_bits", "screenshot_near_blank",
                   "screenshot_low_detail", "screenshot_missing", "screenshot_suspicious_loading",
                   "screenshot_dimensions_unusual"}
        with self._lock:
            attempt_values={"capture_attempt":self._attempt}
            for key, value in values.items():
                if key in allowed and isinstance(value, (int, float, str, bool, type(None))):
                    if isinstance(value, float):
                        value = round(value, 6) if value >= 0 else None
                    self._screenshot[key] = value
                    attempt_values[key]=value
            existing=next((item for item in self._screenshot_attempts if item["capture_attempt"]==self._attempt),None)
            if existing is None:self._screenshot_attempts.append(attempt_values)
            else:existing.update(attempt_values)

    def set_cleanup(self, **values) -> None:
        allowed = {"page_close_ms", "unroute_wait_ms", "route_drain_ms", "context_close_ms",
                   "unroute_wait_timed_out", "cleanup_error_class",
                   "websocket_routes_ended_by_context_close"}
        with self._lock:
            for key, value in values.items():
                if key in allowed and isinstance(value, (int, float, str, bool, type(None))):
                    if isinstance(value, float):
                        value = round(max(0.0, value), 2)
                    self._cleanup[key] = value

    def snapshot(self) -> dict:
        with self._lock:
            out = {
                "schema_version": 1,
                "navigation": {"attempts": list(self._navigation_attempts)},
                "network": {
                    **dict(self._network),
                    "browser_request_event_count": sum(self._browser_requests.values()),
                    "browser_response_event_count": sum(self._browser_responses.values()),
                    "browser_request_failure_count": sum(self._browser_failures.values()),
                    "browser_request_events": dict(self._browser_requests),
                    "browser_response_status_classes": {
                        f"{kind}:{status}": count for (kind, status), count in self._browser_responses.items() if count
                    },
                    "upstream_response_status_classes": {
                        f"{kind}:{status}": count for (kind, status), count in self._upstream_responses.items()
                    },
                    "browser_request_failures": {
                        f"{kind}:{reason}": count for (kind, reason), count in self._browser_failures.items()
                    },
                    "upstream_rejection_reasons": dict(self._broker_rejections),
                    "upstream_rejections_by_attempt": {
                        str(attempt): dict(sorted((key, count) for (number, key), count in self._upstream_rejections_by_attempt.items()
                                                  if number == attempt))
                        for attempt in sorted({number for number, _key in self._upstream_rejections_by_attempt})
                    },
                    "resource_events": list(self._resource_events),
                    "resource_events_truncated": self._truncated_events,
                    "bytes": {
                        "encoded_bytes_received": self._bytes["encoded_bytes_received"],
                        "decoded_bytes_produced": self._bytes["decoded_bytes_produced"],
                        "decoded_bytes_forwarded": self._bytes["decoded_bytes_forwarded"],
                        "encoded_bytes_rejected": self._bytes["encoded_bytes_rejected"],
                        "decoded_bytes_rejected": self._bytes["decoded_bytes_rejected"],
                    },
                },
                "javascript": {
                    "pageerror_count": sum(self._pageerrors.values()),
                    "pageerror_classes": dict(self._pageerrors),
                    "console_counts": dict(self._console),
                    "script_loading_failures": dict(self._script_failures),
                },
                "render": {**self._render,"attempts":[{"capture_attempt":number,**values}
                    for number,values in sorted(self._render_attempts.items())]},
                "attempt_profiles": {str(number): value for number, value in sorted(self._attempt_profiles.items())},
                "screenshot": {**self._screenshot,"attempts":list(self._screenshot_attempts)},
                "route_lifecycle": dict(self._route_tasks),
                "background_tasks": dict(self._background_tasks),
                "failure_stages": dict(self._failure_stages),
                "cleanup": dict(self._cleanup),
                "warnings": dict(self._warnings),
            }
        # Hard cap the diagnostic object even if a future schema adds fields.
        network = out["network"]
        while len(json.dumps(out, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_DIAGNOSTICS_BYTES and network["resource_events"]:
            network["resource_events"].pop(0)
            network["resource_events_truncated"] += 1
        if len(json.dumps(out, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_DIAGNOSTICS_BYTES:
            network["resource_events"] = []
            network["resource_events_truncated"] = max(network["resource_events_truncated"], 1)
            out["diagnostics_truncated"] = True
            for mapping in (out["javascript"]["pageerror_classes"],out["failure_stages"]):
                if len(mapping)>32:
                    ranked=sorted(mapping.items(),key=lambda item:(-item[1],item[0]))
                    kept=dict(ranked[:31]);kept["Other"] = sum(count for _name,count in ranked[31:])
                    mapping.clear();mapping.update(kept)
            if len(json.dumps(out,ensure_ascii=False,separators=(",", ":")).encode("utf-8"))>MAX_DIAGNOSTICS_BYTES:
                out["javascript"]["pageerror_classes"]={}
                out["failure_stages"]={}
                out["diagnostics_truncated"]=True
        return out


def classify_exception(exc: BaseException, *, phase: str | None = None) -> tuple[str, str]:
    """Return (safe reason, exception class); never serializes exception text."""
    if isinstance(exc, BrokerFailure):
        return exc.reason, exc.exception_class or safe_class_name(exc) or "BrokerFailure"
    if isinstance(exc, asyncio.CancelledError):
        return "request_cancelled", "CancelledError"
    name = safe_class_name(exc) or "Exception"
    low = name.lower()
    underlying = getattr(exc, "os_error", None)
    if isinstance(exc, ssl.SSLError) or isinstance(underlying, ssl.SSLError) or "ssl" in low or "certificate" in low or "tls" in low:
        return "tls_error", name
    if "connectiontimeout" in low or (phase == "connect" and isinstance(exc, TimeoutError)):
        return "connect_timeout", name
    if "sockettimeout" in low or phase == "read" and isinstance(exc, TimeoutError):
        return "read_timeout", name
    if isinstance(underlying, socket.gaierror) or "gaierror" in low or "dnserror" in low:
        return "dns_policy", name
    if isinstance(underlying, ConnectionResetError) or isinstance(exc, ConnectionResetError) or "connectionreset" in low or "brokenpipe" in low:
        return "connection_reset", name
    if isinstance(underlying, TimeoutError):
        return ("connect_timeout" if phase == "connect" else "read_timeout" if phase == "read" else "request_timeout"), name
    if isinstance(exc, TimeoutError) or "timeout" in low:
        return "request_timeout", name
    if "unsafe" in low:
        return ("dns_policy" if phase == "dns" else "ssrf_policy"), name
    if isinstance(underlying, OSError) and getattr(underlying, "errno", None) in {errno.ECONNRESET, errno.EPIPE}:
        return "connection_reset", name
    if "payload" in low or "httpprocessing" in low or "protocol" in low:
        return "http_protocol_error", name
    return "unknown_error", name


class RouteTaskTracker:
    """Tracks Playwright-created async route tasks and our small event callback tasks."""

    def __init__(self, diagnostics: CaptureDiagnostics):
        self.diagnostics = diagnostics
        self.tasks: dict[asyncio.Task, str] = {}
        self.closing = False

    async def run(self, kind: str, awaitable):
        task = asyncio.current_task()
        kind = kind if kind in {"http", "websocket", "aux"} else "http"
        if task is not None:
            self.tasks[task] = kind
        emit = self.diagnostics.background_task_event if kind == "aux" else self.diagnostics.route_task_event
        emit("started", 1) if kind == "aux" else emit("started", kind)
        try:
            result = await awaitable
            emit("completed", 1) if kind == "aux" else emit("completed", kind)
            return result
        except asyncio.CancelledError:
            emit("cancelled", 1) if kind == "aux" else emit("cancelled", kind)
            raise
        except BaseException:
            emit("errored", 1) if kind == "aux" else emit("errored", kind)
            raise
        finally:
            if task is not None:
                self.tasks.pop(task, None)

    def spawn(self, kind: str, coroutine):
        if self.closing:
            coroutine.close()
            return None
        task = asyncio.create_task(self.run("aux", coroutine))
        self.tasks[task] = "aux"
        def consume_exception(completed):
            if not completed.cancelled():
                try:completed.exception()
                except BaseException:pass
        task.add_done_callback(consume_exception)
        return task

    async def drain(self, context, *, timeout: float = 2.0, cancel_timeout: float = 0.5) -> dict:
        self.closing = True
        wait_timed_out = False
        began = time.monotonic()
        deadline = began + max(0.01, timeout)
        unroute_task = None
        if context is not None and hasattr(context, "unroute_all"):
            try:
                # Playwright's RouteHandler.stop("wait") gathers per-invocation
                # futures. Cancelling that gather can cancel those futures, then a
                # handler finishing afterward raises InvalidStateError in Playwright.
                # ignoreErrors unregisters routes without waiting on those futures;
                # this tracker then drains/cancels the callbacks it owns below.
                unroute_task = asyncio.create_task(context.unroute_all(behavior="ignoreErrors"))
                unroute_task.add_done_callback(self._consume_task_result)
                done, _ = await asyncio.wait({unroute_task}, timeout=max(0.0, deadline-time.monotonic()))
                if done:
                    try:
                        unroute_task.result()
                    except BaseException:
                        wait_timed_out = True
                else:
                    wait_timed_out = True
            except asyncio.CancelledError:
                raise
            except Exception:
                wait_timed_out = True
        pending = [task for task in self.tasks if not task.done()]
        if pending:
            for task in pending:
                kind = self.tasks.get(task, "http")
                if kind == "aux":self.diagnostics.background_task_event("pending_at_cleanup")
                else:self.diagnostics.route_task_event("pending_at_cleanup", kind)
            done, pending = await asyncio.wait(
                pending, timeout=max(0.0, deadline-time.monotonic()))
            for task in done:
                if not task.cancelled():
                    try:task.exception()
                    except BaseException:pass
        if pending:
            wait_timed_out = True
            pending = {task for task in pending if not task.done()}
            for task in pending:
                task.cancel()
            done, still_pending = await asyncio.wait(pending, timeout=max(0.0, cancel_timeout))
            for task in done:
                if not task.cancelled():
                    try:task.exception()
                    except BaseException:pass
            for task in still_pending:
                kind=self.tasks.get(task,"http")
                if kind=="aux":self.diagnostics.background_task_event("still_pending")
                else:self.diagnostics.route_task_event("still_pending",kind)
        else:
            still_pending = set()
        if unroute_task is not None and not unroute_task.done():
            # Do not cancel a Playwright API task whose completion is outside our
            # tracker. The context close immediately following drain is the final bound.
            wait_timed_out = True
        self.diagnostics.set_cleanup(
            unroute_wait_ms=(time.monotonic() - began) * 1000,
            route_drain_ms=(time.monotonic() - began) * 1000,
            unroute_wait_timed_out=wait_timed_out,
        )
        return {"wait_timed_out": wait_timed_out, "still_pending": len(still_pending)}

    @staticmethod
    def _consume_task_result(task: asyncio.Task) -> None:
        try:
            task.result()
        except BaseException:
            pass
