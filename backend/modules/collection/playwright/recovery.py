"""Small, auditable policy helpers for bounded navigation recovery."""

from __future__ import annotations

from urllib.parse import urlsplit


RETRYABLE_NAVIGATION_ERRORS = frozenset({
    "ConnectionTimeoutError",
    "SocketTimeoutError",
    "ClientConnectionResetError",
})
RETRY_DELAY_SECONDS = 1.0


def browser_url_class(value: str | None) -> str:
    """Return a scheme-only URL classification suitable for persisted metadata."""
    if not value:
        return "missing"
    if value == "about:blank" or value.startswith("about:"):
        return "about:blank"
    try:
        scheme = urlsplit(value).scheme.lower()
    except ValueError:
        return "invalid"
    if scheme in {"http", "https"}:
        return scheme
    return "other"


def navigation_retry_block_reason(*, navigation_success: bool, navigation_status: int | None,
                                 error_category: str | None, final_url_class: str,
                                 retries_used: int, retry_limit: int,
                                 deadline_remaining: float, attempt_total_timeout: float,
                                 retry_delay: float = RETRY_DELAY_SECONDS) -> str | None:
    """Return None only when one complete, safe retry remains eligible."""
    if navigation_success:
        return "navigation_succeeded"
    if retries_used >= retry_limit:
        return "retry_limit_reached" if retry_limit else "retry_disabled"
    if navigation_status is not None:
        return "response_received"
    if final_url_class != "about:blank":
        return "browser_not_about_blank"
    if error_category not in RETRYABLE_NAVIGATION_ERRORS:
        return "error_not_retryable"
    if deadline_remaining < attempt_total_timeout + retry_delay:
        return "insufficient_deadline"
    return None
