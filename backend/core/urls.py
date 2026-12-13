"""URL validation and stable canonicalization for offline task/discovery code."""

from urllib.parse import urlsplit, urlunsplit

from backend.modules.collection.live_check.target import target as validate_target


def canonical_http_url(value: str) -> tuple[str, str]:
    """Return ``(canonical_url, canonical_hostname)`` after SSRF target checks."""
    hostname, _port = validate_target(value)
    parts = urlsplit(value)
    scheme = parts.scheme.lower()
    host_for_netloc = f"[{hostname}]" if ":" in hostname else hostname
    port = parts.port
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        host_for_netloc += f":{port}"
    return urlunsplit((scheme, host_for_netloc, parts.path or "/", parts.query, "")), hostname
