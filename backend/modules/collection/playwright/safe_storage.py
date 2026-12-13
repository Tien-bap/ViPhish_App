"""Privacy-aware, DB-free publication helpers for approved SAFE pilot captures."""
from __future__ import annotations

import hashlib
import html
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


SENSITIVE_KEY = re.compile(
    r"(?:access[_-]?token|refresh[_-]?token|id[_-]?token|token|auth(?:orization)?|"
    r"session(?:id)?|sid|csrf(?:token)?|_csrf|code|otp|password|passwd|secret|"
    r"api[_-]?key|signature|sig|email|phone|mobile|state)", re.IGNORECASE,
)
QUERY_VALUE = re.compile(
    r"([?&](?:access[_-]?token|refresh[_-]?token|id[_-]?token|token|auth(?:orization)?|"
    r"session(?:id)?|sid|csrf(?:token)?|_csrf|code|otp|password|passwd|secret|api[_-]?key|"
    r"signature|sig|email|phone|mobile|state)=)[^&#\s\"'<>]+", re.IGNORECASE,
)
BARE_KEY_VALUE = re.compile(
    r"\b((?:access[_-]?token|refresh[_-]?token|id[_-]?token|token|auth(?:orization)?|"
    r"session(?:id)?|sid|csrf(?:token)?|_csrf|code|otp|password|passwd|secret|api[_-]?key|"
    r"signature|sig|email|phone|mobile|state)=)[^&\s\"'<>]+", re.IGNORECASE,
)
SECRET_ASSIGNMENT = re.compile(
    r"((?:\"|')?(?:access[_-]?token|refresh[_-]?token|id[_-]?token|csrf(?:token)?|"
    r"session(?:id)?|api[_-]?key|authorization|secret|password)(?:\"|')?\s*[:=]\s*['\"])[^'\"]{1,2048}(['\"])",
    re.IGNORECASE,
)
URL_TEXT = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]+=*", re.IGNORECASE)
OPAQUE_PATH = re.compile(r"^(?=.{20,}$)(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9._~-]+$")
EMAIL_PATH = re.compile(r"^[^/@\s]+@[^/@\s]+\.[^/@\s]+$")


def redact_url(value: str) -> str:
    """Retain URL identity and safe query keys while replacing sensitive values."""
    try:
        parsed = urlsplit(value)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        query = urlencode([(key, "[REDACTED]" if SENSITIVE_KEY.search(key) else val) for key, val in pairs])
        # A URL can carry credentials in its authority as userinfo. Never retain
        # them in artifact HTML, DOM, redirect chains, or sidecar metadata.
        if parsed.hostname:
            host = parsed.hostname
            authority = f"[{host}]" if ":" in host and not host.startswith("[") else host
            if parsed.port is not None:
                authority += f":{parsed.port}"
        else:
            authority = parsed.netloc
        segments = parsed.path.split("/")
        clean_segments = ["[REDACTED]" if EMAIL_PATH.fullmatch(segment) or OPAQUE_PATH.fullmatch(segment) else segment for segment in segments]
        path = "/".join(clean_segments)
        return urlunsplit((parsed.scheme, authority, path, query, ""))
    except (TypeError, ValueError):
        return "[INVALID_URL]"


def redact_text(value: str) -> str:
    if not isinstance(value, str):
        return value
    value = URL_TEXT.sub(lambda match: redact_url(match.group(0)), value)
    value = QUERY_VALUE.sub(r"\1[REDACTED]", value)
    value = BARE_KEY_VALUE.sub(r"\1[REDACTED]", value)
    value = SECRET_ASSIGNMENT.sub(r"\1[REDACTED]\2", value)
    value = BEARER.sub("Bearer [REDACTED]", value)
    return value


class _HTMLRedactor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.parts = []
        self.raw_stack = []
        self.void = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}

    def _tag(self, tag, attrs, close=False):
        name = tag.lower()
        attr_map = {str(key).lower(): value for key, value in attrs if key}
        meta_sensitive = name == "meta" and SENSITIVE_KEY.search(" ".join(str(attr_map.get(k) or "") for k in ("name", "property")))
        encoded = []
        for key, value in attrs:
            if key is None:
                continue
            key_lower = key.lower()
            if key_lower == "value" and name in {"input", "textarea", "option"}:
                continue
            if SENSITIVE_KEY.search(key_lower):
                continue
            if meta_sensitive and key_lower == "content":
                continue
            if value is None:
                encoded.append(key_lower)
                continue
            clean = str(value)
            if key_lower in {"href", "src", "action", "formaction", "cite", "poster"}:
                clean = redact_url(clean) if re.match(r"^(?:https?:)?//|^[^\s]+\?", clean, re.I) else redact_text(clean)
            else:
                clean = redact_text(clean)
            encoded.append(f'{key_lower}="{html.escape(clean, quote=True)}"')
        if close:
            self.parts.append(f"</{name}>")
        else:
            self.parts.append("<" + name + (" " + " ".join(encoded) if encoded else "") + ">")

    def handle_starttag(self, tag, attrs):
        self._tag(tag, attrs)
        if tag.lower() in {"script", "style"}:
            self.raw_stack.append(tag.lower())

    def handle_startendtag(self, tag, attrs):
        self._tag(tag, attrs)
        if self.parts[-1].endswith(">"):
            self.parts[-1] = self.parts[-1][:-1] + "/>"

    def handle_endtag(self, tag):
        self._tag(tag, [], close=True)
        if self.raw_stack and self.raw_stack[-1] == tag.lower():
            self.raw_stack.pop()

    def handle_data(self, data):
        clean = redact_text(data)
        if self.raw_stack:
            self.parts.append(clean)
        else:
            self.parts.append(html.escape(clean, quote=False))

    def handle_entityref(self, name):
        self.parts.append(f"&{name};")

    def handle_charref(self, name):
        self.parts.append(f"&#{name};")

    def handle_comment(self, data):
        # Comments can contain embedded challenge/session state and are not rendered.
        return

    def handle_decl(self, decl):
        self.parts.append(f"<!{decl}>")

    def unknown_decl(self, data):
        return


def sanitize_html(data: bytes) -> bytes:
    text = data.decode("utf-8", errors="replace")
    parser = _HTMLRedactor()
    parser.feed(text)
    parser.close()
    return "".join(parser.parts).encode("utf-8")


def _sanitize_dom(value):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            key_text = str(key)
            if key_text.casefold() == "value" or SENSITIVE_KEY.search(key_text):
                continue
            if key_text.casefold() in {"href", "src", "action", "formaction", "url", "final_url"} and isinstance(item, str):
                result[key_text] = redact_url(item)
            else:
                result[key_text] = _sanitize_dom(item)
        return result
    if isinstance(value, list):
        return [_sanitize_dom(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def sanitize_artifact(name: str, data: bytes) -> bytes:
    if name == "page.html":
        return sanitize_html(data)
    if name == "dom.json":
        try:
            value = json.loads(data.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            return redact_text(data.decode("utf-8", errors="replace")).encode("utf-8")
        return json.dumps(_sanitize_dom(value), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if name == "text.txt":
        return redact_text(data.decode("utf-8", errors="replace")).encode("utf-8")
    return data


def sanitize_bundle(bundle) -> dict:
    """Rewrite text artifacts in the unpublished Bundle and return their hashes."""
    hashes = {}
    for name, raw_path in list(bundle.files.items()):
        path = Path(raw_path)
        data = path.read_bytes()
        clean = sanitize_artifact(name, data)
        if clean != data:
            bundle.write(name, clean, max(len(clean), bundle.sizes.get(name, 0)) + 1)
        hashes[name] = hashlib.sha256(clean).hexdigest()
    return hashes


def _atomic_json(path: Path, value: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")
    fd, temporary = tempfile.mkstemp(prefix=".capture_", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def publish_safe_bundle(bundle, capture_id: str, record: dict) -> dict:
    """Sanitize, atomically publish one same-session bundle and sidecar metadata."""
    hashes = sanitize_bundle(bundle)
    files = bundle.publish(capture_id)
    directory = Path(next(iter(files.values()))).parent if files else bundle.staging
    artifact_records = {}
    for name, raw_path in files.items():
        path = Path(raw_path)
        artifact_records[name] = {
            "path": name,
            "size_bytes": path.stat().st_size,
            "sha256": hashes[name],
        }
    value = {
        "schema_version": "1.0",
        **_sanitize_dom(record),
        "capture_id": capture_id,
        "artifacts": artifact_records,
        "artifact_alignment": "ALL_FILES_IN_THIS_BUNDLE_WERE_PRODUCED_BY_ONE_COLLECTOR_CAPTURE_CALL",
    }
    _atomic_json(directory / "capture.json", value)
    return {"directory": str(directory), "metadata": str(directory / "capture.json"), "artifacts": files}
