"""Filesystem-only artifact validation shared by core and legacy adapters."""

import re
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath


MAX_ARTIFACT_BYTES = 32 * 1024 * 1024
_CHALLENGE = re.compile(
    r"captcha|hcaptcha|recaptcha|are you human|verify.{0,50}human|"
    r"challenge-platform|cf-challenge|checking your browser|security check|"
    r"verify you are a human|robot verification",
    re.IGNORECASE | re.DOTALL,
)


class _HTMLProfile(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = 0
        self.forms = 0
        self.inputs = 0
        self.text = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        self.tags += 1
        if tag == "form":
            self.forms += 1
        elif tag in ("input", "button", "select", "textarea"):
            self.inputs += 1
        if tag in ("script", "style", "noscript", "svg"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript", "svg") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.text.append(data)


def safe_artifact_path(root, stored_path):
    """Resolve a stored artifact without allowing traversal or symlink hops."""
    if not isinstance(stored_path, str) or not stored_path.strip():
        return None
    root = Path(root).resolve()
    if "\\" in stored_path:
        return None
    posix = PurePosixPath(stored_path)
    if ".." in posix.parts:
        return None
    candidate = Path(stored_path) if posix.is_absolute() else root.joinpath(*posix.parts)
    try:
        resolved = candidate.resolve(strict=True)
        if not resolved.is_relative_to(root) or not resolved.is_file():
            return None
        cursor = candidate
        while cursor != root and cursor != cursor.parent:
            if cursor.is_symlink():
                return None
            cursor = cursor.parent
        if candidate.is_symlink():
            return None
    except (OSError, RuntimeError, ValueError):
        return None
    return resolved


def html_profile(path):
    """Check markup utility without rewriting or normalizing source bytes."""
    try:
        if path.stat().st_size > MAX_ARTIFACT_BYTES:
            return {"valid": False, "useful": False, "partial_challenge": False,
                    "visible_text_chars": 0, "form_count": 0, "control_count": 0,
                    "reason": "too_large"}
        raw = path.read_bytes()
        source = raw.decode("utf-8-sig", errors="strict")
        parser = _HTMLProfile()
        parser.feed(source)
        parser.close()
    except (OSError, UnicodeDecodeError, ValueError):
        return {"valid": False, "useful": False, "partial_challenge": False,
                "visible_text_chars": 0, "form_count": 0, "control_count": 0,
                "reason": "unreadable_or_invalid_encoding"}
    visible_text = " ".join(" ".join(parser.text).split())
    challenge = (bool(_CHALLENGE.search(source)) and len(visible_text) < 240
                 and parser.forms == 0 and parser.inputs <= 1)
    valid = parser.tags > 0 and "<" in source and ">" in source
    useful = valid and not challenge and (len(visible_text) >= 20 or parser.forms + parser.inputs > 0)
    reason = "partial_challenge" if challenge else "useful_markup" if useful else "no_useful_markup"
    return {"valid": valid, "useful": useful, "partial_challenge": challenge,
            "visible_text_chars": len(visible_text), "form_count": parser.forms,
            "control_count": parser.inputs, "reason": reason}


def extract_html_visible_text(path):
    """Extract normalized visible text nodes without changing the source file."""
    path = Path(path)
    if path.stat().st_size > MAX_ARTIFACT_BYTES:
        raise ValueError("HTML artifact exceeds the visible-text extraction limit")
    source = path.read_bytes().decode("utf-8-sig", errors="strict")
    parser = _HTMLProfile()
    parser.feed(source)
    parser.close()
    if parser.tags == 0:
        raise ValueError("HTML artifact contains no markup")
    return " ".join(" ".join(parser.text).split())


def image_format(path):
    """Return a stored screenshot's real format without loading it into memory."""
    try:
        with path.open("rb") as stream:
            prefix = stream.read(16)
    except OSError:
        return None, None
    if prefix.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png", "image/png"
    if prefix.startswith(b"\xff\xd8\xff"):
        return "jpg", "image/jpeg"
    if prefix.startswith(b"RIFF") and prefix[8:12] == b"WEBP":
        return "webp", "image/webp"
    return None, None
