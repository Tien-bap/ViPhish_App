"""Bounded, evidence-driven targeted high-fidelity recapture helpers."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import fcntl
import os
from pathlib import Path
import stat
import time

from .recovery import browser_url_class


ERROR_PAGE_MARKERS = (
    "access denied", "403 forbidden", "404 not found", "page not found",
    "request blocked", "service unavailable", "temporarily unavailable",
    "checking your browser", "verify you are human", "verify you are not a robot",
    "unusual traffic", "attention required", "this page has been blocked by chromium",
    "err_blocked_by_client",
)
MIN_AVAILABLE_MEMORY_BYTES = 512 * 1024 * 1024


def available_memory_bytes() -> int | None:
    """Return conservative host/cgroup available memory, or None when unknown."""
    candidates = []
    try:
        for line in Path('/proc/meminfo').read_text().splitlines():
            if line.startswith('MemAvailable:'):
                candidates.append(int(line.split()[1]) * 1024)
                break
    except (OSError, ValueError, IndexError):
        pass
    cgroups=[]
    try:
        for line in Path('/proc/self/cgroup').read_text().splitlines():
            fields=line.split(':',2)
            if len(fields)!=3:continue
            controllers=set(fields[1].split(','))
            relative=Path(fields[2].lstrip('/'))
            if '..' in relative.parts:continue
            if not fields[1]:cgroups.append((Path('/sys/fs/cgroup'),relative,'memory.max','memory.current'))
            elif 'memory' in controllers:
                cgroups.append((Path('/sys/fs/cgroup/memory'),relative,
                                'memory.limit_in_bytes','memory.usage_in_bytes'))
    except OSError:
        pass
    # Also check mount roots for cgroup namespaces that report only '/'.
    cgroups.extend(((Path('/sys/fs/cgroup'),Path('.'),'memory.max','memory.current'),
                    (Path('/sys/fs/cgroup/memory'),Path('.'),
                     'memory.limit_in_bytes','memory.usage_in_bytes')))
    visited=set()
    for mount,relative,limit_name,usage_name in cgroups:
        leaf=mount/relative
        if mount not in leaf.parents and leaf!=mount:leaf=mount
        directory=leaf
        while True:
            if directory not in visited:
                visited.add(directory)
                limit_path=directory/limit_name
                if limit_path.exists():
                    try:
                        limit_text=limit_path.read_text().strip()
                        if limit_text!='max':
                            limit=int(limit_text)
                            usage=int((directory/usage_name).read_text().strip())
                            if 0 < limit < (1 << 60):candidates.append(max(0,limit-usage))
                    except (OSError,ValueError):
                        # A finite limit without a readable usage counter cannot be
                        # evaluated safely; disable THFR for this capture.
                        return None
            if directory==mount:break
            parent=directory.parent
            if mount not in parent.parents and parent!=mount:break
            directory=parent
    return min(candidates) if candidates else None


def memory_headroom_ok(minimum_bytes: int = MIN_AVAILABLE_MEMORY_BYTES) -> bool:
    available=available_memory_bytes()
    return available is not None and available >= int(minimum_bytes)


def _attempt_snapshot(diagnostics: dict, section: str, attempt: int) -> dict:
    value = diagnostics.get(section, {}) or {}
    attempts = value.get("attempts", [])
    return next((item for item in attempts if item.get("capture_attempt") == attempt), {})


def _attempt_rejections(network: dict, attempt: int) -> dict:
    values = network.get("upstream_rejections_by_attempt", {}) or {}
    return values.get(str(attempt), {}) or values.get(attempt, {}) or {}


def script_resource_cap_events(diagnostics: dict, attempt: int) -> list[dict]:
    """Return URL-free evidence of a JavaScript resource cap rejection."""
    network = diagnostics.get("network", {}) or {}
    counted = _attempt_rejections(network, attempt)
    events = []
    for item in network.get("resource_events", []) or []:
        if item.get("capture_attempt") != attempt:
            continue
        reason = item.get("rejection_reason")
        if reason not in ("resource_encoded_cap", "resource_decoded_cap"):
            continue
        mime_script=(item.get("mime_bucket") == "javascript" and
                     item.get("request_destination") in {"script", "worker"})
        if item.get("resource_type") != "script" and not mime_script:
            continue
        events.append({key: item.get(key) for key in (
            "request_sequence", "resource_type", "mime_bucket", "declared_content_length",
            "resource_cap_bytes", "encoded_bytes_received", "decoded_bytes_produced",
            "rejection_reason", "request_duration_ms")})
    if events:
        return events[:3]
    # Resource event lists are capped; aggregate counters remain available.
    matched = []
    keys=[f"script:{reason}" for reason in ("resource_encoded_cap", "resource_decoded_cap")]
    keys.extend(f"mime:javascript:{destination}:{reason}"
                for destination in ("script", "worker")
                for reason in ("resource_encoded_cap", "resource_decoded_cap"))
    for key in keys:
        reason=key.rsplit(":",1)[-1]
        count = int(counted.get(key, 0) or 0)
        if count:
            matched.append({"resource_type": "script" if key.startswith("script:") else "other",
                            "mime_bucket": "javascript" if key.startswith("mime:") else None,
                            "request_destination": key.split(":")[2] if key.startswith("mime:") else None,
                            "rejection_reason": reason, "count": count})
        if len(matched)>=3:break
    return matched[:3]


def _text(bundle, limit: int) -> str:
    path = (getattr(bundle, "files", {}) or {}).get("text.txt")
    if not path:
        return ""
    try:
        with Path(path).open("rb") as stream:
            return stream.read(max(0, int(limit))).decode("utf-8", "replace").lower()
    except OSError:
        return ""


def looks_like_error_page(bundle, limit: int) -> bool:
    text = _text(bundle, limit)
    return any(marker in text for marker in ERROR_PAGE_MARKERS)


def capture_summary(result: dict, diagnostics: dict, attempt: int, resource_cap_bytes: int) -> dict:
    render = _attempt_snapshot(diagnostics, "render", attempt)
    screenshot = _attempt_snapshot(diagnostics, "screenshot", attempt)
    network = diagnostics.get("network", {}) or {}
    rejected = _attempt_rejections(network, attempt)
    bundle=result.get("bundle")
    sizes=getattr(bundle, "sizes", {}) or {}
    files=getattr(bundle, "files", {}) or {}
    screenshot_present = bool(sizes.get("screenshot.png"))
    return {
        "attempt": int(attempt),
        "resource_cap_bytes": int(resource_cap_bytes),
        "capture_status": result.get("capture_status"),
        "navigation_success": bool(result.get("navigation_success")),
        "navigation_status": result.get("navigation_status"),
        "screenshot_present": screenshot_present,
        "html_present": "page.html" in files,
        "dom_present": "dom.json" in files,
        "text_present": "text.txt" in files,
        "image_valid": bool(screenshot.get("image_valid")),
        "screenshot_near_blank": screenshot.get("screenshot_near_blank"),
        "screenshot_low_detail": screenshot.get("screenshot_low_detail"),
        "visible_text_length": render.get("visible_text_length"),
        "dom_node_count": render.get("dom_node_count"),
        "loader_indicator_count": render.get("loader_indicator_count"),
        "page_cap_rejections": sum(int(rejected.get(f"{kind}:{reason}", 0) or 0)
            for kind in ("document", "script", "stylesheet", "image", "font", "fetch", "xhr", "other")
            for reason in ("page_encoded_cap", "page_decoded_cap")),
        "request_cap_rejections": sum(int(value or 0) for key, value in rejected.items()
            if key.endswith(":request_cap")),
        "script_resource_cap_rejections": bool(script_resource_cap_events(diagnostics, attempt)),
    }


def evaluate_eligibility(result: dict, diagnostics: dict, attempt: int, *, max_attempts: int,
                         attempts_used: int, error_page: bool = False) -> tuple[bool, dict]:
    """Require navigation, suspicious screenshot, script-cap evidence, and retry budget."""
    status = result.get("navigation_status")
    screenshot = _attempt_snapshot(diagnostics, "screenshot", attempt)
    render = _attempt_snapshot(diagnostics, "render", attempt)
    bundle = result.get("bundle")
    screenshot_present = bool((getattr(bundle, "sizes", {}) or {}).get("screenshot.png"))
    image_valid = bool(screenshot.get("image_valid"))
    suspicious_visual = bool(screenshot.get("screenshot_near_blank") or screenshot.get("screenshot_low_detail"))
    text_length = int(render.get("visible_text_length") or 0)
    node_count = int(render.get("dom_node_count") or 0)
    content_is_sparse = text_length < 80 or node_count < 80 or render.get("visible_in_viewport") is False
    cap_events = script_resource_cap_events(diagnostics, attempt)
    url_class = browser_url_class(result.get("final_url"))
    trigger = {
        "navigation_success": bool(result.get("navigation_success")),
        "http_2xx": isinstance(status, int) and 200 <= status < 300,
        "not_about_blank": url_class != "about:blank",
        "screenshot_present": screenshot_present,
        "screenshot_valid": image_valid,
        "screenshot_near_blank": bool(screenshot.get("screenshot_near_blank")),
        "screenshot_low_detail": bool(screenshot.get("screenshot_low_detail")),
        "content_is_sparse": content_is_sparse,
        "script_resource_cap": bool(cap_events),
        "error_page": bool(error_page),
        "high_fidelity_attempts_used": int(attempts_used),
        "high_fidelity_attempt_limit": int(max_attempts),
    }
    eligible = all((
        trigger["navigation_success"], trigger["http_2xx"], trigger["not_about_blank"],
        screenshot_present, image_valid, suspicious_visual, content_is_sparse,
        bool(cap_events), not error_page, attempts_used < max_attempts,
    ))
    trigger["script_cap_evidence"] = cap_events
    return eligible, trigger


def compare_captures(standard: dict, high: dict, standard_summary: dict, high_summary: dict,
                     *, page_cap_rejected: bool = False, error_page: bool = False) -> str:
    """Choose only a valid, non-error screenshot with corroborated content growth."""
    if not high.get("navigation_success") or not isinstance(high.get("navigation_status"), int) \
            or not 200 <= high["navigation_status"] < 300:
        return "thfr_failed_navigation"
    if page_cap_rejected:
        return "thfr_rejected_page_cap"
    if error_page:
        return "thfr_rejected_error_page"
    if high.get("timed_out") or high.get("cancelled"):
        return "thfr_failed_capture"
    if not high_summary.get("screenshot_present") or not high_summary.get("image_valid"):
        return "thfr_failed_screenshot"
    if not all(high_summary.get(key) for key in ("html_present", "dom_present", "text_present")):
        errors = high.get("errors", {}) or {}
        if "extraction" in errors:
            return "thfr_failed_artifact_extraction"
        if any(name in errors for name in ("page.html", "dom.json", "text.txt")):
            return "thfr_failed_artifact_persistence"
        return "thfr_failed_artifacts"

    if high_summary.get("screenshot_near_blank"):
        return "thfr_rejected_no_improvement"

    std_text = int(standard_summary.get("visible_text_length") or 0)
    high_text = int(high_summary.get("visible_text_length") or 0)
    std_nodes = int(standard_summary.get("dom_node_count") or 0)
    high_nodes = int(high_summary.get("dom_node_count") or 0)
    text_growth = high_text >= max(80, std_text + 40, int(std_text * 1.5))
    dom_growth = high_nodes >= max(80, std_nodes + 20, int(std_nodes * 1.2))
    visual_is_clear = not high_summary.get("screenshot_low_detail") or text_growth
    if visual_is_clear and (text_growth or dom_growth):
        return "thfr_selected_visual_recovery"
    return "thfr_rejected_no_improvement"


class TargetedRecaptureSemaphore:
    """A flock-backed slot gate shared by collector processes using one artifact root."""

    def __init__(self, root: str | Path, slots: int = 2):
        self.root = Path(root).resolve()
        self.slots = max(1, min(4, int(slots)))

    def _open_slot(self, index: int) -> int:
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.root.is_symlink() or not self.root.is_dir():
            raise OSError("Unsafe THFR artifact root")
        directory = self.root / ".thfr-locks"
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.is_symlink() or directory.resolve().parent != self.root:
            raise OSError("Unsafe THFR lock directory")
        dir_flags=os.O_RDONLY|getattr(os,"O_DIRECTORY",0)|getattr(os,"O_CLOEXEC",0)|getattr(os,"O_NOFOLLOW",0)
        dir_fd=os.open(directory,dir_flags)
        try:
            directory_stat=os.fstat(dir_fd)
            if not stat.S_ISDIR(directory_stat.st_mode) or directory_stat.st_uid!=os.geteuid():
                raise OSError("Unsafe THFR lock directory owner")
            os.fchmod(dir_fd,0o700)
            flags=os.O_CREAT|os.O_RDWR|getattr(os,"O_CLOEXEC",0)|getattr(os,"O_NOFOLLOW",0)
            fd=os.open(f"slot-{index}.lock",flags,0o600,dir_fd=dir_fd)
            try:
                lock_stat=os.fstat(fd)
                if (not stat.S_ISREG(lock_stat.st_mode) or lock_stat.st_uid!=os.geteuid()
                        or lock_stat.st_nlink!=1):
                    raise OSError("Unsafe THFR lock file")
                os.fchmod(fd,0o600)
                return fd
            except BaseException:
                os.close(fd)
                raise
        finally:
            os.close(dir_fd)

    @asynccontextmanager
    async def slot(self, deadline: float):
        fd = None
        try:
            while time.monotonic() < deadline:
                for index in range(self.slots):
                    candidate = self._open_slot(index)
                    try:
                        fcntl.flock(candidate, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        os.close(candidate)
                        continue
                    fd = candidate
                    break
                if fd is not None:
                    break
                await asyncio.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
            yield fd is not None
        finally:
            if fd is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
