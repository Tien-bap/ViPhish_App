"""Browser capture entrypoint routed through the official TaskService."""

import json
import math
import sys
from pathlib import Path

from backend.cli import main as official_main

CONFIG = Path(__file__).with_name("config.json")


def validate(config):
    """Validate the restored capture limits before the official task runner uses them."""
    expected = set(json.loads(CONFIG.read_text(encoding="utf-8")))
    if set(config) != expected:
        raise ValueError("Missing or unexpected config keys")
    for key, value in config.items():
        if key in ("collection_run_id", "check_id"):
            if not isinstance(value, str) or not value:
                raise ValueError("Invalid source ID")
            continue
        if key == "thfr_enabled":
            if not isinstance(value, bool):
                raise ValueError("Boolean required: " + key)
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
            raise ValueError("Invalid config: " + key)
        if key not in ("navigation_timeout", "capture_timeout", "attempt_total_timeout",
                       "total_timeout", "render_wait", "heartbeat_seconds") and not isinstance(value, int):
            raise ValueError("Integer required: " + key)
        if key not in ("retry", "navigation_retry_limit", "render_wait") and value <= 0:
            raise ValueError("Positive value required: " + key)
    if config["browser_processes"] != 1:
        raise ValueError("Only one reusable Chromium process is supported")
    if (config["concurrent_contexts"] > 10 or config["retry"] != 0
            or config["navigation_retry_limit"] > 1 or config["max_dom_nodes"] > 50_000
            or config["max_elements"] > 2_000):
        raise ValueError("Context/navigation-retry/DOM bound exceeded")
    thfr_resource_bytes = int(config["thfr_resource_cap_mib"] * 1024 * 1024)
    if (config["thfr_max_attempts"] != 1 or config["thfr_max_concurrency"] > 4
            or thfr_resource_bytes <= config["max_resource_bytes"]
            or thfr_resource_bytes > config["max_page_network_bytes"]):
        raise ValueError("THFR attempt/concurrency/resource cap exceeds its safety bounds")
    if config["broker_request_total_timeout"] < max(config["broker_connect_timeout"],
                                                     config["broker_read_timeout"]):
        raise ValueError("Broker total timeout clips a phase timeout")
    if config["navigation_timeout"] <= config["broker_request_total_timeout"]:
        raise ValueError("Navigation timeout must exceed broker total-request timeout")
    if config["attempt_total_timeout"] < (config["navigation_timeout"] + config["capture_timeout"]
                                           + config["render_wait"]):
        raise ValueError("Attempt timeout cannot cover navigation, render wait and capture phases")
    if config["viewport_width"] * config["viewport_height"] > 2_073_600:
        raise ValueError("Screenshot viewport exceeds pixel budget")
    return config


def main(argv=None):
    return official_main(["capture", *(sys.argv[1:] if argv is None else argv)])


if __name__ == "__main__":
    raise SystemExit(main())
