"""Test-only bootstrap for a real local-only Live Check/Playwright worker."""

from __future__ import annotations

import asyncio
import socket
import sys

import aiohttp
from aiohttp.abc import AbstractResolver


class FixtureResolver(AbstractResolver):
    async def resolve(self, host, port=0, family=socket.AF_UNSPEC):
        if host.startswith("missing."):
            raise socket.gaierror(socket.EAI_NONAME, "fixture hostname intentionally unavailable")
        return [{"hostname": host, "host": "127.0.0.1", "port": port,
                 "family": socket.AF_INET, "proto": socket.IPPROTO_TCP,
                 "flags": socket.AI_NUMERICHOST}]

    async def close(self):
        return None


def main() -> int:
    from backend.modules.collection.live_check import checker, runner as live_runner
    from backend.modules.collection.playwright import network as browser_network
    from backend.modules.collection.playwright import core_runner
    from backend.modules.collection.playwright.collector import PlaywrightCollector

    # Keep the real pinned resolver/connector in production; the test-only
    # resolver and connector route only the fixture host to this test's loopback.
    checker.safe_socket = lambda address_info: socket.socket(
        address_info[0], address_info[1], address_info[2]
    )
    browser_network.PublicResolver = FixtureResolver
    browser_network.SecureConnector = aiohttp.TCPConnector

    original_live_cycle = live_runner.run_cycle

    async def run_local_live_cycle(*args, **kwargs):
        kwargs["checker_factory"] = lambda config: checker.HTTPChecker(
            config, connector_factory=aiohttp.TCPConnector, resolver=FixtureResolver()
        )
        return await original_live_cycle(*args, **kwargs)

    live_runner.run_cycle = run_local_live_cycle

    class LocalFixtureCollector(PlaywrightCollector):
        def __init__(self, config, root, **kwargs):
            local_config = dict(config)
            local_config.update(render_wait=0, thfr_enabled=False,
                                navigation_timeout=8, capture_timeout=5,
                                attempt_total_timeout=16, total_timeout=25,
                                min_free_disk_mb=0, concurrent_contexts=1)
            super().__init__(local_config, root, **kwargs)

    core_runner.PlaywrightCollector = LocalFixtureCollector

    from playwright.async_api import Page

    original_screenshot = Page.screenshot

    async def fixture_screenshot(page, *args, **kwargs):
        if page.url.endswith("/screenshot-failure"):
            raise RuntimeError("intentional local fixture screenshot failure")
        return await original_screenshot(page, *args, **kwargs)

    Page.screenshot = fixture_screenshot
    return core_runner.main()


if __name__ == "__main__":
    raise SystemExit(main())
