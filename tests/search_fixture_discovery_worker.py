"""Run official URLScan/VN discovery against deterministic Search API fixtures."""

from __future__ import annotations

import os

from backend.modules.collection.urlscan.tools.urlscan_collector import collector
from backend.modules.collection.discovery.vn_urlscan import VNSearchCollector as BaseVNSearchCollector


class FixtureHTTPTransport:
    def __init__(self, api_key, timeout=45):
        if not api_key:
            raise ValueError("fixture URLScan API key was not passed to the worker")
        self.timeout = timeout

    def request(self, kind, params):
        from backend.modules.collection.urlscan.tools.urlscan_collector.collector import Response

        if kind == "quota":
            return Response(200, {}, {"limits": {"search": {
                "minute": {"remaining": 50}, "hour": {"remaining": 50},
                "day": {"remaining": 50},
            }}})
        if kind != "search" or not isinstance(params.get("q"), str):
            return Response(400, {}, {"error": "unexpected fixture request"})
        fixture_url = os.environ.get("VIPHISH_FIXTURE_URL")
        if not fixture_url:
            return Response(500, {}, {"error": "missing local fixture URL"})
        stamp = "2026-12-13T00:00:00Z"
        return Response(200, {"x-rate-limit-remaining": "49"}, {
            "results": [{
                "_id": "local-search-fixture-record",
                "sort": [stamp, "local-search-fixture-record"],
                "task": {"uuid": "local-search-fixture-record", "url": fixture_url,
                         "time": stamp, "source": "fixture"},
                "page": {"url": fixture_url, "domain": "fixture.example.test",
                         "language": "vi", "country": "VN",
                         "title": "Example Service"},
            }],
            "has_more": False,
        })


class FastCollector(collector.Collector):
    def __init__(self, *args, **kwargs):
        kwargs.update(clock=lambda: 1_000.0, sleep=lambda _seconds: None)
        super().__init__(*args, **kwargs)


class FastVNSearchCollector(BaseVNSearchCollector):
    def __init__(self, *args, **kwargs):
        kwargs.update(clock=lambda: 1_000.0, sleep=lambda _seconds: None)
        super().__init__(*args, **kwargs)


def main() -> int:
    from backend.modules.collection.discovery import core_discovery_runner, vn_urlscan

    collector.HTTPTransport = FixtureHTTPTransport
    collector.Collector = FastCollector
    vn_urlscan.VNSearchCollector = FastVNSearchCollector
    return core_discovery_runner.main()


if __name__ == "__main__":
    raise SystemExit(main())
