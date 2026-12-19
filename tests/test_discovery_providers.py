"""Provider adapter tests use local APIResponse fixtures and never access networks."""

import json
import unittest
from datetime import datetime
from unittest.mock import patch

from backend.modules.collection.discovery.phishunt import PhishuntProvider
from backend.modules.collection.discovery.openphish import OpenPhishProvider
from backend.modules.collection.discovery.provider_http import APIResponse
from backend.modules.collection.discovery.tweetfeed import TweetFeedProvider
from backend.modules.collection.discovery.urlscan import URLScanAdapter
from backend.modules.collection.discovery.core_discovery import discover
from backend.modules.collection.discovery.core_discovery import validate_urlscan_checkpoint
from backend.modules.collection.urlscan.tools.urlscan_collector import collector as urlscan_client


def response(rows, headers=None):
    return APIResponse(200, headers or {}, json.dumps(rows).encode("utf-8"), attempts=1)


class ProviderFixtureTests(unittest.TestCase):
    def test_urlscan_resume_restores_request_count_cursor_and_committed_candidates(self):
        import tempfile
        from pathlib import Path

        config = {
            "source": "urlscan", "start": "2026-12-10T00:00:00Z",
            "end": "2026-12-11T00:00:00Z", "request_budget": 5,
            "max_candidates": 10,
        }
        base_collector = urlscan_client.Collector

        class FastCollector(base_collector):
            def __init__(self, *args, **kwargs):
                kwargs.update(clock=lambda: 1_000.0, sleep=lambda _seconds: None)
                super().__init__(*args, **kwargs)

        first_calls = []

        class FirstTransport:
            def __init__(self, _key, _timeout):
                self.responses = [
                    urlscan_client.Response(200, {}, {"limits": {"search": {
                        "minute": {"remaining": 20}, "hour": {"remaining": 40},
                        "day": {"remaining": 80},
                    }}}),
                    urlscan_client.Response(200, {"x-rate-limit-remaining": "19"}, {
                        "results": [{"_id": "scan-one", "sort": ["time-one", "scan-one"],
                                     "task": {"url": "https://one.example.test/login"}}],
                        "has_more": True,
                    }),
                ]

            def request(self, kind, params):
                first_calls.append((kind, dict(params)))
                if self.responses:
                    return self.responses.pop(0)
                raise RuntimeError("simulated worker loss")

        resumed_calls = []

        class ResumeTransport:
            def __init__(self, _key, _timeout):
                self.responses = [urlscan_client.Response(200, {"x-rate-limit-remaining": "18"}, {
                    "results": [{"_id": "scan-two", "sort": ["time-two", "scan-two"],
                                 "task": {"url": "https://two.example.test/login"}}],
                    "has_more": False,
                })]

            def request(self, kind, params):
                resumed_calls.append((kind, dict(params)))
                return self.responses.pop(0)

        with tempfile.TemporaryDirectory(prefix="viphish-urlscan-resume-") as temporary:
            directory = Path(temporary) / "discovery"
            with patch.dict("os.environ", {"URLSCAN_API_KEY": "fixture-only"}), \
                 patch.object(urlscan_client, "HTTPTransport", FirstTransport), \
                 patch.object(urlscan_client, "Collector", FastCollector):
                with self.assertRaisesRegex(RuntimeError, "simulated worker loss"):
                    discover(config, checkpoint_dir=directory)

            self.assertTrue(validate_urlscan_checkpoint(directory, config))
            with patch.dict("os.environ", {"URLSCAN_API_KEY": "fixture-only"}), \
                 patch.object(urlscan_client, "HTTPTransport", ResumeTransport), \
                 patch.object(urlscan_client, "Collector", FastCollector):
                candidates, summary = discover(config, checkpoint_dir=directory)

        self.assertEqual([kind for kind, _params in first_calls], ["quota", "search", "search"])
        self.assertEqual(len(resumed_calls), 1)
        self.assertEqual(resumed_calls[0][0], "search")
        self.assertEqual(resumed_calls[0][1]["search_after"], "time-one,scan-one")
        self.assertEqual(summary["requests"], 4)
        self.assertEqual(summary["request_budget"], 5)
        self.assertEqual(summary["requests_succeeded"], 3)
        self.assertEqual(summary["requests_unknown"], 1)
        self.assertEqual(summary["pages"], 2)
        self.assertEqual([row["original_url"] for row in candidates], [
            "https://one.example.test/login", "https://two.example.test/login",
        ])

    def test_urlscan_retries_rate_limit_and_paginates_within_reserved_request_budget(self):
        transport_calls = []

        class FixtureTransport:
            def __init__(self, _key, _timeout):
                self.responses = [
                    urlscan_client.Response(200, {}, {"limits": {"search": {
                        "minute": {"remaining": 20}, "hour": {"remaining": 40},
                        "day": {"remaining": 80},
                    }}}),
                    urlscan_client.Response(429, {"retry-after": "0"}, {"error": "limited"}),
                    urlscan_client.Response(200, {}, {"limits": {"search": {
                        "minute": {"remaining": 20}, "hour": {"remaining": 40},
                        "day": {"remaining": 80},
                    }}}),
                    urlscan_client.Response(200, {"x-rate-limit-remaining": "18"}, {
                        "results": [{"_id": "scan-one", "sort": ["2026-12-10T12:00:00Z", "scan-one"],
                                     "task": {"url": "https://one.example.test/login",
                                              "time": "2026-12-10T12:00:00Z"}}],
                        "has_more": True,
                    }),
                    urlscan_client.Response(200, {"x-rate-limit-remaining": "17"}, {
                        "results": [{"_id": "scan-two", "sort": ["2026-12-10T18:00:00Z", "scan-two"],
                                     "task": {"url": "https://two.example.test/login",
                                              "time": "2026-12-10T18:00:00Z"}}],
                        "has_more": False,
                    }),
                ]

            def request(self, kind, params):
                transport_calls.append((kind, dict(params)))
                return self.responses.pop(0)

        base_collector = urlscan_client.Collector

        class FastCollector(base_collector):
            def __init__(self, *args, **kwargs):
                kwargs.update(clock=lambda: 1_000.0, sleep=lambda _seconds: None)
                super().__init__(*args, **kwargs)

        with patch.dict("os.environ", {"URLSCAN_API_KEY": "fixture-only"}), \
             patch.object(urlscan_client, "HTTPTransport", FixtureTransport), \
             patch.object(urlscan_client, "Collector", FastCollector):
            candidates, summary = discover({
                "source": "urlscan", "start": "2026-12-10T00:00:00Z",
                "end": "2026-12-11T00:00:00Z", "request_budget": 5,
                "max_candidates": 10,
            })

        self.assertEqual([kind for kind, _params in transport_calls], [
            "quota", "search", "quota", "search", "search",
        ])
        self.assertEqual(transport_calls[-1][1]["search_after"],
                         "2026-12-10T12:00:00Z,scan-one")
        self.assertEqual(summary["completion"], "search_complete")
        self.assertEqual(summary["requests"], 5)
        self.assertEqual(summary["pages"], 2)
        self.assertEqual([row["original_url"] for row in candidates], [
            "https://one.example.test/login", "https://two.example.test/login",
        ])

    def test_urlscan_unknown_quota_fails_closed_before_search(self):
        calls = []

        class FixtureTransport:
            def __init__(self, _key, _timeout):
                pass

            def request(self, kind, params):
                calls.append((kind, dict(params)))
                return urlscan_client.Response(200, {}, {"limits": {"unknown": {}}})

        with patch.dict("os.environ", {"URLSCAN_API_KEY": "fixture-only"}), \
             patch.object(urlscan_client, "HTTPTransport", FixtureTransport):
            with self.assertRaises(urlscan_client.QuotaError):
                discover({
                    "source": "urlscan", "start": "2026-12-10T00:00:00Z",
                    "end": "2026-12-11T00:00:00Z", "request_budget": 5,
                    "max_candidates": 10,
                })

        self.assertEqual(calls, [("quota", {})])

    def test_openphish_parses_bounded_text_snapshot_without_network(self):
        class FakeResponse:
            code = 200
            headers = {"ETag": '"fixture-etag"', "Content-Length": "75"}

            def __init__(self):
                self.body = b"https://one.example/login\n# comment\n\nhttps://two.example/path\n"

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, size):
                chunk, self.body = self.body[:size], self.body[size:]
                return chunk

        class FakeOpener:
            def open(self, _request, timeout):
                self.timeout = timeout
                return FakeResponse()

        snapshot = OpenPhishProvider(opener=FakeOpener()).fetch()
        self.assertEqual(snapshot.status, 200)
        self.assertEqual(snapshot.etag, '"fixture-etag"')
        self.assertEqual(snapshot.urls, (
            "https://one.example/login", "https://two.example/path",
        ))
        self.assertEqual(snapshot.bytes_read, len(FakeResponse().body))

    def test_urlscan_adapter_maps_scan_identity_and_time(self):
        candidates = URLScanAdapter.candidates([{
            "_id": "scan-id", "task": {"url": "https://example.test/path", "time": "2026-12-10T12:00:00Z"},
        }])
        self.assertEqual(len(candidates), 1)
        item = candidates[0].as_dict()
        self.assertEqual(item["provider"], "urlscan")
        self.assertEqual(item["provider_record_id"], "scan-id")
        self.assertEqual(item["original_url"], "https://example.test/path")
        self.assertEqual(item["metadata"]["scan_time"], "2026-12-10T12:00:00Z")

    def test_phishunt_full_of_day_parses_and_resumes_offset(self):
        provider = PhishuntProvider(sleep=lambda _seconds: None)
        first = response({
            "results": [{
                "uuid": "phishunt-1", "url": "https://phish.example/login#first",
                "first_seen": "2026-12-10T06:00:00Z", "date": "2026-12-10T06:01:00Z",
            }],
            "total": 2, "count": 1, "offset": 0,
        })
        second = response({
            "results": [{
                "uuid": "phishunt-2", "url": "https://phish.example/login#second",
                "first_seen": "2026-12-10T18:00:00Z", "date": "2026-12-10T18:01:00Z",
            }],
            "total": 2, "count": 1, "offset": 1,
        })
        fixed_now = datetime.fromisoformat("2026-12-12T00:00:00+00:00")
        with patch("backend.modules.collection.discovery.phishunt.request_bytes",
                   side_effect=[first, second]) as request:
            page_one = provider.fetch(
                mode="full_of_day", state={}, now=fixed_now,
                window_start="2026-12-10T00:00:00Z", window_end="2026-12-11T00:00:00Z",
            )
            page_two = provider.fetch(
                mode="full_of_day",
                state={"pagination_cursor": page_one.metadata["pagination_cursor"],
                       "phishunt_total_active": page_one.metadata["total_active"]},
                now=fixed_now, window_start="2026-12-10T00:00:00Z",
                window_end="2026-12-11T00:00:00Z",
            )

        self.assertEqual(page_one.metadata["pagination_cursor"], 1)
        self.assertFalse(page_one.complete)
        self.assertTrue(page_two.complete)
        self.assertEqual([item["original_url"] for item in page_one.candidates + page_two.candidates], [
            "https://phish.example/login#first", "https://phish.example/login#second",
        ])
        self.assertIn("offset=0", request.call_args_list[0].args[0])
        self.assertIn("offset=1", request.call_args_list[1].args[0])

    def test_phishunt_full_incremental_and_recent_use_first_seen_without_fake_dates(self):
        fixed_now = datetime.fromisoformat("2026-12-12T00:00:00+00:00")
        rows = [
            {"uuid": "recent", "url": "https://recent.example/a",
             "first_seen": "2026-12-11T12:00:00Z"},
            {"uuid": "old", "url": "https://old.example/a",
             "first_seen": "2026-12-09T12:00:00Z"},
        ]
        page = response({"results": rows, "total": 2, "count": 2, "offset": 0})
        with patch("backend.modules.collection.discovery.phishunt.request_bytes",
                   side_effect=[page, page, page]):
            provider = PhishuntProvider(sleep=lambda _seconds: None)
            full = provider.fetch(mode="full", now=fixed_now)
            incremental = provider.fetch(mode="incremental", now=fixed_now)
            recent = provider.fetch(mode="recent", recent_days=1, now=fixed_now)

        self.assertEqual(len(full.candidates), 2)
        self.assertEqual(len(incremental.candidates), 2)
        self.assertEqual([item["provider_record_id"] for item in recent.candidates], ["recent"])
        self.assertEqual(recent.metadata["time_filter"], "first_seen")

    def test_tweetfeed_full_incremental_and_recent_use_supported_windows(self):
        fixed_now = datetime.fromisoformat("2026-12-12T00:00:00+00:00")
        rows = [
            {"type": "url", "tags": ["phishing"], "date": "2026-12-11T12:00:00Z",
             "value": "https://recent.example/a", "user": "user", "tweet": "recent"},
            {"type": "url", "tags": ["phishing"], "date": "2026-12-09T12:00:00Z",
             "value": "https://old.example/a", "user": "user", "tweet": "old"},
        ]
        with patch.object(TweetFeedProvider, "_fetch_path",
                          side_effect=[response(rows), response(rows), response(rows)]) as fetch:
            provider = TweetFeedProvider(sleep=lambda _seconds: None)
            full = provider.fetch(mode="full", now=fixed_now)
            incremental = provider.fetch(mode="incremental", now=fixed_now)
            recent = provider.fetch(mode="recent", recent_days=1, now=fixed_now)

        self.assertEqual(len(full.candidates), 2)
        self.assertEqual(len(incremental.candidates), 2)
        self.assertEqual([item["original_url"] for item in recent.candidates],
                         ["https://recent.example/a"])
        self.assertEqual(fetch.call_args_list[0].args[0], "month/phishing/url")
        self.assertEqual(fetch.call_args_list[1].args[0], "month/phishing/url")
        self.assertTrue(fetch.call_args_list[2].args[0].startswith("since/"))

    def test_tweetfeed_full_of_day_resumes_cursor_then_runs_audit(self):
        provider = TweetFeedProvider()
        page_one = response([{
            "type": "url", "tags": ["phishing"], "date": "2026-12-10T05:00:00Z",
            "value": "https://tweet.example/one", "user": "researcher", "tweet": "post-1",
        }], {
            "X-Result-Truncated": "true", "X-Result-Window-Start": "2026-12-10T00:00:00Z",
            "X-Result-Window-End": "2026-12-10T12:00:00Z",
        })
        page_two = response([{
            "type": "url", "tags": ["#Phishing"], "date": "2026-12-10T18:00:00Z",
            "value": "https://tweet.example/two", "user": "researcher", "tweet": "post-2",
        }], {
            "X-Result-Truncated": "false", "X-Result-Window-Start": "2026-12-10T12:00:00Z",
            "X-Result-Window-End": "2026-12-11T00:00:00Z",
        })
        audit = response([{
            "type": "url", "tags": ["phishing"], "date": "2026-12-10T09:00:00Z",
            "value": "https://tweet.example/audit", "user": "researcher", "tweet": "post-3",
        }], {"X-Result-Truncated": "false"})
        with patch.object(provider, "_fetch_path", side_effect=[page_one, page_two, audit]) as fetch:
            first = provider.fetch(
                mode="full_of_day", state={}, now=datetime.fromisoformat("2026-12-12T00:00:00+00:00"),
                window_start="2026-12-10T00:00:00Z", window_end="2026-12-11T00:00:00Z",
            )
            resumed = provider.fetch(
                mode="full_of_day",
                state={"full_of_day_phase": "since", "pagination_cursor": first.metadata["pagination_cursor"]},
                window_start="2026-12-10T00:00:00Z", window_end="2026-12-11T00:00:00Z",
            )
            completed = provider.fetch(
                mode="full_of_day", state={"full_of_day_phase": "audit"},
                window_start="2026-12-10T00:00:00Z", window_end="2026-12-11T00:00:00Z",
            )

        self.assertEqual(first.metadata["pagination_cursor"], "2026-12-10T12:00:00Z")
        self.assertEqual(first.pages, 1)
        self.assertEqual(resumed.metadata["full_of_day_phase_next"], "audit")
        self.assertFalse(resumed.complete)
        self.assertEqual(resumed.candidates[0]["original_url"], "https://tweet.example/two")
        self.assertTrue(completed.complete)
        self.assertTrue(completed.metadata["full_of_day_done"])
        self.assertEqual(completed.candidates[0]["original_url"], "https://tweet.example/audit")
        self.assertEqual(fetch.call_count, 3)
        self.assertIn("since/", fetch.call_args_list[0].args[0])
        self.assertIn("since/", fetch.call_args_list[1].args[0])
        self.assertEqual(fetch.call_args_list[2].args[0], "week/phishing/url")


if __name__ == "__main__":
    unittest.main()
