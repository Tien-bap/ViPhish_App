"""Provider discovery keeps original URL identity in the six-table runtime."""

import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from backend.modules.collection.discovery.blacklist import ProviderBatch, supports_mode
from backend.modules.collection.discovery.core_discovery import (
    MAX_DISCOVERED_CANDIDATES, _blacklist, _deduplicate, _vn_collection,
)
from backend.viphish_app.services.tasks import TaskService


class DiscoveryIdentityTests(unittest.TestCase):
    def test_distinct_original_urls_survive_when_canonical_url_matches(self):
        rows, rejected, truncated = _deduplicate([
            {"original_url": "https://www.example.com/login#campaign-one"},
            {"original_url": "https://www.example.com/login#campaign-two"},
        ], 10)
        self.assertEqual(rejected, 0)
        self.assertFalse(truncated)
        self.assertEqual([row["original_url"] for row in rows], [
            "https://www.example.com/login#campaign-one",
            "https://www.example.com/login#campaign-two",
        ])
        self.assertEqual(rows[0]["normalized_url"], rows[1]["normalized_url"])

    def test_original_blacklist_candidate_limit_is_supported_with_bounded_ipc(self):
        self.assertEqual(MAX_DISCOVERED_CANDIDATES, 100_000)
        self.assertEqual(TaskService.MAX_CANDIDATES, 100_000)
        self.assertGreaterEqual(TaskService.MAX_IPC_BYTES, 120 * 1024 * 1024)

    def test_blacklist_url_limit_is_partial_only_when_an_extra_valid_url_exists(self):
        exact, rejected, truncated = _deduplicate([
            {"original_url": "https://one.example/a"},
            {"original_url": "https://two.example/b"},
        ], 2)
        self.assertEqual(len(exact), 2)
        self.assertEqual(rejected, 0)
        self.assertFalse(truncated)
        limited, rejected, truncated = _deduplicate([
            {"original_url": "https://one.example/a"},
            {"original_url": "https://two.example/b"},
            {"original_url": "https://three.example/c"},
        ], 2)
        self.assertEqual(len(limited), 2)
        self.assertEqual(rejected, 0)
        self.assertTrue(truncated)

    def test_discovery_reports_when_the_bounded_ipc_budget_truncates_candidates(self):
        rows, rejected, truncated = _deduplicate([
            {"original_url": f"https://{index}.example.test/path"} for index in range(20)
        ], 100, byte_limit=450)
        self.assertEqual(rejected, 0)
        self.assertGreater(len(rows), 0)
        self.assertLess(len(rows), 20)
        self.assertTrue(truncated)

    def test_vn_discovery_deduplicates_originals_not_normalized_urls(self):
        class FakeSearchCollector:
            def __init__(self, _config, _transport, load_state, save_state, consume_page):
                self.state = load_state()
                self.save_state = save_state
                self.consume_page = consume_page

            def run(self):
                query = self.state["vn_queries"][0]
                self.state["requests_used"] = 2
                self.state["attempts"] = [{"status": 200}, {"status": "reserved"}]
                self.save_state(self.state)
                self.consume_page([
                    {"task": {"url": "https://www.example.com/login#one", "uuid": "scan-1",
                               "time": "2026-12-01T01:00:00Z"},
                     "page": {"domain": "example.com", "country": "VN"}},
                    {"task": {"url": "https://www.example.com/login#two", "uuid": "scan-2",
                               "time": "2026-12-01T02:00:00Z"},
                     "page": {"domain": "example.com", "country": "VN"}},
                ], dict(self.state), query)
                return {"complete": True}

        payload = {
            "source": "vn_collection", "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z", "strategies": ["domain"],
            "request_budget": 2, "max_candidates": 10,
        }
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory(prefix="viphish-vn-request-stats-") as temporary, \
             patch("backend.modules.collection.discovery.vn_urlscan.VNSearchCollector",
                   FakeSearchCollector):
            candidates, summary = _vn_collection(payload, "fixture-key", Path(temporary))
            resumed_candidates, resumed = _vn_collection(payload, "fixture-key", Path(temporary))

        self.assertEqual(len(candidates), 2)
        self.assertEqual(len(resumed_candidates), 2)
        self.assertEqual({row["original_url"] for row in candidates}, {
            "https://www.example.com/login#one", "https://www.example.com/login#two",
        })
        self.assertEqual(candidates[0]["normalized_url"], candidates[1]["normalized_url"])
        self.assertEqual((summary["total_urls"], summary["valid_urls"], summary["unique_urls"],
                          summary["duplicate_urls"], summary["rejected_urls"]), (2, 2, 1, 1, 0))
        self.assertEqual((summary["requests"], summary["requests_succeeded"],
                          summary["requests_unknown"], summary["request_budget"]), (2, 1, 1, 2))
        self.assertEqual((resumed["requests"], resumed["requests_succeeded"],
                          resumed["requests_unknown"]), (4, 2, 2))
        self.assertEqual(summary["source_scan_start"], "2026-12-01T01:00:00Z")
        self.assertEqual(summary["source_scan_end"], "2026-12-01T02:00:00Z")

    def test_blacklist_full_of_day_follows_phishunt_offset_pages(self):
        class FakePhishunt:
            def __init__(self):
                self.states = []

            def fetch(self, *, state, **_kwargs):
                self.states.append(dict(state))
                if not state:
                    return ProviderBatch(
                        provider="phishunt",
                        candidates=[{"original_url": "https://one.example/a"}],
                        requests=1, pages=1, complete=False, warning="pagination_pending",
                        metadata={"pagination_cursor": 1000, "total_active": 2000},
                    )
                return ProviderBatch(
                    provider="phishunt",
                    candidates=[{"original_url": "https://two.example/b"}],
                    requests=1, pages=1, complete=True,
                    metadata={"pagination_cursor": None, "total_active": 2000},
                )

        provider = FakePhishunt()

        class FakeManager:
            def adapter(self, name):
                if name != "phishunt":
                    raise AssertionError(name)
                return provider

        payload = {
            "providers": ["phishunt"], "mode": "full_of_day", "max_candidates": 10,
            "window_start": "2026-12-10T00:00:00Z", "window_end": "2026-12-11T00:00:00Z",
        }
        with patch("backend.modules.collection.discovery.blacklist.BlacklistProviderManager", FakeManager):
            candidates, summary = _blacklist(payload)

        self.assertEqual(provider.states, [{}, {"pagination_cursor": 1000, "phishunt_total_active": 2000}])
        self.assertEqual([row["original_url"] for row in candidates], [
            "https://one.example/a", "https://two.example/b",
        ])
        self.assertEqual(summary["providers"][0]["pages"], 2)
        self.assertTrue(summary["providers"][0]["complete"])

    def test_blacklist_full_of_day_follows_tweetfeed_pages_then_audit(self):
        class FakeTweetFeed:
            def __init__(self):
                self.states = []

            def fetch(self, *, state, **_kwargs):
                state = dict(state)
                self.states.append(state)
                if not state:
                    return ProviderBatch(
                        provider="tweetfeed",
                        candidates=[{"original_url": "https://one.example/a"}],
                        requests=1, pages=1, complete=False, warning="pagination_pending",
                        metadata={"pagination_cursor": "2026-12-10T06:00:00Z"},
                    )
                if state.get("full_of_day_phase") == "since":
                    return ProviderBatch(
                        provider="tweetfeed",
                        candidates=[{"original_url": "https://two.example/b"}],
                        requests=1, pages=1, complete=False, warning="late_arrival_audit_pending",
                        metadata={"full_of_day_phase_next": "audit"},
                    )
                return ProviderBatch(
                    provider="tweetfeed",
                    candidates=[{"original_url": "https://three.example/c"}],
                    requests=1, pages=1, complete=True,
                    metadata={"full_of_day_phase": "audit", "full_of_day_done": True},
                )

        provider = FakeTweetFeed()

        class FakeManager:
            def adapter(self, name):
                if name != "tweetfeed":
                    raise AssertionError(name)
                return provider

        payload = {
            "providers": ["tweetfeed"], "mode": "full_of_day", "max_candidates": 10,
            "window_start": "2026-12-10T00:00:00Z", "window_end": "2026-12-11T00:00:00Z",
        }
        with patch("backend.modules.collection.discovery.blacklist.BlacklistProviderManager", FakeManager):
            candidates, summary = _blacklist(payload)

        self.assertEqual(provider.states, [
            {},
            {"full_of_day_phase": "since", "pagination_cursor": "2026-12-10T06:00:00Z"},
            {"full_of_day_phase": "audit"},
        ])
        self.assertEqual(len(candidates), 3)
        self.assertEqual(summary["providers"][0]["pages"], 3)
        self.assertTrue(summary["providers"][0]["complete"])

    def test_blacklist_full_of_day_collects_all_three_providers_together(self):
        class FakeProvider:
            def __init__(self, name):
                self.name = name

            def fetch(self, *, state, **_kwargs):
                if self.name == "phishunt":
                    return ProviderBatch(provider=self.name, candidates=[{
                        "original_url": "https://phishunt.example/login",
                        "provider_record_id": "phishunt-record",
                        "provider_detected_at": "2026-12-10T12:00:00Z",
                    }], requests=1, pages=1, complete=True, metadata={
                        "total_active": 100, "first_seen_24h_active": 4,
                        "first_seen_7d_active": 12,
                    })
                if state.get("full_of_day_phase") == "audit":
                    return ProviderBatch(provider=self.name, candidates=[{
                        "original_url": "https://tweetfeed.example/login",
                        "provider_record_id": "tweetfeed-record",
                        "provider_detected_at": "2026-12-10T13:00:00Z",
                    }], requests=1, pages=1, complete=True, metadata={
                        "returned_count": 1, "full_of_day_phase": "audit",
                        "full_of_day_done": True,
                    })
                return ProviderBatch(provider=self.name, candidates=[{
                    "original_url": "https://tweetfeed.example/second",
                    "provider_record_id": "tweetfeed-record-2",
                    "provider_detected_at": "2026-12-10T14:00:00Z",
                }], requests=1, pages=1, complete=False,
                    warning="late_arrival_audit_pending", metadata={
                        "returned_count": 1, "full_of_day_phase_next": "audit",
                    })

        class FakeManager:
            def adapter(self, name):
                return FakeProvider(name)

        openphish = SimpleNamespace(urls=("https://openphish.example/login",),
                                    snapshot_id="openphish-snapshot", status=200, etag='"snapshot"')
        with patch("backend.modules.collection.discovery.blacklist.BlacklistProviderManager", FakeManager), \
             patch("backend.modules.collection.discovery.openphish.OpenPhishProvider.fetch",
                   return_value=openphish):
            candidates, summary = _blacklist({
                "providers": ["openphish", "phishunt", "tweetfeed"],
                "mode": "full_of_day", "max_candidates": 10,
                "window_start": "2026-12-10T00:00:00Z",
                "window_end": "2026-12-11T00:00:00Z",
            })

        self.assertEqual([item["provider"] for item in summary["providers"]],
                         ["openphish", "phishunt", "tweetfeed"])
        self.assertTrue(all(item["complete"] for item in summary["providers"]))
        self.assertEqual(len(candidates), 4)
        openphish_candidate = next(item for item in candidates
                                   if "openphish.example" in item["original_url"])
        self.assertIsNone(openphish_candidate["metadata"]["provider_detected_at"])
        self.assertEqual(summary["completed_providers"], 3)
        self.assertEqual(summary["failed_providers"], 0)

    def test_openphish_full_of_day_uses_the_whole_current_snapshot_without_timestamps(self):
        snapshot = SimpleNamespace(
            urls=("https://one.example/a", "https://two.example/b", "https://three.example/c"),
            snapshot_id="fixture-snapshot", status=200, etag=None,
        )
        payload = {
            "providers": ["openphish"], "mode": "full_of_day", "max_candidates": 10,
            "window_start": "2026-12-10T00:00:00Z", "window_end": "2026-12-11T00:00:00Z",
        }
        with patch("backend.modules.collection.discovery.openphish.OpenPhishProvider.fetch",
                   return_value=snapshot):
            candidates, summary = _blacklist(payload)

        self.assertEqual([item["original_url"] for item in candidates], list(snapshot.urls))
        self.assertTrue(all(item["metadata"]["provider_detected_at"] is None for item in candidates))
        self.assertEqual(summary["providers"][0]["source_capacity"]["records_total"], 3)
        self.assertFalse(summary["providers"][0]["source_capacity"]["timestamp_per_url"])
        self.assertTrue(summary["providers"][0]["complete"])

    def test_openphish_full_of_day_has_no_default_candidate_cap(self):
        urls = tuple(f"https://{index}.snapshot.example/path" for index in range(550))
        with patch("backend.modules.collection.discovery.openphish.OpenPhishProvider.fetch",
                   return_value=SimpleNamespace(urls=urls, snapshot_id="large-snapshot",
                                                status=200, etag=None)):
            candidates, summary = _blacklist({
                "providers": ["openphish"], "mode": "full_of_day",
                "window_start": "2026-12-10T00:00:00Z",
                "window_end": "2026-12-11T00:00:00Z",
            })
        self.assertEqual(len(candidates), len(urls))
        self.assertFalse(summary["truncated"])

    def test_openphish_reuses_ram_snapshot_within_minimum_sync_interval(self):
        checked = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        state = {"baseline_initialized": True, "snapshot_id": "cached-snapshot",
                 "snapshot_urls": ["https://cached.example/login"], "last_checked_at": checked}
        with patch("backend.modules.collection.discovery.openphish.OpenPhishProvider.fetch",
                   side_effect=AssertionError("cached feed should not be requested")):
            candidates, summary = _blacklist({
                "providers": ["openphish"], "mode": "full_of_day",
                "provider_states": {"openphish": state},
                "window_start": "2026-12-10T00:00:00Z",
                "window_end": "2026-12-11T00:00:00Z",
            })
        self.assertEqual([row["original_url"] for row in candidates], state["snapshot_urls"])
        self.assertEqual(summary["providers"][0]["requests"], 0)
        self.assertEqual(summary["_provider_cache_state"]["openphish"]["snapshot_id"],
                         "cached-snapshot")

    def test_openphish_incremental_304_reuses_snapshot_and_advances_check_time(self):
        old_checked = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(
            timespec="seconds").replace("+00:00", "Z")
        state = {"baseline_initialized": True, "snapshot_id": "cached-snapshot",
                 "snapshot_urls": ["https://cached.example/login"], "etag": '"v1"',
                 "last_checked_at": old_checked}
        response = SimpleNamespace(status=304, urls=(), snapshot_id=None, etag='"v1"')
        with patch("backend.modules.collection.discovery.openphish.OpenPhishProvider.fetch",
                   return_value=response) as fetch:
            candidates, summary = _blacklist({
                "providers": ["openphish"], "mode": "incremental",
                "provider_states": {"openphish": state},
            })
        fetch.assert_called_once_with(etag='"v1"', use_etag=True)
        self.assertEqual([row["original_url"] for row in candidates], state["snapshot_urls"])
        self.assertEqual(summary["providers"][0]["requests"], 1)
        self.assertNotEqual(summary["_provider_cache_state"]["openphish"]["last_checked_at"],
                            old_checked)

    def test_openphish_retry_backoff_does_not_send_another_request_without_a_snapshot(self):
        retry_at = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(
            timespec="seconds").replace("+00:00", "Z")
        with patch("backend.modules.collection.discovery.openphish.OpenPhishProvider.fetch",
                   side_effect=AssertionError("retry backoff should defer the request")):
            candidates, summary = _blacklist({
                "providers": ["openphish"], "mode": "incremental",
                "provider_states": {"openphish": {"next_retry_at": retry_at,
                                                     "retry_attempts": 1}},
            })
        self.assertEqual(candidates, [])
        self.assertEqual(summary["providers"][0]["requests"], 0)
        self.assertFalse(summary["providers"][0]["complete"])
        self.assertEqual(summary["providers"][0]["warning"], "provider_retry_deferred")

    def test_tweetfeed_incremental_carries_watermark_and_conditional_state(self):
        class FakeTweetFeed:
            def fetch(self, *, state, **_kwargs):
                self.state = dict(state)
                return ProviderBatch(provider="tweetfeed", candidates=[{
                    "original_url": "https://tweet.example/login",
                    "provider_record_id": "tweet-1",
                }], requests=1, pages=1, complete=True, metadata={
                    "next_watermark": "2026-12-12T00:00:00Z",
                    "month_etag": '"month-2"', "week_etag": '"week-2"',
                    "last_week_audit_at": "2026-12-13T00:00:00Z",
                })

        provider = FakeTweetFeed()

        class FakeManager:
            def adapter(self, name):
                self.asserted = name
                return provider

        with patch("backend.modules.collection.discovery.blacklist.BlacklistProviderManager", FakeManager):
            _candidates, summary = _blacklist({
                "providers": ["tweetfeed"], "mode": "incremental",
                "provider_states": {"tweetfeed": {"watermark": "2026-12-11T00:00:00Z"}},
            })
        self.assertEqual(provider.state, {"watermark": "2026-12-11T00:00:00Z"})
        self.assertEqual(summary["_provider_cache_state"]["tweetfeed"], {
            "watermark": "2026-12-12T00:00:00Z", "month_etag": '"month-2"',
            "week_etag": '"week-2"', "last_week_audit_at": "2026-12-13T00:00:00Z",
        })

    def test_openphish_full_and_incremental_use_snapshot_but_recent_is_not_supported(self):
        snapshot = SimpleNamespace(urls=("https://snapshot.example/a",), snapshot_id="snapshot",
                                   status=200, etag=None)
        self.assertFalse(supports_mode(["openphish"], "recent"))
        for mode in ("full", "incremental"):
            with self.subTest(mode=mode), patch(
                    "backend.modules.collection.discovery.openphish.OpenPhishProvider.fetch",
                    return_value=snapshot):
                candidates, summary = _blacklist({
                    "providers": ["openphish"], "mode": mode, "max_candidates": 10,
                })
                self.assertEqual(len(candidates), 1)
                self.assertEqual(summary["providers"][0]["source_capacity"]["records_total"], 1)

    def test_multi_provider_collection_keeps_provenance_and_reports_a_provider_error(self):
        class FakeProvider:
            def __init__(self, name):
                self.name = name

            def fetch(self, **_kwargs):
                if self.name == "phishunt":
                    return ProviderBatch(provider=self.name, candidates=[{
                        "original_url": "https://shared.example/login",
                        "provider_record_id": "phishunt-id", "provider_status": "suspicious",
                    }], requests=1, pages=1, metadata={"total_active": 1})
                return ProviderBatch(provider=self.name, candidates=[{
                    "original_url": "https://shared.example/login",
                    "provider_record_id": "tweetfeed-id", "provider_status": "community_reported",
                }], requests=1, pages=1, metadata={"returned_count": 1, "coverage_days": 30})

        class FakeManager:
            def adapter(self, name):
                return FakeProvider(name)

        with patch("backend.modules.collection.discovery.blacklist.BlacklistProviderManager", FakeManager), \
             patch("backend.modules.collection.discovery.openphish.OpenPhishProvider.fetch",
                   side_effect=RuntimeError("fixture offline")):
            candidates, summary = _blacklist({
                "providers": ["openphish", "phishunt", "tweetfeed"],
                "mode": "full", "max_candidates": 10,
            })

        self.assertEqual(len(candidates), 1)
        self.assertEqual({item["provider"] for item in
                          candidates[0]["metadata"]["provider_occurrences"]},
                         {"phishunt", "tweetfeed"})
        self.assertEqual(summary["providers"][0]["warning"], "provider_request_failed")
        self.assertFalse(summary["providers"][0]["complete"])
        self.assertTrue(summary["providers"][1]["complete"])
        self.assertTrue(summary["providers"][2]["complete"])
        self.assertEqual(summary["requests_used"], 3)


if __name__ == "__main__":
    unittest.main()
