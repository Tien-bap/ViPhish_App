"""Run official discovery IPC with deterministic local provider response fixtures."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
from unittest.mock import patch


def _fixture_candidate(provider: str, url: str, detected_at: str | None) -> dict:
    return {
        "original_url": url,
        "provider": provider,
        "provider_record_id": f"{provider}-fixture-record",
        "provider_detected_at": detected_at,
        "provider_verified_at": None,
        "provider_status": "listed" if provider != "tweetfeed" else "community_reported",
        "feed_checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace(
            "+00:00", "Z"
        ),
        "metadata": {"fixture": True},
    }


def main() -> int:
    fixture_url = os.environ.get("VIPHISH_FIXTURE_URL")
    if not fixture_url:
        raise RuntimeError("VIPHISH_FIXTURE_URL is required for the local provider fixture")

    from backend.modules.collection.discovery import (
        core_discovery_runner,
        openphish,
        phishunt,
        tweetfeed,
    )
    from backend.modules.collection.discovery.blacklist import ProviderBatch

    def openphish_fetch(_provider, *, etag=None, use_etag=True):
        del etag, use_etag
        body = fixture_url.encode("utf-8") + b"\n"
        return openphish.FeedSnapshot(
            status=200,
            etag='"fixture-etag"',
            snapshot_id=hashlib.sha256(body).hexdigest(),
            urls=(fixture_url,),
            bytes_read=len(body),
        )

    def phishunt_fetch(_provider, *, mode, recent_days, state,
                       window_start=None, window_end=None):
        del mode, recent_days, state
        return ProviderBatch(
            provider="phishunt",
            candidates=[_fixture_candidate("phishunt", fixture_url, window_end)],
            requests=1,
            pages=1,
            complete=True,
            metadata={"total_active": 1, "first_seen_24h_active": 1,
                      "first_seen_7d_active": 1, "checked_at": window_end},
        )

    def tweetfeed_fetch(_provider, *, mode, recent_days, state,
                        window_start=None, window_end=None):
        del mode, recent_days, state
        return ProviderBatch(
            provider="tweetfeed",
            candidates=[_fixture_candidate("tweetfeed", fixture_url, window_end)],
            requests=1,
            pages=1,
            complete=True,
            metadata={"returned_count": 1, "coverage_days": 1,
                      "window_start": window_start, "window_end": window_end},
        )

    with patch.object(openphish.OpenPhishProvider, "fetch", openphish_fetch), \
         patch.object(phishunt.PhishuntProvider, "fetch", phishunt_fetch), \
         patch.object(tweetfeed.TweetFeedProvider, "fetch", tweetfeed_fetch):
        return core_discovery_runner.main()


if __name__ == "__main__":
    raise SystemExit(main())
