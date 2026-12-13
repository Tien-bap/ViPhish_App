"""Provider discovery using RAM-only checkpoints for the official TaskService."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path

from backend.core.urls import canonical_http_url
from backend.modules.collection.live_check.target import UnsafeTarget


MAX_DISCOVERED_CANDIDATES = 100_000
MAX_METADATA_BYTES = 1024
MAX_DISCOVERY_IPC_BYTES = 120 * 1024 * 1024


def _stamp(value):
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Discovery timestamps must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _task_candidate(original_url, metadata=None, *, normalized_url=None):
    if not isinstance(original_url, str) or not original_url.strip():
        return None
    original_url = original_url.strip()
    normalized, hostname = canonical_http_url(normalized_url or original_url)
    payload = dict(metadata or {})
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if len(encoded.encode("utf-8")) > MAX_METADATA_BYTES:
        payload = {"provider_metadata_truncated": True,
                   "metadata_sha256": hashlib.sha256(encoded.encode("utf-8")).hexdigest()}
    return {"original_url": original_url, "normalized_url": normalized,
            "hostname": hostname, "metadata": payload}


def _deduplicate(candidates, limit, *, byte_limit=MAX_DISCOVERY_IPC_BYTES):
    result = []
    encoded_bytes = 2
    seen_original = {}
    rejected = 0
    truncated = False
    for candidate in candidates:
        try:
            row = _task_candidate(candidate.get("original_url"), candidate.get("metadata"),
                                  normalized_url=candidate.get("normalized_url"))
        except (UnsafeTarget, ValueError, TypeError):
            rejected += 1
            continue
        if row is None:
            continue
        existing_index = seen_original.get(row["original_url"])
        if existing_index is not None:
            existing = result[existing_index]
            old_metadata = existing.get("metadata", {})
            existing_size = len(json.dumps(existing, ensure_ascii=False,
                separators=(",", ":"), allow_nan=False).encode("utf-8"))
            if existing_index:
                existing_size += 1
            new_metadata = row.get("metadata", {})
            old_provider = old_metadata.get("provider")
            new_provider = new_metadata.get("provider")
            if isinstance(old_provider, str) and isinstance(new_provider, str):
                occurrences = old_metadata.get("provider_occurrences")
                if not isinstance(occurrences, list):
                    occurrences = [{key: old_metadata.get(key) for key in (
                        "provider", "provider_record_id", "provider_detected_at",
                        "provider_verified_at", "provider_status", "feed_checked_at",
                    ) if old_metadata.get(key) is not None}]
                else:
                    occurrences = list(occurrences)
                occurrence = {key: new_metadata.get(key) for key in (
                    "provider", "provider_record_id", "provider_detected_at",
                    "provider_verified_at", "provider_status", "feed_checked_at",
                ) if new_metadata.get(key) is not None}
                identity = (occurrence.get("provider"), occurrence.get("provider_record_id"))
                if not any((item.get("provider"), item.get("provider_record_id")) == identity
                           for item in occurrences if isinstance(item, dict)):
                    occurrences.append(occurrence)
                merged = dict(old_metadata, provider_occurrences=occurrences)
                encoded = json.dumps(merged, ensure_ascii=False, separators=(",", ":"),
                                     allow_nan=False).encode("utf-8")
                if len(encoded) > MAX_METADATA_BYTES:
                    compact = [{key: item.get(key) for key in (
                        "provider", "provider_record_id", "provider_detected_at",
                        "provider_verified_at", "provider_status",
                    ) if item.get(key) is not None} for item in occurrences]
                    merged = dict(old_metadata, provider_occurrences=compact,
                                  provider_occurrences_truncated=True,
                                  provider_occurrences_count=len(occurrences))
                    while compact and len(json.dumps(merged, ensure_ascii=False,
                            separators=(",", ":")).encode("utf-8")) > MAX_METADATA_BYTES:
                        compact.pop()
                        merged["provider_occurrences"] = compact
                updated = dict(existing, metadata=merged)
                new_size = len(json.dumps(updated, ensure_ascii=False,
                    separators=(",", ":"), allow_nan=False).encode("utf-8"))
                if existing_index:
                    new_size += 1
                if encoded_bytes - existing_size + new_size > byte_limit:
                    truncated = True
                    continue
                existing["metadata"] = merged
                encoded_bytes += new_size - existing_size
            continue
        if len(result) >= limit:
            truncated = True
            break
        row_bytes = len(json.dumps(row, ensure_ascii=False, separators=(",", ":"),
                                  allow_nan=False).encode("utf-8")) + (1 if result else 0)
        if encoded_bytes + row_bytes > byte_limit:
            truncated = True
            break
        seen_original[row["original_url"]] = len(result)
        result.append(row)
        encoded_bytes += row_bytes
    return result, rejected, truncated


def _urlscan(payload, key):
    if not key:
        raise ValueError("URLSCAN_API_KEY is required; no search request was sent")
    from backend.modules.collection.discovery.urlscan import URLScanAdapter
    from backend.modules.collection.urlscan.tools.urlscan_collector.collector import Collector, HTTPTransport

    start, end = _stamp(payload["start"]), _stamp(payload["end"])
    if datetime.fromisoformat(end.replace("Z", "+00:00")) <= datetime.fromisoformat(start.replace("Z", "+00:00")):
        raise ValueError("URLScan end time must be after start time")
    budget = int(payload.get("request_budget", 20))
    if not 2 <= budget <= 1000:
        raise ValueError("URLScan request_budget must be from 2 to 1000")
    limit = min(MAX_DISCOVERED_CANDIDATES, int(payload.get("max_candidates", 500)))
    if not 1 <= limit <= MAX_DISCOVERED_CANDIDATES:
        raise ValueError("max_candidates must be from 1 to 100000")
    config_path = Path(__file__).resolve().parents[1] / "urlscan" / "config.json"
    config = json.loads(config_path.read_text(encoding="utf-8"))
    config.update(max_requests=budget, page_size=min(1000, limit), quota_reserve=0)
    state = {"version": 1, "query": f"date:[{start} TO {end}]", "cursor": None,
             "search_complete": False, "requests_used": 0, "max_requests": budget,
             "page_size": config["page_size"], "attempts": [], "not_before": 0,
             "quota_remaining": {}, "pages": 0}
    found = []

    def load_state():
        return state

    def save_state(value):
        snapshot = dict(value)
        state.clear()
        state.update(snapshot)

    def consume_page(rows, next_state):
        found.extend(item.as_dict() for item in URLScanAdapter.candidates(rows))
        next_state["pages"] = next_state.get("pages", 0) + 1
        save_state(next_state)

    result = Collector(config, HTTPTransport(key, config["timeout_seconds"]),
                       load_state, save_state, consume_page).run()
    candidates, rejected, byte_truncated = _deduplicate(
        [{"original_url": row.get("original_url"),
          "metadata": {"provider": "urlscan", "provider_record_id": row.get("provider_record_id"),
                       "scan_time": row.get("metadata", {}).get("scan_time")}}
         for row in found], limit)
    return candidates, {"source": "urlscan", "completion": result, "requests": state["requests_used"],
                        "pages": state.get("pages", 0), "discovered": len(found),
                        "rejected": rejected,
                        "truncated": byte_truncated or len(candidates) >= limit}


def _vn_collection(payload, key):
    if not key:
        raise ValueError("URLSCAN_API_KEY is required; no search request was sent")
    from backend.modules.collection.discovery.vn_urlscan import (
        VNSearchCollector, VNURLScanAdapter, build_queries, normalize_target_terms,
    )
    from backend.modules.collection.urlscan.tools.urlscan_collector.collector import HTTPTransport

    start, end = _stamp(payload["start"]), _stamp(payload["end"])
    strategies = payload.get("strategies", ["domain", "language"])
    terms = normalize_target_terms(payload.get("target_terms", []))
    queries = build_queries(strategies, start, end, terms)
    budget = int(payload.get("request_budget", 20))
    limit = min(MAX_DISCOVERED_CANDIDATES, int(payload.get("max_candidates", 500)))
    if not 2 <= budget <= 1000 or not 1 <= limit <= MAX_DISCOVERED_CANDIDATES:
        raise ValueError("VN request_budget or max_candidates is outside the supported range")
    config = {"max_requests": budget, "page_size": min(1000, limit), "quota_reserve": 0,
              "max_retries": 1, "backoff_seconds": 1.0, "max_wait_seconds": 10,
              "min_interval_seconds": 1.0}
    state = {"requests_used": 0, "max_requests": budget, "not_before": 0.0,
             "quota_remaining": {}, "attempts": [], "vn_queries": queries,
             "search_complete": False, "vn_limit_reached": False,
             "vn_result_limit_reached": False, "vn_max_results": limit}
    found = []
    seen_original = set()

    def load_state():
        return state

    def save_state(value):
        snapshot = dict(value)
        state.clear()
        state.update(snapshot)

    def consume_page(rows, next_state, current_query):
        values = VNURLScanAdapter.candidates(
            rows, strategy=current_query["strategy"], query_id=current_query["query_id"],
            query=current_query["query"], target_terms=terms,
        )
        for value in values:
            try:
                item = _task_candidate(value.original_url, value.metadata)
            except (UnsafeTarget, ValueError, TypeError):
                continue
            if item and item["original_url"] not in seen_original:
                seen_original.add(item["original_url"])
                found.append(value.as_dict())
            if len(found) >= limit:
                next_state["vn_limit_reached"] = True
                break
        save_state(next_state)

    result = VNSearchCollector(config, HTTPTransport(key, 45), load_state, save_state,
                               consume_page).run()
    candidates, rejected, byte_truncated = _deduplicate(
        [{"original_url": item.get("original_url"), "metadata": item.get("metadata", {})}
         for item in found], limit)
    return candidates, {"source": "vn_collection", "completion": result,
                        "requests": state["requests_used"], "discovered": len(found),
                        "rejected": rejected, "strategies": strategies,
                        "truncated": byte_truncated or len(candidates) >= limit}


def _blacklist(payload):
    from backend.modules.collection.discovery.blacklist import BlacklistProviderManager, ProviderBatch
    from backend.modules.collection.discovery.openphish import OpenPhishProvider
    from backend.modules.collection.discovery.blacklist import supports_mode

    providers = payload.get("providers", ["openphish"])
    mode = payload.get("mode", "incremental")
    recent_days = payload.get("recent_days", 7)
    default_limit = MAX_DISCOVERED_CANDIDATES if mode == "full_of_day" else 500
    limit = min(MAX_DISCOVERED_CANDIDATES, int(payload.get("max_candidates", default_limit)))
    if (not isinstance(providers, list) or not providers
            or any(not isinstance(provider, str) for provider in providers)
            or len(providers) != len(set(providers))
            or not supports_mode(providers, mode)
            or not 1 <= limit <= MAX_DISCOVERED_CANDIDATES):
        raise ValueError("Blacklist providers and max_candidates are required")
    if mode == "recent" and (type(recent_days) is not int or recent_days not in (1, 3, 7, 30)):
        raise ValueError("Blacklist Recent days must be 1, 3, 7 or 30")
    if mode == "full_of_day":
        if not isinstance(payload.get("window_start"), str) or not isinstance(
                payload.get("window_end"), str):
            raise ValueError("Blacklist Full of Day requires a fixed 24-hour UTC window")
        start = datetime.fromisoformat(_stamp(payload["window_start"]).replace("Z", "+00:00"))
        end = datetime.fromisoformat(_stamp(payload["window_end"]).replace("Z", "+00:00"))
        if end - start != timedelta(hours=24):
            raise ValueError("Blacklist Full of Day window must be exactly 24 hours")
    manager = BlacklistProviderManager()
    collected = []
    batches = []
    provider_states = payload.get("provider_states")
    if not isinstance(provider_states, dict):
        provider_states = {}
    for provider_name in providers:
        provider_candidates = []
        requests = pages = 0
        last_batch = None
        page_metadata = []
        snapshot = None
        saved_provider_state = provider_states.get(provider_name)
        provider_state = dict(saved_provider_state) if isinstance(saved_provider_state, dict) else {}
        if mode == "full_of_day" and provider_name in ("phishunt", "tweetfeed"):
            if (provider_state.get("window_start") != payload.get("window_start") or
                    provider_state.get("window_end") != payload.get("window_end")):
                provider_state.pop("pagination_cursor", None)
                provider_state.pop("full_of_day_phase", None)
        provider_states[provider_name] = provider_state
        checked = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        error = None
        try:
            if provider_name == "openphish":
                # OpenPhish has no per-URL timestamp. Full of Day means the
                # complete current feed snapshot, with no fabricated dates.
                from backend.modules.collection.discovery.openphish import (
                    FeedError, RETRY_BACKOFF_BASE_SECONDS,
                    RETRY_BACKOFF_MAX_SECONDS, sync_decision,
                )

                snapshot_urls = provider_state.get("snapshot_urls")
                has_snapshot = (provider_state.get("baseline_initialized") is True
                                and isinstance(provider_state.get("snapshot_id"), str)
                                and isinstance(snapshot_urls, list))
                retry_at = provider_state.get("next_retry_at")
                try:
                    retry_pending = (isinstance(retry_at, str) and
                        datetime.fromisoformat(retry_at.replace("Z", "+00:00")) > datetime.now(timezone.utc))
                except ValueError:
                    retry_pending = False
                if retry_pending:
                    due, refresh_status = False, "backoff"
                else:
                    due, refresh_status = sync_decision(provider_state)
                if retry_pending and not has_snapshot:
                    snapshot_urls = []
                    snapshot_id = None
                    snapshot_size = None
                    last_batch = ProviderBatch(provider=provider_name, complete=False,
                                               warning="provider_retry_deferred")
                elif has_snapshot and not due:
                    snapshot_id = provider_state["snapshot_id"]
                    checked = provider_state.get("last_checked_at") or checked
                    snapshot_size = len(snapshot_urls)
                    requests = pages = 0
                else:
                    try:
                        snapshot = OpenPhishProvider().fetch(
                            etag=provider_state.get("etag"), use_etag=mode == "incremental")
                    except FeedError as exc:
                        attempts = provider_state.get("retry_attempts", 0) + 1
                        delay = (exc.retry_after if exc.retry_after is not None else min(
                            RETRY_BACKOFF_BASE_SECONDS * 2 ** min(attempts - 1, 10),
                            RETRY_BACKOFF_MAX_SECONDS))
                        provider_state.update(retry_attempts=attempts, last_error=type(exc).__name__,
                            next_retry_at=datetime.fromtimestamp(
                                datetime.now(timezone.utc).timestamp() + delay, timezone.utc
                            ).isoformat(timespec="seconds").replace("+00:00", "Z"))
                        exc.requests_used = 1
                        raise
                    requests, pages = 1, 1
                    checked = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
                    if snapshot.status == 304:
                        if not has_snapshot:
                            raise ValueError("OpenPhish returned 304 without an in-memory snapshot")
                        snapshot_id = provider_state["snapshot_id"]
                        snapshot_urls = list(snapshot_urls)
                    else:
                        snapshot_id = snapshot.snapshot_id
                        snapshot_urls = list(snapshot.urls)
                    provider_state.update(baseline_initialized=True, snapshot_id=snapshot_id,
                        snapshot_urls=snapshot_urls, etag=snapshot.etag or provider_state.get("etag"),
                        last_checked_at=checked, last_successful_sync_at=checked,
                        retry_attempts=0, next_retry_at=None, last_error=None)
                    snapshot_size = len(snapshot_urls)
                for original in snapshot_urls:
                    normalized = hostname = None
                    try:
                        normalized, hostname = canonical_http_url(original)
                    except (TypeError, ValueError):
                        pass
                    record_basis = normalized or original
                    provider_candidates.append({
                        "original_url": original, "normalized_url": normalized,
                        "hostname": hostname, "provider": provider_name,
                        "provider_record_id": hashlib.sha256(record_basis.encode(
                            "utf-8", errors="replace")).hexdigest(),
                        "provider_detected_at": None, "provider_verified_at": None,
                        "provider_status": "listed", "feed_checked_at": checked,
                        "metadata": {"feed_type": "community_phishing_feed",
                                     "snapshot_id": snapshot_id},
                    })
                if last_batch is None:
                    provider_state["source_capacity"] = {
                        "kind": "snapshot", "records_total": snapshot_size,
                        "records_label": "feed URLs", "timestamp_per_url": False,
                        "checked_at": checked, "complete": True,
                    }
            else:
                provider = manager.adapter(provider_name)
                page_limit = 1
                if mode == "full_of_day" and provider_name == "phishunt":
                    from backend.modules.collection.discovery.phishunt import MAX_PAGES
                    page_limit = MAX_PAGES
                elif mode == "full_of_day" and provider_name == "tweetfeed":
                    from backend.modules.collection.discovery.tweetfeed import MAX_DIFF_PAGES
                    page_limit = MAX_DIFF_PAGES + 1  # bounded diff pages plus the late-arrival audit
                seen_records = set()
                for _ in range(page_limit):
                    batch = provider.fetch(mode=mode, recent_days=recent_days,
                        state=provider_state, window_start=payload.get("window_start"),
                        window_end=payload.get("window_end"))
                    if batch.provider != provider_name:
                        raise ValueError("Blacklist provider returned a mismatched batch")
                    last_batch = batch
                    page_metadata.append(dict(batch.metadata or {}))
                    for candidate in batch.candidates:
                        record_id = candidate.get("provider_record_id")
                        if isinstance(record_id, str) and record_id in seen_records:
                            continue
                        if isinstance(record_id, str):
                            seen_records.add(record_id)
                        provider_candidates.append(candidate)
                    requests += batch.requests
                    pages += batch.pages
                    if mode == "full_of_day" and provider_name == "phishunt":
                        cursor = batch.metadata.get("pagination_cursor")
                        if cursor is not None:
                            provider_state = {"pagination_cursor": cursor,
                                "phishunt_total_active": batch.metadata.get("total_active")}
                            continue
                    elif mode == "full_of_day" and provider_name == "tweetfeed":
                        next_phase = batch.metadata.get("full_of_day_phase_next")
                        if next_phase == "audit":
                            provider_state = {"full_of_day_phase": "audit"}
                            continue
                        cursor = batch.metadata.get("pagination_cursor")
                        if cursor is not None:
                            provider_state = {"full_of_day_phase": "since",
                                              "pagination_cursor": cursor}
                            continue
                    break
                else:
                    last_batch = None
                if last_batch is not None:
                    metadata = last_batch.metadata if isinstance(last_batch.metadata, dict) else {}
                    if provider_name == "tweetfeed" and mode == "incremental":
                        if last_batch.complete:
                            if metadata.get("next_watermark"):
                                provider_state["watermark"] = metadata["next_watermark"]
                            for key in ("month_etag", "week_etag", "last_week_audit_at"):
                                if metadata.get(key):
                                    provider_state[key] = metadata[key]
                            provider_state.pop("pagination_cursor", None)
                        elif metadata.get("pagination_cursor"):
                            provider_state["pagination_cursor"] = metadata["pagination_cursor"]
                    elif provider_name == "phishunt" and mode == "full_of_day":
                        provider_state.update(window_start=payload.get("window_start"),
                                              window_end=payload.get("window_end"))
                        cursor = metadata.get("pagination_cursor")
                        if cursor is None and last_batch.complete:
                            provider_state.pop("pagination_cursor", None)
                            provider_state.pop("phishunt_total_active", None)
                        elif cursor is not None:
                            provider_state.update(pagination_cursor=cursor,
                                                  phishunt_total_active=metadata.get("total_active"))
                    elif provider_name == "tweetfeed" and mode == "full_of_day":
                        provider_state.update(window_start=payload.get("window_start"),
                                              window_end=payload.get("window_end"))
                        if metadata.get("pagination_cursor"):
                            provider_state.update(full_of_day_phase="since",
                                                  pagination_cursor=metadata["pagination_cursor"])
                        elif metadata.get("full_of_day_phase_next") == "audit":
                            provider_state.update(full_of_day_phase="audit")
                            provider_state.pop("pagination_cursor", None)
                        elif last_batch.complete:
                            for key in ("full_of_day_phase", "pagination_cursor", "window_start", "window_end"):
                                provider_state.pop(key, None)
                provider_states[provider_name] = provider_state
        except Exception as exc:
            used = getattr(exc, "requests_used", None)
            requests += used if type(used) is int and used > 0 else 1
            error = (type(exc).__name__ + ": " + str(exc))[:300]
            provider_states[provider_name] = provider_state
        if error is not None:
            complete, warning = False, "provider_request_failed"
            capacity = None
        elif last_batch is None and provider_name != "openphish":
            complete, warning = False, "provider_page_limit"
            capacity = None
        else:
            complete = (True if provider_name == "openphish" and last_batch is None
                        else bool(last_batch.complete))
            warning = last_batch.warning if last_batch is not None else None
            metadata = dict(page_metadata[-1] if page_metadata else {})
            if provider_name == "openphish":
                metadata.update(checked_at=checked, feed_urls_read=snapshot_size,
                                refresh_status=refresh_status)
            elif provider_name == "phishunt":
                metadata["first_seen_24h_active"] = sum(
                    int(item.get("first_seen_24h_active") or 0) for item in page_metadata)
                metadata["first_seen_7d_active"] = sum(
                    int(item.get("first_seen_7d_active") or 0) for item in page_metadata)
                metadata["checked_at"] = metadata.get("checked_at") or checked
            elif provider_name == "tweetfeed":
                metadata["returned_count"] = sum(
                    int(item.get("returned_count") or 0) for item in page_metadata)
                metadata["coverage_days"] = (1 if mode == "full_of_day" else
                    metadata.get("coverage_days"))
                metadata["window_start"] = payload.get("window_start") or metadata.get("window_start")
                metadata["window_end"] = payload.get("window_end") or metadata.get("window_end")
                metadata["checked_at"] = checked
            capacity = (None if provider_name == "openphish" and last_batch is not None else
                _blacklist_capacity(provider_name, provider_candidates, metadata,
                                    complete=complete, mode=mode, checked_at=checked))
        batches.append({"provider": provider_name, "items": len(provider_candidates),
                        "selected": len(provider_candidates), "processed": 0,
                        "requests": requests, "pages": pages, "mode": mode,
                        "status": "COMPLETED" if complete else "PARTIAL",
                        "pagination_status": "COMPLETED" if complete else "PARTIAL",
                        "complete": complete, "warning": warning, "error": error,
                        "source_capacity": capacity})
        if provider_name != "openphish" and last_batch is not None:
            provider_states[provider_name] = provider_state
        if provider_name == "openphish" and error is not None:
            provider_states[provider_name] = provider_state
        for item in provider_candidates:
            metadata = {"provider": provider_name,
                        "provider_record_id": item.get("provider_record_id"),
                        "provider_detected_at": item.get("provider_detected_at"),
                        "provider_verified_at": item.get("provider_verified_at"),
                        "provider_status": item.get("provider_status"),
                        "feed_checked_at": item.get("feed_checked_at"),
                        "provider_metadata": item.get("metadata", {})}
            collected.append({"original_url": item.get("original_url"), "metadata": metadata})
    candidates, rejected, byte_truncated = _deduplicate(collected, limit)
    for batch in batches:
        batch["selected"] = batch["items"]
        batch["processed"] = batch["items"]
        if batch["error"]:
            batch["requests"] = max(batch["requests"], 1)
    truncated = byte_truncated
    provider_errors = {item["provider"]: item["error"] for item in batches if item["error"]}
    completed_providers = sum(item["complete"] is True for item in batches)
    failed_providers = len(batches) - completed_providers
    return candidates, {"source": "blacklist", "provider": "blacklist_multi",
                        "mode": mode, "recent_days": recent_days if mode == "recent" else None,
                        "providers": batches, "providers_progress": batches,
                        "requests_used": sum(item["requests"] for item in batches),
                        "candidates_discovered": len(collected),
                        "candidates_processed": len(candidates),
                        "selected_urls": len(candidates), "unique_urls": len(candidates),
                        "duplicate_urls": max(0, len(collected) - len(candidates) - rejected),
                        "invalid": rejected,
                        "completed_providers": completed_providers,
                        "failed_providers": failed_providers,
                        "provider_errors": provider_errors,
                        "pagination_status": "COMPLETED" if failed_providers == 0 else "INCOMPLETE",
                        "discovered": len(collected), "selected": len(candidates),
                        "rejected": rejected, "history_url_filter": None,
                        "limit_reached": truncated, "truncated": truncated,
                        "_provider_cache_state": provider_states}


def _blacklist_capacity(provider, candidates, metadata, *, complete, mode, checked_at):
    capacity = {"checked_at": metadata.get("checked_at") or checked_at,
                "complete": bool(complete)}
    if provider == "openphish":
        capacity.update(kind="snapshot", records_total=metadata.get("feed_urls_read"),
                        records_label="feed URLs", timestamp_per_url=False,
                        new_since_previous_snapshot=None)
        return capacity
    if provider == "phishunt":
        capacity.update(kind="active_list", records_total=metadata.get("total_active"),
                        records_label="active suspicious records",
                        first_seen_24h_active=metadata.get("first_seen_24h_active"),
                        first_seen_7d_active=metadata.get("first_seen_7d_active"),
                        first_seen_counts_complete=bool(complete))
        return capacity
    total = len(candidates) if mode == "full_of_day" else metadata.get("returned_count")
    capacity.update(kind="time_window", records_total=total if type(total) is int else None,
                    records_label=("URL IOC records in requested 24-hour window"
                                   if mode == "full_of_day" else "records in query window"),
                    coverage_days=metadata.get("coverage_days"),
                    window_start=metadata.get("window_start"),
                    window_end=metadata.get("window_end"),
                    tweet_url_iocs_24h=None, tweet_url_iocs_7d=None)
    if mode != "full_of_day":
        current = datetime.now(timezone.utc)
        counts = {1: set(), 7: set()}
        for candidate in candidates:
            url = candidate.get("original_url")
            stamp = candidate.get("provider_detected_at")
            if not isinstance(url, str) or not isinstance(stamp, str):
                continue
            try:
                detected = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            except ValueError:
                continue
            if detected.tzinfo is None:
                detected = detected.replace(tzinfo=timezone.utc)
            detected = detected.astimezone(timezone.utc)
            for days in (1, 7):
                if detected >= current - timedelta(days=days):
                    counts[days].add(url)
        capacity["tweet_url_iocs_24h"] = len(counts[1])
        capacity["tweet_url_iocs_7d"] = len(counts[7])
    return capacity


def discover(payload: dict) -> tuple[list[dict], dict]:
    """Run selected provider in this child process; all cursor/progress state is RAM-only."""
    source = payload.get("source")
    key = os.environ.get("URLSCAN_API_KEY", "").strip()
    if source == "urlscan":
        return _urlscan(payload, key)
    if source == "vn_collection":
        return _vn_collection(payload, key)
    if source == "blacklist":
        return _blacklist(payload)
    raise ValueError("Unsupported discovery source")
