"""Bounded, read-only adapter for the official OpenPhish Community Feed."""
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import time
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .candidate import Candidate


FEED_URL = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt'
MAX_FEED_BYTES = 512 * 1024
MINIMUM_SYNC_INTERVAL_SECONDS = 12 * 60 * 60
RETRY_BACKOFF_BASE_SECONDS = 15 * 60
RETRY_BACKOFF_MAX_SECONDS = 6 * 60 * 60


class FeedError(RuntimeError):
    def __init__(self, message, *, status=None, retry_after=None):
        super().__init__(message)
        self.status=status
        self.retry_after=retry_after


def retry_after_seconds(value, *, current_time=None):
    """Parse the HTTP Retry-After delta/date form without retrying the request."""
    if not isinstance(value,str) or not value.strip():return None
    value=value.strip()
    try:return max(0,int(value))
    except ValueError:pass
    try:
        date=parsedate_to_datetime(value)
        if date.tzinfo is None:date=date.replace(tzinfo=timezone.utc)
        current=current_time if current_time is not None else time.time()
        return max(0,int(date.timestamp()-current))
    except (TypeError,ValueError,OverflowError):return None


def sync_decision(state, *, current_time=None):
    """Return (due, reason) from provider check timestamps, not URL timestamps."""
    current=current_time if current_time is not None else time.time()
    if not state.get('baseline_initialized') or not state.get('snapshot_id'):
        return True,'bootstrap'
    retry_at=state.get('next_retry_at')
    checked_at=state.get('last_checked_at')
    try:
        retry_due=not retry_at or datetime.fromisoformat(retry_at.replace('Z','+00:00')).timestamp()<=current
    except (TypeError,ValueError,AttributeError):retry_due=True
    if not retry_due:return False,'backoff'
    try:
        checked=datetime.fromisoformat(checked_at.replace('Z','+00:00')).timestamp()
    except (TypeError,ValueError,AttributeError):return True,'missing_check_time'
    if current-checked<MINIMUM_SYNC_INTERVAL_SECONDS:return False,'minimum_interval'
    return True,'interval_elapsed'


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class FeedSnapshot:
    status: int
    etag: str | None
    snapshot_id: str | None
    urls: tuple[str, ...]
    bytes_read: int


class OpenPhishProvider:
    name = 'openphish'

    def __init__(self, *, timeout=20, max_bytes=MAX_FEED_BYTES, opener=None):
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError('Feed timeout must be positive')
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= MAX_FEED_BYTES:
            raise ValueError('Feed size limit is invalid')
        self.timeout, self.max_bytes = timeout, max_bytes
        self.opener = opener or build_opener(_NoRedirect())

    def fetch(self, *, etag=None, use_etag=True):
        headers = {'Accept': 'text/plain', 'User-Agent': 'ViPhish-Research-Collector/1.0'}
        if etag and use_etag:
            headers['If-None-Match'] = etag
        request = Request(FEED_URL, headers=headers)
        try:
            try:
                response = self.opener.open(request, timeout=self.timeout)
            except HTTPError as exc:
                response = exc
            with response:
                status = response.code
                if status == 304:
                    response_etag = response.headers.get('ETag') or etag
                    return FeedSnapshot(304, response_etag, None, (), 0)
                if status != 200:
                    wait=retry_after_seconds(response.headers.get('Retry-After'))
                    raise FeedError(f'OpenPhish feed returned HTTP {status}',status=status,retry_after=wait)
                response_etag = response.headers.get('ETag')
                length = response.headers.get('Content-Length')
                if length:
                    try:
                        if int(length) > self.max_bytes:
                            raise FeedError('OpenPhish feed exceeds the configured size limit')
                    except ValueError:
                        pass
                digest = hashlib.sha256()
                urls = []
                line = bytearray()
                total = 0
                while True:
                    chunk = response.read(8192)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self.max_bytes:
                        raise FeedError('OpenPhish feed exceeds the configured size limit')
                    digest.update(chunk)
                    line.extend(chunk)
                    while True:
                        index = line.find(b'\n')
                        if index < 0:
                            break
                        self._append_line(urls, line[:index])
                        del line[:index + 1]
                if line:
                    self._append_line(urls, line)
                snapshot_id = digest.hexdigest()
                return FeedSnapshot(200, response_etag, snapshot_id, tuple(urls), total)
        except FeedError:
            raise
        except Exception as exc:
            raise FeedError('OpenPhish feed request failed: ' + type(exc).__name__) from None

    @staticmethod
    def _append_line(urls, raw):
        value = raw.decode('utf-8', errors='replace').strip()
        if value and not value.startswith('#'):
            urls.append(value)


class OpenPhishAdapter:
    """Map a parsed feed member to a provider-neutral occurrence Candidate."""
    name = 'openphish'

    @staticmethod
    def candidate(original_url, normalized_url, *, feed_checked_at, snapshot_id, normalized_result):
        record_id=hashlib.sha256(normalized_url.encode('utf-8')).hexdigest()
        return Candidate(original_url=original_url,provider='openphish',
            provider_record_id=record_id,provider_detected_at=None,provider_verified_at=None,
            provider_status='listed',feed_checked_at=feed_checked_at,snapshot_id=snapshot_id,
            metadata={'feed_type':'community_phishing_feed'}).as_dict() | {
                'normalized_url':normalized_url,
                '_normalized_result':{key:normalized_result[key] for key in
                    ('original_url','normalized_url','hostname','registered_domain','error_reason')},
            }
