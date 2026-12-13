"""Read-only adapter for Phishunt's documented active-domains API."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
from time import sleep as _sleep
from urllib.parse import urlencode

from .blacklist import ProviderBatch
from .candidate import Candidate
from .provider_http import ProviderAPIError, header, request_bytes


API_URL = 'https://phishunt.io/api/v1/domains'
PAGE_SIZE = 1000
MAX_OFFSET = 10000
MAX_PAGES = MAX_OFFSET // PAGE_SIZE + 1
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MIN_REQUEST_INTERVAL_SECONDS = 0.11


def parse_provider_time(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')
    return parsed.astimezone(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def _provider_id(row):
    value = row.get('uuid')
    if isinstance(value, str) and value.strip():
        return value.strip()
    raw = row.get('url')
    basis = raw if isinstance(raw, str) else json.dumps(row, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(basis.encode('utf-8', errors='replace')).hexdigest()


def candidate_from_record(row, *, checked_at):
    record_id = _provider_id(row)
    upstream = {key: row.get(key) for key in (
        'malicious_google', 'malicious_openphish', 'malicious_phishtank',
        'malicious_tweetfeed', 'malicious_urlscan') if type(row.get(key)) is bool}
    metadata = {
        'classification': 'SUSPICIOUS',
        'verdict': row.get('verdict'),
        'score': row.get('score'),
        'top_signals': row.get('top_signals') if isinstance(row.get('top_signals'), list) else [],
        'domain': row.get('domain'),
        'brand': row.get('company'),
        'hosting': {key: row.get(key) for key in ('ip', 'country', 'asn', 'org', 'cert') if row.get(key) is not None},
        'upstream_signals': upstream,
        'upstream_signals_are_correlated': True,
        'url_only': row.get('url_only') if type(row.get('url_only')) is bool else None,
        'service_range': row.get('service_range'),
    }
    return Candidate(
        original_url=row.get('url') if isinstance(row.get('url'), str) else None,
        provider='phishunt', provider_record_id=record_id,
        provider_detected_at=parse_provider_time(row.get('first_seen')),
        provider_verified_at=parse_provider_time(row.get('date')),
        provider_status='suspicious', feed_checked_at=checked_at,
        metadata=metadata,
    ).as_dict()


class PhishuntProvider:
    name = 'phishunt'

    def __init__(self, *, timeout=12, max_response_bytes=MAX_RESPONSE_BYTES,
                 opener=None, sleep=_sleep, clock=None):
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError('Phishunt timeout must be positive')
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or not 1 <= max_response_bytes <= MAX_RESPONSE_BYTES:
            raise ValueError('Phishunt response size limit is invalid')
        self.timeout=timeout
        self.max_response_bytes=max_response_bytes
        self.opener=opener
        self.sleep=sleep
        self.clock=clock or (lambda: datetime.now(timezone.utc))
        self.last_request_at=None

    def _page(self, offset):
        if offset < 0 or offset > MAX_OFFSET:
            raise ValueError('Phishunt offset exceeds the documented maximum')
        if self.last_request_at is not None:
            wait=MIN_REQUEST_INTERVAL_SECONDS-(self.clock().timestamp()-self.last_request_at)
            if wait>0:self.sleep(wait)
        url=API_URL+'?'+urlencode({'limit':PAGE_SIZE,'offset':offset})
        response=request_bytes(url,timeout=self.timeout,max_bytes=self.max_response_bytes,opener=self.opener,sleep=self.sleep)
        self.last_request_at=self.clock().timestamp()
        try:data=json.loads(response.body)
        except (TypeError,ValueError):raise ProviderAPIError('invalid_json',requests_used=1) from None
        if not isinstance(data,dict) or not isinstance(data.get('results'),list):
            raise ProviderAPIError('invalid_schema',requests_used=1)
        total=data.get('total');count=data.get('count');saved_offset=data.get('offset')
        if type(total) is not int or total<0 or type(count) is not int or count<0 or saved_offset!=offset or count!=len(data['results']):
            raise ProviderAPIError('invalid_pagination',requests_used=1)
        if count>PAGE_SIZE or any(not isinstance(row,dict) for row in data['results']):
            raise ProviderAPIError('invalid_schema',requests_used=1)
        return response,data,total,count

    def fetch(self, *, mode='incremental', recent_days=7, state=None, now=None,
              window_start=None, window_end=None):
        if mode not in ('full','incremental','recent','full_of_day'):
            raise ValueError('Unsupported Phishunt collection mode')
        if mode=='recent' and (type(recent_days) is not int or recent_days not in (1,3,7,30)):
            raise ValueError('Phishunt Recent supports 1, 3, 7 or 30 days')
        state=state if isinstance(state,dict) else {}
        current=now or self.clock()
        if current.tzinfo is None:current=current.replace(tzinfo=timezone.utc)
        if mode=='full_of_day':
            start=parse_provider_time(window_start);end=parse_provider_time(window_end)
            if start is None or end is None:
                raise ValueError('Phishunt Full of Day requires a fixed UTC window')
            start_dt=datetime.fromisoformat(start.replace('Z','+00:00'))
            end_dt=datetime.fromisoformat(end.replace('Z','+00:00'))
            if end_dt-start_dt!=timedelta(hours=24):
                raise ValueError('Phishunt Full of Day window must be exactly 24 hours')
            state=state if isinstance(state,dict) else {}
            offset=state.get('pagination_cursor',0)
            if type(offset) is not int or offset<0 or offset>MAX_OFFSET:
                raise ValueError('Phishunt Full of Day cursor is invalid')
            checked_at=current.astimezone(timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')
            response,data,total,count=self._page(offset)
            previous_total=state.get('phishunt_total_active')
            changed=type(previous_total) is int and previous_total!=total
            candidates=[];matched=0;missing_timestamp=0;first_seen_24h=0;first_seen_7d=0
            for row in data['results']:
                detected=parse_provider_time(row.get('first_seen'))
                if detected is None:
                    missing_timestamp+=1;continue
                detected_at=datetime.fromisoformat(detected.replace('Z','+00:00'))
                if detected_at>=current.astimezone(timezone.utc)-timedelta(hours=24):
                    first_seen_24h+=1
                if detected_at>=current.astimezone(timezone.utc)-timedelta(days=7):
                    first_seen_7d+=1
                if start_dt<=detected_at<end_dt:
                    candidates.append(candidate_from_record(row,checked_at=checked_at));matched+=1
            next_offset=offset+count
            remaining=next_offset<total
            cursor=next_offset if remaining and next_offset<=MAX_OFFSET else None
            complete=not remaining and not changed
            if changed:
                cursor=None
            warning=('active_list_changed' if changed else
                     'pagination_stalled' if remaining and count==0 else
                     'pagination_pending' if cursor is not None else
                     'offset_ceiling' if remaining else None)
            if remaining and count==0:
                cursor=None
            return ProviderBatch(provider=self.name,candidates=candidates,requests=response.attempts,pages=1,
                complete=complete,warning=warning,metadata={
                    'mode':mode,'time_filter':'first_seen','method':'FIRST_SEEN_24H',
                    'window_start':start,'window_end':end,'page_offset':offset,
                    'pagination_cursor':cursor,'total_active':total,'page_records':count,
                    'matched_records':matched,'missing_first_seen_records':missing_timestamp,
                    'first_seen_24h_active':first_seen_24h,'first_seen_7d_active':first_seen_7d,
                    'checked_at':checked_at,
                })
        cutoff=(current-timedelta(days=recent_days)).astimezone(timezone.utc) if mode=='recent' else None
        checked_at=current.astimezone(timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')
        candidates=[];requests=0;pages=0;total_seen=None;warning=None;complete=True
        first_seen_24h=0;first_seen_7d=0
        offset=0
        while pages<MAX_PAGES:
            try:response,data,total,count=self._page(offset)
            except ProviderAPIError as exc:
                used=exc.requests_used if type(exc.requests_used) is int and exc.requests_used>0 else 1
                exc.requests_used=requests+used
                raise
            requests+=response.attempts;pages+=1;total_seen=total
            for row in data['results']:
                candidate=candidate_from_record(row,checked_at=checked_at)
                detected=parse_provider_time(row.get('first_seen'))
                if detected is not None:
                    try:
                        detected_at=datetime.fromisoformat(detected.replace('Z','+00:00'))
                        if detected_at>=current.astimezone(timezone.utc)-timedelta(hours=24):
                            first_seen_24h+=1
                        if detected_at>=current.astimezone(timezone.utc)-timedelta(days=7):
                            first_seen_7d+=1
                    except ValueError:
                        pass
                if cutoff is not None:
                    if detected is None:
                        continue
                    try:
                        if datetime.fromisoformat(detected.replace('Z','+00:00'))<cutoff:
                            continue
                    except ValueError:
                        continue
                candidates.append(candidate)
            next_offset=offset+count
            if next_offset>=total or count<PAGE_SIZE:
                break
            if next_offset>MAX_OFFSET or pages>=MAX_PAGES:
                complete=False;warning='offset_ceiling';break
            offset=next_offset
        if total_seen is not None and len(candidates)>MAX_OFFSET+PAGE_SIZE:
            candidates=candidates[:MAX_OFFSET+PAGE_SIZE]
            complete=False;warning='offset_ceiling'
        return ProviderBatch(provider=self.name,candidates=candidates,requests=requests,pages=pages,
            complete=complete,warning=warning,metadata={
                'total_active':total_seen,'mode':mode,'recent_days':recent_days if mode=='recent' else None,
                'time_filter':'first_seen' if mode=='recent' else None,
                'first_seen_24h_active':first_seen_24h,
                'first_seen_7d_active':first_seen_7d,
                'first_seen_counts_complete':complete,
                'last_modified':header(response.headers,'Last-Modified') if pages else None,
                'checked_at':checked_at,
            })
