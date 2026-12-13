"""Bounded Search API client adapted from urlscan_test/search_test.py.

Fixed HTTPS endpoints, no redirects; reserve attempts durably before network I/O.
A page callback must persist page rows and its next cursor in ONE transaction.
Transport/time/sleep are injectable so tests never require network or real waits.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import json
import time

from backend.modules.collection.urlscan.progress import NullProgress
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener


class CollectionError(RuntimeError):
    pass


class QuotaError(CollectionError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass
class Response:
    status: int
    headers: dict
    payload: dict


class HTTPTransport:
    def __init__(self, api_key, timeout=45):
        if not api_key or not api_key.strip():
            raise ValueError('Missing URLSCAN_API_KEY')
        self.key = api_key.strip()
        self.timeout = timeout
        self.opener = build_opener(NoRedirect())

    def request(self, kind, params):
        endpoint = {'quota':'https://urlscan.io/api/v1/quotas/',
                    'search':'https://urlscan.io/api/v1/search/'}[kind]
        request = Request(endpoint + ('?'+urlencode(params) if params else ''),
                          headers={'api-key':self.key,'Accept':'application/json',
                                   'User-Agent':'ViPhish-URL-Collection/1.0'})
        try:
            try:
                response = self.opener.open(request,timeout=self.timeout)
            except HTTPError as exc:
                response = exc
            with response:
                body = response.read(32*1024*1024+1)
                if len(body)>32*1024*1024:
                    raise CollectionError('API response exceeds 32 MiB')
                safe = body.decode('utf-8',errors='replace').replace(self.key,'[REDACTED]')
                try:
                    payload = json.loads(safe)
                except ValueError:
                    payload = {}  # No response body or credentials in errors/logs.
                headers = {k.lower():v.replace(self.key,'[REDACTED]') for k,v in response.headers.items()
                           if k.lower().startswith(('x-rate-limit','ratelimit')) or k.lower()=='retry-after'}
                if not isinstance(payload,dict):
                    payload = {}
                return Response(response.code,headers,payload)
        except Exception as exc:
            raise CollectionError(str(exc).replace(self.key,'[REDACTED]')) from None


def search_quota(payload):
    """Accept explicit search windows only; unknown/missing quotas fail closed."""
    limits = payload.get('limits',payload.get('quotas',payload))
    search = limits.get('search') if isinstance(limits,dict) else None
    if not isinstance(search,dict):
        raise QuotaError('Quota response has no recognized search limits')
    windows = {}
    for window in ('minute','hour','day'):
        value = search.get(window)
        if not isinstance(value,dict):
            continue
        remaining = value.get('remaining')
        if remaining is None and isinstance(value.get('limit'),int) and isinstance(value.get('used'),int):
            remaining = value['limit']-value['used']
        if isinstance(remaining,int) and not isinstance(remaining,bool) and remaining>=0:
            windows[window] = remaining
    if not windows:
        raise QuotaError('Search quota could not be verified; no search requests sent')
    return windows


def utc(value):
    dt = datetime.fromisoformat(value.replace('Z','+00:00'))
    if dt.tzinfo is None:
        raise ValueError('Time must include UTC offset or Z')
    return dt.astimezone(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')


class Collector:
    def __init__(self, config, transport, load_state, save_state, consume_page,
                 *, clock=time.time, sleep=time.sleep, progress=None):
        self.config,self.transport = config,transport
        self.load_state,self.save_state,self.consume_page = load_state,save_state,consume_page
        self.clock,self.sleep = clock,sleep
        self.progress = progress if progress is not None else NullProgress()

    def _wait(self, state):
        delay = max(0,state.get('not_before',0)-self.clock())
        if delay>self.config['max_wait_seconds']:
            raise CollectionError('Backoff exceeds configured wait; resume after not_before')
        if delay:
            self.progress.phase('BACKOFF', 'wait '+str(round(delay,1))+'s')
            self.sleep(delay)

    def _request(self, kind, params):
        state = self.load_state()
        if state['requests_used']>=state['max_requests']:
            return None
        waiting=time.perf_counter();self._wait(state);wait_ms=(time.perf_counter()-waiting)*1000
        state['requests_used']+=1
        state['attempts'].append({'number':state['requests_used'],'kind':kind,'status':'reserved'})
        state['attempts'][-1].update(reserved_at=datetime.now(timezone.utc).isoformat(),wait_ms=wait_ms)
        if kind=='search':state['attempts'][-1]['page_committed']=False
        state['not_before']=self.clock()+self.config['min_interval_seconds']
        self.progress.phase('WRITING_DB', 'reserve '+kind+' request')
        self.save_state(state)  # Durable reservation, even after interruption or timeout.
        self.progress.sync(state)
        self.progress.phase('REQUESTING', kind)
        started=time.perf_counter();state['attempts'][-1]['request_started_at']=datetime.now(timezone.utc).isoformat()
        try:
            response = self.transport.request(kind,params)
        except Exception as exc:
            state['attempts'][-1].update(status='error',error=str(exc),request_ms=(time.perf_counter()-started)*1000,request_finished_at=datetime.now(timezone.utc).isoformat())
            self.progress.phase('WRITING_DB', 'request error')
            self.save_state(state)
            self.progress.sync(state)
            raise
        state['attempts'][-1].update(status=response.status,rate_limit_headers=response.headers,request_ms=(time.perf_counter()-started)*1000,request_finished_at=datetime.now(timezone.utc).isoformat())
        self.progress.phase('WRITING_DB', 'request result HTTP '+str(response.status))
        self.save_state(state)
        self.progress.sync(state)
        return response

    def _backoff(self, response, retry):
        headers = {k.lower():v for k,v in response.headers.items()}
        delay = self.config['backoff_seconds']*(2**retry)
        retry_after = headers.get('retry-after',headers.get('x-rate-limit-reset-after'))
        if retry_after is not None:
            try:
                delay = max(delay,float(retry_after))
            except (ValueError,TypeError):
                try:
                    delay = max(delay,parsedate_to_datetime(retry_after).timestamp()-self.clock())
                except (ValueError,TypeError,OverflowError):
                    pass
        state = self.load_state()
        state['not_before']=max(state.get('not_before',0),self.clock()+delay)
        self.save_state(state)
        self._wait(state)

    def check_quota(self):
        for retry in range(self.config['max_retries']+1):
            response = self._request('quota',{})
            if response is None:
                return False
            if response.status==200:
                windows = search_quota(response.payload)
                state = self.load_state()
                state['quota_remaining']=windows
                self.save_state(state)
                if min(windows.values())<=self.config['quota_reserve']:
                    return False
                return True
            if response.status not in (429,500,502,503,504) or retry==self.config['max_retries']:
                raise QuotaError('Quota check failed: HTTP '+str(response.status))
            self._backoff(response,retry)
        return False

    def run(self):
        if self.load_state()['search_complete']:
            return 'search_complete'
        # Resume keeps the reserved-attempt budget and conservative quota
        # counters. A completed quota request is not repeated on every restart;
        # an actual 429 still triggers the existing fresh quota/backoff path.
        if not self.load_state().get('quota_remaining') and not self.check_quota():
            return 'quota_or_budget_limit'
        retries=0
        while True:
            state = self.load_state()
            if state['requests_used']>=state['max_requests']:
                searches=[a for a in state.get('attempts',[]) if a.get('kind')=='search']
                if searches and not any(a.get('status')==200 for a in searches):
                    raise CollectionError('Request budget exhausted without a successful search; inspect HTTP attempts')
                return 'request_limit'
            if min(state.get('quota_remaining',{}).values(),default=0)<=self.config['quota_reserve']:
                return 'quota_reserve'
            params={'q':state['query'],'size':state['page_size']}
            cursor = state['cursor']
            if cursor is not None:
                params['search_after']=','.join(map(str,cursor))
            # Pessimistically decrement every search attempt, including failed calls.
            state['quota_remaining']={k:v-1 for k,v in state['quota_remaining'].items()}
            self.save_state(state)
            response = self._request('search',params)
            if response is None:
                return 'request_limit'
            if response.status in (429,500,502,503,504):
                if retries>=self.config['max_retries']:
                    raise CollectionError('Search retry limit reached: HTTP '+str(response.status))
                self._backoff(response,retries)
                retries+=1
                if response.status==429 and not self.check_quota():
                    return 'quota_or_budget_limit'
                continue
            if response.status!=200:
                raise CollectionError('Search failed: HTTP '+str(response.status))
            retries=0
            payload = response.payload
            rows = payload.get('results')
            if not isinstance(rows,list) or any(not isinstance(r,dict) for r in rows):
                raise CollectionError('Malformed Search API results; cursor unchanged')
            more = payload.get('has_more')
            if more is not None and not isinstance(more,bool):
                raise CollectionError('Invalid has_more flag')
            if not rows and more:
                raise CollectionError('Empty page declares has_more; cursor unchanged')
            next_cursor = rows[-1].get('sort') if rows else cursor
            complete = not rows or more is False
            if not complete:
                if not isinstance(next_cursor,list) or not next_cursor or next_cursor==cursor:
                    raise CollectionError('Missing or repeated search_after cursor')
                if any(not isinstance(v,(str,int,float)) or isinstance(v,bool) for v in next_cursor):
                    raise CollectionError('Invalid search_after values')
            state = self.load_state()
            state.update(cursor=next_cursor,search_complete=complete)
            state['attempts'][-1]['page_committed']=True
            headers={k.lower():v for k,v in response.headers.items()}
            try:
                remaining=int(headers['x-rate-limit-remaining'])
                window=headers.get('x-rate-limit-window','minute')
                if remaining>=0:
                    state['quota_remaining'][window]=min(state['quota_remaining'].get(window,remaining),remaining)
            except (KeyError,TypeError,ValueError):
                pass
            self.consume_page(rows,state)  # Commit normalized URLs and cursor with the source page.
            if complete:
                return 'search_complete'
