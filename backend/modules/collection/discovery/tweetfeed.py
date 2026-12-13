"""Read-only adapter for TweetFeed's documented filtered IOC REST API."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
from time import monotonic as _monotonic, sleep as _sleep
from urllib.parse import quote

from .blacklist import ProviderBatch
from .candidate import Candidate
from .provider_http import ProviderAPIError, header, request_bytes


API_ROOT = 'https://api.tweetfeed.live/v1'
MAX_RESULTS = 10000
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_DIFF_PAGES = 5
OVERLAP = timedelta(hours=48)
WINDOW_DAYS = 30
MIN_REQUEST_INTERVAL_SECONDS = 0.21


def parse_tweet_time(value):
    if not isinstance(value, str) or not value.strip():
        return None
    raw=value.strip()
    try:
        parsed=datetime.fromisoformat(raw.replace('Z','+00:00'))
    except (TypeError,ValueError):
        return None
    if parsed.tzinfo is None:
        parsed=parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')


def _record_id(row):
    values=(row.get('date'),row.get('user'),row.get('type'),row.get('value'),row.get('tweet'))
    basis='\0'.join(str(value or '') for value in values)
    return hashlib.sha256(basis.encode('utf-8',errors='replace')).hexdigest()


def candidate_from_record(row):
    tags=row.get('tags') if isinstance(row.get('tags'),list) else []
    normalized_tags=sorted({str(tag).strip().lstrip('#').lower() for tag in tags if isinstance(tag,str)})
    if row.get('type')!='url' or 'phishing' not in normalized_tags:
        return None
    date=parse_tweet_time(row.get('date'))
    value=row.get('value') if isinstance(row.get('value'),str) else None
    metadata={
        'classification':'COMMUNITY_REPORTED',
        'author':row.get('user') if isinstance(row.get('user'),str) else None,
        'tags':normalized_tags,
        'ioc_type':'url',
        'source_reference':row.get('tweet') if isinstance(row.get('tweet'),str) else None,
        'timestamp_semantics':'tweet_published_at',
    }
    return Candidate(original_url=value,provider='tweetfeed',provider_record_id=_record_id(row),
        provider_detected_at=date,provider_verified_at=None,provider_status='community_reported',
        metadata=metadata).as_dict()


class TweetFeedProvider:
    name='tweetfeed'

    def __init__(self, *, timeout=12, max_response_bytes=MAX_RESPONSE_BYTES, opener=None,
                 sleep=_sleep, clock=_monotonic):
        if isinstance(timeout,bool) or not isinstance(timeout,(int,float)) or timeout<=0:
            raise ValueError('TweetFeed timeout must be positive')
        if isinstance(max_response_bytes,bool) or not isinstance(max_response_bytes,int) or not 1<=max_response_bytes<=MAX_RESPONSE_BYTES:
            raise ValueError('TweetFeed response size limit is invalid')
        self.timeout=timeout;self.max_response_bytes=max_response_bytes;self.opener=opener
        self.sleep=sleep;self.clock=clock;self.last_request_at=None

    @staticmethod
    def _iso(value):
        if value.tzinfo is None:value=value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')

    def _fetch_path(self,path,etag=None):
        current=self.clock()
        if self.last_request_at is not None:
            wait=MIN_REQUEST_INTERVAL_SECONDS-(current-self.last_request_at)
            if wait>0:self.sleep(wait)
        self.last_request_at=self.clock()
        headers={'Accept':'application/json'}
        if etag:headers['If-None-Match']=etag
        return request_bytes(API_ROOT+'/'+path,headers=headers,timeout=self.timeout,
            max_bytes=self.max_response_bytes,opener=self.opener)

    @staticmethod
    def _parse_rows(response):
        if response.status==304:return []
        try:data=json.loads(response.body)
        except (TypeError,ValueError):raise ProviderAPIError('invalid_json',requests_used=1) from None
        if not isinstance(data,list) or len(data)>MAX_RESULTS or any(not isinstance(row,dict) for row in data):
            raise ProviderAPIError('invalid_schema',requests_used=1)
        return data

    def _collect_path(self,path,*,etag=None,now=None,cutoff=None,upper_bound=None,requests=1,metadata=None):
        response=self._fetch_path(path,etag=etag)
        rows=self._parse_rows(response)
        candidates=[];rejected=0
        for row in rows:
            candidate=candidate_from_record(row)
            if candidate is None:
                rejected+=1;continue
            if cutoff is not None:
                timestamp=candidate.get('provider_detected_at')
                if timestamp is None:
                    rejected+=1;continue
                try:
                    timestamp_dt=datetime.fromisoformat(timestamp.replace('Z','+00:00'))
                    if timestamp_dt<cutoff:
                        continue
                    if upper_bound is not None and timestamp_dt>=upper_bound:
                        continue
                except ValueError:
                    rejected+=1;continue
            candidates.append(candidate)
        truncated=str(header(response.headers,'X-Result-Truncated') or '').strip().lower() in ('1','true','yes')
        incomplete=str(header(response.headers,'X-Result-Window-Incomplete') or '').strip().lower() in ('1','true','yes')
        count_header=header(response.headers,'X-Result-Count')
        try:returned_count=int(count_header) if count_header is not None else len(rows)
        except (TypeError,ValueError):returned_count=len(rows)
        extra=dict(metadata or {})
        extra.update(etag=header(response.headers,'ETag'),
            last_modified=header(response.headers,'Last-Modified'),
            window_start=header(response.headers,'X-Result-Window-Start'),
            window_end=header(response.headers,'X-Result-Window-End'),
            truncated=truncated,window_incomplete=incomplete,rejected_records=rejected,
            returned_count=returned_count)
        return ProviderBatch(provider=self.name,candidates=candidates,requests=response.attempts,pages=1,
            complete=not truncated and not incomplete,warning='result_truncated' if truncated else 'window_incomplete' if incomplete else None,
            not_modified=response.status==304,metadata=extra)

    def _collect_since(self,since,*,now=None,cutoff=None,upper_bound=None,
                       max_pages=MAX_DIFF_PAGES,stop_at=None,metadata=None):
        """Follow the documented oldest-first diff cursor without losing capped pages."""
        if type(max_pages) is not int or not 1<=max_pages<=MAX_DIFF_PAGES:
            raise ValueError('TweetFeed page limit is invalid')
        cursor=since;first_start=None;last_end=None;rows_returned=0;rejected=0
        candidates=[];seen=set();requests=0;pages=0;complete=True;warning=None
        truncated=False;window_incomplete=False;last_page=None;not_modified=True
        for page_number in range(max_pages):
            path='since/'+quote(cursor,safe='-:TZ.')+'/phishing/url'
            try:
                page=self._collect_path(path,now=now,cutoff=cutoff,upper_bound=upper_bound,metadata={
                    **(metadata or {}),'query_since':since,'page_query_since':cursor,
                    'page_number':page_number+1})
            except ProviderAPIError as exc:
                used=exc.requests_used if type(exc.requests_used) is int and exc.requests_used>0 else 1
                exc.requests_used=requests+used
                raise
            requests+=page.requests;pages+=page.pages;last_page=page
            not_modified=not_modified and page.not_modified
            if first_start is None:first_start=page.metadata.get('window_start')
            last_end=page.metadata.get('window_end') or last_end
            rows_returned+=page.metadata.get('returned_count',len(page.candidates))
            rejected+=page.metadata.get('rejected_records',0)
            for candidate in page.candidates:
                record_id=candidate.get('provider_record_id')
                if record_id in seen:continue
                seen.add(record_id);candidates.append(candidate)
            window_incomplete=window_incomplete or bool(page.metadata.get('window_incomplete'))
            if window_incomplete:
                complete=False;warning='window_incomplete'
            truncated=bool(page.metadata.get('truncated'))
            # The provider's window-end header is only a pagination cursor when
            # it reports a truncated result. An untruncated response already
            # contains the full diff window; do not fail that page because an
            # otherwise informational boundary header is malformed.
            if stop_at is not None and truncated:
                try:
                    if last_end is None:
                        raise ValueError('missing window end')
                    page_end=datetime.fromisoformat(last_end.replace('Z','+00:00'))
                    fixed_end=datetime.fromisoformat(stop_at.replace('Z','+00:00'))
                    if page_end>=fixed_end:
                        truncated=False
                        break
                except (TypeError,ValueError):
                    complete=False;warning='invalid_window_end';break
            if not truncated:break
            next_cursor=parse_tweet_time(page.metadata.get('window_end'))
            current_cursor=parse_tweet_time(cursor)
            if next_cursor is None or current_cursor is None or next_cursor<=current_cursor:
                complete=False;warning='pagination_cursor_did_not_advance';break
            cursor=next_cursor
        else:
            if truncated:
                complete=False;warning='pagination_limit'
        if truncated and pages>=max_pages:
            complete=False;warning=warning or 'pagination_limit'
        if last_page is None:
            return ProviderBatch(provider=self.name,complete=False,warning='empty_pagination',
                metadata=dict(metadata or {},query_since=since))
        extra=dict(metadata or {})
        extra.update(query_since=since,window_start=first_start,window_end=last_end,
            returned_count=rows_returned,rejected_records=rejected,truncated=truncated,
            window_incomplete=window_incomplete,
            pagination_cursor=cursor if truncated and complete is False and warning not in
                ('pagination_cursor_did_not_advance','invalid_window_end') else None,
            pagination_pages=pages,etag=last_page.metadata.get('etag'),
            last_modified=last_page.metadata.get('last_modified'))
        return ProviderBatch(provider=self.name,candidates=candidates,requests=requests,pages=pages,
            complete=complete and not truncated,warning=warning,not_modified=not_modified,metadata=extra)

    def fetch(self, *, mode='incremental', recent_days=7, state=None, now=None,
              window_start=None, window_end=None):
        if mode not in ('full','incremental','recent','full_of_day'):
            raise ValueError('Unsupported TweetFeed collection mode')
        if mode=='recent' and (type(recent_days) is not int or recent_days not in (1,3,7,30)):
            raise ValueError('TweetFeed Recent supports 1, 3, 7 or 30 days')
        current=now or datetime.now(timezone.utc)
        if current.tzinfo is None:current=current.replace(tzinfo=timezone.utc)
        current=current.astimezone(timezone.utc)
        state=dict(state) if isinstance(state,dict) else {}
        if window_start is not None:state['window_start']=window_start
        if window_end is not None:state['window_end']=window_end
        base=dict(mode=mode,window='month' if mode=='full' else None,
                  checked_at=self._iso(current))
        if mode=='full_of_day':
            start_raw=parse_tweet_time(state.get('window_start'))
            end_raw=parse_tweet_time(state.get('window_end'))
            if start_raw is None or end_raw is None:
                raise ValueError('TweetFeed Full of Day requires a fixed UTC window')
            start=datetime.fromisoformat(start_raw.replace('Z','+00:00'))
            end=datetime.fromisoformat(end_raw.replace('Z','+00:00'))
            if end-start!=timedelta(hours=24):
                raise ValueError('TweetFeed Full of Day window must be exactly 24 hours')
            phase=state.get('full_of_day_phase','since')
            if phase=='audit':
                result=self._collect_path('week/phishing/url',now=current,cutoff=start,upper_bound=end,
                    metadata={**base,'method':'PUBLISHED_24H','audit':'week','coverage_days':7,
                              'window_start':start_raw,'window_end':end_raw,
                              'time_filter':'tweet_published_at'})
                result.metadata['api_window_start']=result.metadata.get('window_start')
                result.metadata['api_window_end']=result.metadata.get('window_end')
                result.metadata['window_start']=start_raw;result.metadata['window_end']=end_raw
                result.metadata.update(full_of_day_phase='audit',full_of_day_done=result.complete)
                return result
            if phase!='since':
                raise ValueError('TweetFeed Full of Day phase is invalid')
            cursor=parse_tweet_time(state.get('pagination_cursor'))
            if cursor is None:
                cursor=self._iso(start-timedelta(seconds=1))
            result=self._collect_since(cursor,now=current,cutoff=start,upper_bound=end,
                max_pages=1,stop_at=end_raw,metadata={**base,'method':'PUBLISHED_24H',
                    'window_start':start_raw,'window_end':end_raw,'coverage_days':1,
                    'time_filter':'tweet_published_at'})
            result.metadata['api_window_start']=result.metadata.get('window_start')
            result.metadata['api_window_end']=result.metadata.get('window_end')
            result.metadata['window_start']=start_raw;result.metadata['window_end']=end_raw
            result.metadata['full_of_day_phase']='since'
            if result.complete:
                metadata=dict(result.metadata,pagination_cursor=None,full_of_day_phase_next='audit')
                result=replace(result,complete=False,warning='late_arrival_audit_pending',metadata=metadata)
            return result
        if mode=='full':
            # Filtered JSON is capped but bounded to 30 days. The year route redirects
            # to an unfiltered full CSV and is intentionally not fetched here.
            return self._collect_path('month/phishing/url',now=current,metadata={**base,'coverage_days':30})
        if mode=='recent':
            cutoff=current-timedelta(days=recent_days)
            since=self._iso(cutoff)
            result=self._collect_since(since,now=current,cutoff=cutoff,metadata={
                **base,'query_since':since,'coverage_days':recent_days,'time_filter':'tweet_date'})
            return result

        watermark=parse_tweet_time(state.get('watermark'))
        if watermark is None:
            # Bootstrap only the documented filtered JSON month window.
            primary=self._collect_path('month/phishing/url',now=current,etag=state.get('month_etag'),
                metadata={**base,'bootstrap':'month','coverage_days':30})
            if primary.metadata.get('etag'):
                primary.metadata['month_etag']=primary.metadata['etag']
            next_watermark=parse_tweet_time(primary.metadata.get('window_end'))
            primary.metadata['next_watermark']=next_watermark
            primary.metadata['last_week_audit_at']=self._iso(current)
            return primary

        watermark_dt=datetime.fromisoformat(watermark.replace('Z','+00:00'))
        pending_since=parse_tweet_time(state.get('pagination_cursor'))
        query_start=datetime.fromisoformat(pending_since.replace('Z','+00:00')) if pending_since else max(
            current-timedelta(days=WINDOW_DAYS),watermark_dt-OVERLAP)
        cursor_reanchored=not pending_since and query_start>watermark_dt-OVERLAP
        since=self._iso(query_start)
        primary=self._collect_since(since,now=current,metadata={
            **base,'query_since':since,'coverage_days':30,'overlap_hours':48,
            'cursor_reanchored':cursor_reanchored,'resumed_pagination':bool(pending_since)})
        page_end=parse_tweet_time(primary.metadata.get('window_end'))
        page_end_dt=datetime.fromisoformat(page_end.replace('Z','+00:00')) if page_end else None
        next_watermark=self._iso(max(watermark_dt,page_end_dt)) if page_end_dt else watermark
        primary.metadata['next_watermark']=next_watermark if primary.complete else watermark
        if cursor_reanchored:
            primary.complete=False
            primary.warning=primary.warning or 'cursor_window_reanchored'

        last_audit=parse_tweet_time(state.get('last_week_audit_at'))
        audit_due=last_audit is None or current-datetime.fromisoformat(last_audit.replace('Z','+00:00'))>=timedelta(hours=24)
        if audit_due and primary.complete:
            try:
                audit=self._collect_path('week/phishing/url',etag=state.get('week_etag'),now=current,
                    metadata={'audit':'week','coverage_days':7})
            except ProviderAPIError as exc:
                used=exc.requests_used if type(exc.requests_used) is int and exc.requests_used>0 else 1
                exc.requests_used=primary.requests+used
                raise
            seen={candidate['provider_record_id'] for candidate in primary.candidates}
            primary.candidates.extend(candidate for candidate in audit.candidates
                if candidate['provider_record_id'] not in seen)
            primary.requests+=audit.requests;primary.pages+=audit.pages
            primary.complete=primary.complete and audit.complete
            primary.warning=primary.warning or audit.warning
            primary.not_modified=primary.not_modified and audit.not_modified
            primary.metadata['week_etag']=audit.metadata.get('etag') or state.get('week_etag')
            primary.metadata['last_week_audit_at']=self._iso(current)
            primary.metadata['weekly_audit_candidates']=len(audit.candidates)
        elif audit_due:
            primary.metadata['last_week_audit_at']=state.get('last_week_audit_at')
        return primary
