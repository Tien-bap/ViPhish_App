"""VN-focused URLScan Search discovery, isolated from the legacy URLScan cursor."""
from copy import deepcopy
from datetime import datetime, timezone
import time

from .candidate import Candidate
from backend.modules.collection.urlscan.tools.urlscan_collector.collector import (
    CollectionError, QuotaError, search_quota,
)


STRATEGY_FIELDS = {
    'domain': 'page.domain.keyword:*.vn',
    'language': 'page.language:vi',
    'infrastructure': 'page.country:VN',
}
MAX_TARGET_TERMS = 20
MAX_TARGET_TERM_LENGTH = 80
QUERY_RESERVED = set('+-=><!(){}[]^"~*?:\\/&|')


def escape_query_term(value):
    """Escape a user supplied title phrase for Elasticsearch Query String."""
    value=' '.join(str(value).split()).strip()
    if not value or len(value)>MAX_TARGET_TERM_LENGTH:
        raise ValueError('Mỗi tín hiệu mục tiêu phải dài từ 1 đến 80 ký tự')
    return ''.join(('\\'+char) if char in QUERY_RESERVED else char for char in value)


def normalize_target_terms(values):
    if values is None:values=[]
    if not isinstance(values,(list,tuple)) or len(values)>MAX_TARGET_TERMS:
        raise ValueError('Danh sách tín hiệu mục tiêu phải có tối đa 20 mục')
    result=[];seen=set()
    for value in values:
        if not isinstance(value,str):raise ValueError('Tín hiệu mục tiêu phải là chuỗi')
        term=' '.join(value.split()).strip()
        if not term:continue
        if len(term)>MAX_TARGET_TERM_LENGTH:raise ValueError('Mỗi tín hiệu mục tiêu tối đa 80 ký tự')
        if term.casefold() not in seen:
            seen.add(term.casefold());result.append(term)
    return result


def build_queries(strategies, start, end, target_terms=None):
    """Return a stable per-strategy query plan using documented Search fields."""
    if not isinstance(strategies,(list,tuple)) or not strategies:
        raise ValueError('Chọn ít nhất một VN Discovery Strategy')
    if len(strategies)!=len(set(strategies)):
        raise ValueError('VN Discovery Strategy không được trùng lặp')
    terms=normalize_target_terms(target_terms)
    clauses=[]
    for strategy in strategies:
        if strategy in STRATEGY_FIELDS:
            clauses.append((strategy,STRATEGY_FIELDS[strategy]))
        elif strategy=='targets':
            if not terms:raise ValueError('Target Signals cần ít nhất một tín hiệu mục tiêu')
            phrases=' OR '.join('"'+escape_query_term(term)+'"' for term in terms)
            clauses.append(('targets','page.title:('+phrases+')'))
        else:
            raise ValueError('VN Discovery Strategy không được hỗ trợ')
    if len(clauses)!=len(strategies):raise ValueError('VN Discovery Strategy không hợp lệ')
    window='date:['+start+' TO '+end+']'
    return [dict(query_id=name,strategy=name,query=window+' AND ('+clause+')')
            for name,clause in clauses]


def _relevance(strategy, page, target_terms):
    signals=[]
    domain=str(page.get('domain') or '').lower().rstrip('.')
    if strategy=='domain' or domain.endswith('.vn'):
        signals.append('vn_tld')
    if str(page.get('language') or '').lower()=='vi':
        signals.append('vietnamese_language')
    if str(page.get('country') or '').upper()=='VN':
        signals.append('primary_ip_geolocation_vn')
    title=str(page.get('title') or '').casefold()
    if strategy=='targets' and any(term.casefold() in title for term in target_terms):
        signals.append('configured_title_signal')
    # Search membership itself is provenance when sparse result metadata omits a field.
    if not signals:
        signals.append('query_match:'+strategy)
    ranks={'vn_tld':3,'vietnamese_language':3,'configured_title_signal':2,
           'primary_ip_geolocation_vn':1,'query_match:targets':2,
           'query_match:language':2,'query_match:infrastructure':1,'query_match:domain':3}
    rank=max(ranks.get(signal,1) for signal in signals)
    level='high' if rank>=3 else 'medium' if rank==2 else 'low'
    reasons={
        'vn_tld':'Tên miền thuộc không gian .vn',
        'vietnamese_language':'URLScan nhận diện ngôn ngữ trang là tiếng Việt',
        'primary_ip_geolocation_vn':'IP chính được GeoIP gán cho Việt Nam; đây chỉ là tín hiệu hạ tầng',
        'configured_title_signal':'Tiêu đề khớp tín hiệu mục tiêu do người dùng cấu hình',
    }
    return signals,level,'; '.join(reasons.get(signal,'Khớp truy vấn VN '+strategy) for signal in signals)


class VNURLScanAdapter:
    """Convert URLScan result documents into common Candidates with VN provenance."""
    name='vn_collection'

    @classmethod
    def candidates(cls, scans, *, strategy, query_id, query, target_terms=None):
        terms=normalize_target_terms(target_terms)
        result=[]
        for scan in scans:
            if not isinstance(scan,dict):continue
            task=scan.get('task') if isinstance(scan.get('task'),dict) else {}
            page=scan.get('page') if isinstance(scan.get('page'),dict) else {}
            record_id=scan.get('_id') or task.get('uuid')
            signals,level,reason=_relevance(strategy,page,terms)
            source_scan={key:scan[key] for key in (
                '_id','task','page','verdicts','labels','usertags','scanner','submitter'
            ) if key in scan}
            result.append(Candidate(
                original_url=task.get('url'),
                provider='vn_collection',
                provider_record_id=record_id if isinstance(record_id,str) and record_id else None,
                provider_detected_at=None,
                provider_verified_at=None,
                provider_status=None,
                feed_checked_at=None,
                snapshot_id=query_id,
                metadata={
                    'discovery_provider':'urlscan',
                    'vn_discovery_strategy':strategy,
                    'vn_query_id':query_id,
                    'vn_query':query,
                    'vn_signals':signals,
                    'vn_relevance_level':level,
                    'vn_relevance_reason':reason,
                    'scan_time':task.get('time'),
                    'task_source':task.get('source'),
                    'page_url':page.get('url'),
                    'page_domain':page.get('domain'),
                    'page_language':page.get('language'),
                    'page_country':page.get('country'),
                    'page_asn':page.get('asn'),
                    'page_asnname':page.get('asnname'),
                    'page_title':page.get('title'),
                    'verdicts':scan.get('verdicts'),
                    'labels':scan.get('labels'),
                    'source_scan':source_scan,
                },
            ))
        return result


class VNSearchCollector:
    """Quota bounded, durable URLScan Search pagination across independent queries.

    Unlike the legacy collector, query cursor and completion state are stored by
    query_id. Pagination follows the documented short-page rule and search_after
    cursor; it does not infer completion from ``has_more``.
    """
    RETRYABLE=(429,500,502,503,504)

    def __init__(self, config, transport, load_state, save_state, consume_page,
                 *, clock=time.time, sleep=time.sleep, progress=None):
        self.config=config;self.transport=transport;self.load_state=load_state
        self.save_state=save_state;self.consume_page=consume_page
        self.clock=clock;self.sleep=sleep;self.progress=progress

    def _wait(self, state):
        delay=max(0,float(state.get('not_before',0))-self.clock())
        if delay>self.config['max_wait_seconds']:
            raise CollectionError('Backoff exceeds configured wait; resume after not_before')
        if delay:
            if self.progress:self.progress.phase('BACKOFF','wait '+str(round(delay,1))+'s')
            self.sleep(delay)

    def _reserve(self, kind, params, query_id=None):
        state=self.load_state()
        if state['requests_used']>=state['max_requests']:return None
        self._wait(state)
        state=self.load_state()
        if state['requests_used']>=state['max_requests']:return None
        attempt={'number':state['requests_used']+1,'kind':kind,'status':'reserved',
                 'reserved_at':datetime.now(timezone.utc).isoformat()}
        if kind=='search':attempt['page_committed']=False
        if query_id is not None:attempt['query_id']=query_id
        state['requests_used']+=1;state.setdefault('attempts',[]).append(attempt)
        state['not_before']=self.clock()+self.config['min_interval_seconds']
        if kind=='search':
            state['quota_remaining']={window:max(0,value-1)
                for window,value in state.get('quota_remaining',{}).items()}
        if self.progress:self.progress.phase('WRITING_DB','reserve '+kind+' request')
        self.save_state(state)
        if self.progress:self.progress.sync(state);self.progress.phase('REQUESTING',kind)
        try:
            response=self.transport.request(kind,params)
        except Exception as exc:
            state=self.load_state();state['attempts'][-1].update(status='error',error=str(exc))
            self.save_state(state)
            raise
        state=self.load_state()
        attempt=state['attempts'][-1]
        attempt.update(status=response.status,rate_limit_headers=response.headers,
                       request_finished_at=datetime.now(timezone.utc).isoformat())
        if self.progress:self.progress.phase('WRITING_DB','request result HTTP '+str(response.status))
        self.save_state(state)
        if self.progress:self.progress.sync(state)
        return response

    def _backoff(self, response, retry):
        headers={key.lower():value for key,value in response.headers.items()}
        delay=self.config['backoff_seconds']*(2**retry)
        raw=headers.get('retry-after',headers.get('x-rate-limit-reset-after'))
        if raw is not None:
            try:delay=max(delay,float(raw))
            except (ValueError,TypeError):pass
        state=self.load_state();state['not_before']=max(state.get('not_before',0),self.clock()+delay)
        self.save_state(state);self._wait(state)

    def _quota_ok(self):
        state=self.load_state()
        if state.get('quota_remaining'):
            return min(state['quota_remaining'].values())>self.config['quota_reserve']
        retries=0
        while retries<=self.config['max_retries']:
            response=self._reserve('quota',{})
            if response is None:return False
            if response.status==200:
                remaining=search_quota(response.payload)
                state=self.load_state();state['quota_remaining']=remaining;self.save_state(state)
                return min(remaining.values())>self.config['quota_reserve']
            if response.status not in self.RETRYABLE or retries==self.config['max_retries']:
                raise QuotaError('Quota check failed: HTTP '+str(response.status))
            self._backoff(response,retries);retries+=1
        return False

    @staticmethod
    def _query_map(state):
        rows=state.get('vn_queries')
        if not isinstance(rows,list) or not rows:raise CollectionError('VN checkpoint has no query plan')
        return rows

    def run(self):
        state=self.load_state()
        if state.get('search_complete'):return 'search_complete'
        if state.get('vn_limit_reached'):return 'unique_url_limit'
        if state.get('vn_result_limit_reached'):return 'result_limit'
        if not self._quota_ok():return 'quota_or_request_limit'
        retries=0
        for query in self._query_map(self.load_state()):
            query_id=query.get('query_id')
            while not query.get('search_complete'):
                state=self.load_state()
                if state.get('vn_limit_reached'):return 'unique_url_limit'
                if state.get('vn_result_limit_reached'):return 'result_limit'
                if state['requests_used']>=state['max_requests']:return 'request_limit'
                if min(state.get('quota_remaining',{}).values(),default=0)<=self.config['quota_reserve']:
                    return 'quota_reserve'
                total_results=sum(item.get('results',0) for item in self._query_map(state))
                result_cap=state.get('vn_max_results')
                remaining=(result_cap-total_results) if isinstance(result_cap,int) else self.config['page_size']
                if remaining<=0:
                    state['vn_result_limit_reached']=True;self.save_state(state);return 'result_limit'
                params={'q':query['query'],'size':min(self.config['page_size'],remaining)}
                cursor=query.get('cursor')
                if cursor is not None:params['search_after']=','.join(map(str,cursor))
                response=self._reserve('search',params,query_id=query_id)
                if response is None:return 'request_limit'
                if response.status in self.RETRYABLE:
                    if retries>=self.config['max_retries']:
                        raise CollectionError('Search retry limit reached: HTTP '+str(response.status))
                    self._backoff(response,retries);retries+=1
                    if response.status==429:
                        state=self.load_state();state['quota_remaining']={};self.save_state(state)
                        if not self._quota_ok():return 'quota_or_request_limit'
                    continue
                if response.status!=200:
                    raise CollectionError('Search failed: HTTP '+str(response.status))
                retries=0
                rows=response.payload.get('results')
                if not isinstance(rows,list) or any(not isinstance(row,dict) for row in rows):
                    raise CollectionError('Malformed Search API results; cursor unchanged')
                if len(rows)>params['size']:
                    raise CollectionError('Search API returned more rows than requested')
                complete=len(rows)<params['size']
                next_cursor=rows[-1].get('sort') if rows else cursor
                if not complete:
                    if not isinstance(next_cursor,list) or not next_cursor or next_cursor==cursor:
                        raise CollectionError('Missing or repeated search_after cursor')
                    if any(not isinstance(value,(str,int,float)) or isinstance(value,bool) for value in next_cursor):
                        raise CollectionError('Invalid search_after values')
                # Keep the persisted timestamped query entry stable; all queries
                # have disjoint cursor objects and resume progress.
                next_state=deepcopy(self.load_state())
                queries=next_state['vn_queries']
                current=next(item for item in queries if item['query_id']==query_id)
                current.update(cursor=next_cursor,search_complete=complete,
                               pages=current.get('pages',0)+1,
                               results=current.get('results',0)+len(rows))
                next_state['search_complete']=all(item.get('search_complete') for item in queries)
                next_state['vn_result_limit_reached']=(
                    isinstance(next_state.get('vn_max_results'),int)
                    and sum(item.get('results',0) for item in queries)>=next_state['vn_max_results'])
                next_state['attempts'][-1]['page_committed']=True
                headers={key.lower():value for key,value in response.headers.items()}
                try:
                    remaining=int(headers['x-rate-limit-remaining'])
                    window=headers.get('x-rate-limit-window','minute')
                    if remaining>=0:next_state['quota_remaining'][window]=min(next_state['quota_remaining'].get(window,remaining),remaining)
                except (KeyError,TypeError,ValueError):pass
                self.consume_page(rows,next_state,current)
                committed=self.load_state()
                query=next(item for item in self._query_map(committed) if item['query_id']==query_id)
                if committed.get('vn_limit_reached'):return 'unique_url_limit'
                if committed.get('vn_result_limit_reached'):return 'result_limit'
        return 'search_complete' if self.load_state().get('search_complete') else 'request_limit'
