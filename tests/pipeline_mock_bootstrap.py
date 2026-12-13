"""Child-process fixtures only. Real CLI/Engine/stores; no external network."""
import asyncio
import base64
from copy import deepcopy
import json
import os
from pathlib import Path
import time
from urllib.parse import urlsplit


def install():
    config=json.loads(Path(os.environ['VIPHISH_AUDIT_FIXTURE']).read_text())
    scenario=config.get('scenario','success')
    events=Path(config['events'])
    def event(name,**data):
        with events.open('a') as stream:stream.write(json.dumps({'event':name,'pid':os.getpid(),'monotonic':time.monotonic(),**data})+'\n')
    import socket
    original_connect=socket.socket.connect
    def local_only(sock,address):
        if isinstance(address,tuple) and address[0] not in ('127.0.0.1','::1'):raise AssertionError('External network prohibited')
        return original_connect(sock,address)
    socket.socket.connect=local_only
    from backend.modules.collection.urlscan.tools.urlscan_collector import collector as urlscan
    from backend.modules.collection.urlscan.tools.url_processor import processor
    from backend.modules.collection.live_check import checker
    from backend.modules.collection.playwright import collector as playwright
    native_capture=playwright.PlaywrightCollector
    from backend.modules.collection.playwright import network as native_network
    def source_module(path,name):
        import importlib.util
        spec=importlib.util.spec_from_file_location(name,path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
    if config.get('capture_source'):
        native_capture=source_module(config['capture_source'],'backend.modules.collection.playwright.audit_capture').PlaywrightCollector
    if config.get('broker_source'):
        native_network=source_module(config['broker_source'],'backend.modules.collection.playwright.audit_network')
    origin=config.get('localhost_origin')
    if origin:
        import aiohttp
        from aiohttp.abc import AbstractResolver
        port=urlsplit(origin).port
        class LocalResolver(AbstractResolver):
            async def resolve(self,host,port=0,family=socket.AF_INET):
                if not host.startswith('fixture') or not host.endswith('.example'):
                    raise AssertionError('Outside fixture origin blocked')
                if config.get('native_numeric_dns'):
                    event('dns_helper',host=host)
                    answers=await checker.ProcessResolver().resolve('127.0.0.1',port,socket.AF_INET)
                    return [dict(answer,hostname=host) for answer in answers]
                return [dict(hostname=host,host='127.0.0.1',port=port,family=socket.AF_INET,proto=socket.IPPROTO_TCP,flags=socket.AI_NUMERICHOST)]
            async def close(self):pass
        native_network.PublicResolver=LocalResolver
        native_network.SecureConnector=aiohttp.TCPConnector
        class LocalHTTPBroker(native_network.Broker):
            async def fetch(self,url,method,headers):
                p=urlsplit(url)
                if not p.hostname.startswith('fixture') or not p.hostname.endswith('.example') or p.port!=port:raise AssertionError('Outside fixture HTTP origin blocked')
                if config.get('route_stall') and p.path.startswith(config['route_stall']):
                    event('route_stall_started',path=p.path)
                    if config.get('route_stall_resists_cancel'):
                        while True:
                            try:await asyncio.Event().wait()
                            except asyncio.CancelledError:event('route_stall_cancel_ignored')
                    await asyncio.Event().wait()
                return await super().fetch(url,method,headers)
    from backend.modules.collection import orchestrator
    from backend.modules.collection.discovery.openphish import FeedSnapshot,OpenPhishProvider
    if config.get('source')=='blacklist':
        def fixture_openphish_fetch(self,*,etag=None,use_etag=True):
            import hashlib
            urls=tuple(config.get('openphish_urls',('https://fixture.example/',)))
            body='\n'.join(urls).encode('utf-8')
            event('openphish',etag=etag,use_etag=use_etag,url_count=len(urls),
                  urlscan_api_key_present=bool(os.environ.get('URLSCAN_API_KEY')))
            return FeedSnapshot(200,'"fixture-openphish"',hashlib.sha256(body).hexdigest(),urls,len(body))
        OpenPhishProvider.fetch=fixture_openphish_fetch
    if config.get('audit_sources'):
        import hashlib
        files=[Path(orchestrator.__file__),Path(playwright.__file__),Path(native_network.__file__)]
        event('loaded_sources',hashes={str(p.resolve()):hashlib.sha256(p.read_bytes()).hexdigest() for p in files})
    if config.get('engine_source'):
        import importlib.util
        spec=importlib.util.spec_from_file_location('viphish_fixture_baseline',config['engine_source'])
        baseline=importlib.util.module_from_spec(spec);spec.loader.exec_module(baseline)
        orchestrator.Engine=baseline.Engine
    from backend.modules.collection.playwright.artifacts import Bundle
    from backend.core.database.db import now

    class Runtime:
        def close(self):pass
    class Processor:
        def __init__(self,*args):pass
        def process_batch(self,urls):
            return [dict(original_url=url,normalized_url=url,hostname=urlsplit(url).hostname,
                         registered_domain='fixture.example',error_reason=None) for url in urls]
    class Transport:
        def __init__(self,*args):self.searches=0
        def request(self,kind,params):
            event('urlscan',kind=kind,cursor=params.get('search_after'))
            if scenario in ('401','403'):return urlscan.Response(int(scenario),{}, {})
            if scenario=='urlscan-timeout':raise TimeoutError('mock URLScan deadline')
            if kind=='quota':return urlscan.Response(200,{}, {'limits':{'search':{'minute':{'remaining':100},'hour':{'remaining':1000},'day':{'remaining':1000}}}})
            if config.get('search_delay'):time.sleep(config['search_delay'])
            self.searches+=1
            if scenario=='429-always' or scenario=='429' and self.searches==1:return urlscan.Response(429,{'retry-after':'0'}, {})
            if scenario=='empty':return urlscan.Response(200,{}, {'results':[],'has_more':False})
            page=int(params.get('search_after') or 0)
            count=config.get('count',3);pages=config.get('pages',1)
            prefix=config.get('url_prefix','')
            rows=[{'_id':f'scan-{page}-{i}','task':{'url':(f'http://fixture{i%16}.example:{port}/' if origin else 'https://fixture.example/')+f'{prefix}{page}-{i}'},'sort':[page+1]} for i in range(count)]
            return urlscan.Response(200,{}, {'results':rows,'has_more':page+1<pages})
    class Checker:
        def __init__(self,*args):pass
        async def __aenter__(self):return self
        async def __aexit__(self,*args):event('http_closed')
        async def check(self,url_id,url):
            event('http',url=url)
            if config.get('http_delay'):await asyncio.sleep(config['http_delay'])
            if scenario=='worker-crash':raise RuntimeError('mock worker failure')
            if scenario=='http-hang':await asyncio.Event().wait()
            status='TIMEOUT' if scenario=='http-timeout' else 'LIVE'
            return dict(url_id=url_id,http_status=200 if status=='LIVE' else None,live_status=status,
                        final_url=url,response_time=.001,redirect_count=0,checked_at=now(),
                        error_reason='mock timeout' if status=='TIMEOUT' else None)
    class Capture:
        def __init__(self,settings,root):self.root=Path(root);self.calls={}
        async def __aenter__(self):
            event('browser_starting')
            if scenario=='startup-hang':await asyncio.Event().wait()
            event('browser_started');return self
        async def __aexit__(self,*args):event('browser_closed')
        async def capture(self,row):
            event('capture',url=row['capture_url'])
            self.calls[row['id']]=self.calls.get(row['id'],0)+1
            if scenario=='capture-retry' and self.calls[row['id']]==1:raise OSError('fixture transient capture I/O')
            if scenario=='capture-crash':raise RuntimeError('mock disconnected browser')
            if scenario=='capture-hang':await asyncio.Event().wait()
            if scenario=='cancelled-worker':raise asyncio.CancelledError()
            if scenario=='memory-error':raise MemoryError('fixture memory allocation failure')
            bundle=Bundle(self.root,row['id'])
            cancelled=False
            bundle.write('page.html','<html lang="en"><title>Fixture</title><body>Local test evidence.</body></html>',10000)
            try:await asyncio.sleep(config.get('delay',.01))
            except asyncio.CancelledError:cancelled=True
            if not cancelled and scenario!='partial':
                bundle.write('dom.json',json.dumps({'title':'Fixture','visible_text':'Local test evidence.','truncated':False}),10000)
                bundle.write('text.txt','Local test evidence.',10000)
                bundle.write('screenshot.png',base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j5XcAAAAASUVORK5CYII='),10000)
            status='PARTIAL' if cancelled or scenario=='partial' else 'SUCCESS'
            return dict(bundle=bundle,final_url=row['capture_url'],capture_status=status,navigation_status=200,
                        navigation_success=True,errors={} if status=='SUCCESS' else {'fixture':'partial'},
                        cancelled=cancelled,timed_out=False,review_ready=status=='SUCCESS',elapsed=.01)
    class LocalBroker:
        def __init__(self,settings):self.errors=[];self.last_navigation_url=None
        async def __aenter__(self):return self
        async def __aexit__(self,*args):pass
        def error(self,value):self.errors.append(value)
        async def navigation(self,url,headers):self.last_navigation_url=url;return url
        async def route(self,route):
            parsed=urlsplit(route.request.url)
            if parsed.hostname!='fixture.example':
                self.error('Outside fixture origin blocked');await route.abort('blockedbyclient');return
            if parsed.path.endswith('.css'):
                body='body{font:16px sans-serif;margin:24px;background:#f2f5f8}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}.tile{padding:12px;border:1px solid #abc;background:white}';mime='text/css'
            elif parsed.path.endswith('.js'):
                body='document.documentElement.dataset.fixture="ready"';mime='application/javascript'
            else:
                tiles=''.join(f'<article class="tile"><h2>Sản phẩm {i}</h2><p>Thông tin dịch vụ và hỗ trợ khách hàng tại Việt Nam. Nội dung thử nghiệm cục bộ.</p><a href="/detail/{i}">Xem thông tin chi tiết</a></article>' for i in range(80))
                body='<html lang="vi"><head><title>Local fixture services</title><link rel="stylesheet" href="/site.css"></head><body><h1>Trang chủ dịch vụ</h1><nav>Trang chủ Đăng nhập Đăng ký Tài khoản Liên hệ Hỗ trợ Thanh toán</nav><form><label>Tài khoản<input name="account"></label><label>Mật khẩu<input type="password"></label><button>Đăng nhập</button></form><div class="grid">'+tiles+'</div><script src="/site.js"></script></body></html>';mime='text/html'
            await route.fulfill(status=200,content_type=mime+'; charset=utf-8',body=body)
    class LocalCapture(native_capture):
        def __init__(self,settings,root):
            async def isolated_fixture():pass
            def options(pw):return {'headless':True,'executable_path':str(Path.home()/'.cache/ms-playwright/chromium-1243/chrome-linux64/chrome'),'args':['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-quic']}
            super().__init__(settings,root,launch_options=options,broker_factory=LocalHTTPBroker if origin else LocalBroker,isolation_check=isolated_fixture)
        async def __aenter__(self):
            event('browser_starting');result=await super().__aenter__();event('browser_started',startup_ms=self.startup_timings);return result
        async def __aexit__(self,*args):
            try:await super().__aexit__(*args)
            finally:event('browser_closed')
        async def capture(self,row):
            event('capture',url=row['capture_url'])
            if scenario=='memory-error':raise MemoryError('fixture memory allocation failure with native Chromium open')
            return await super().capture(row)
    processor.NodeRuntime=Runtime;processor.URLProcessor=Processor
    urlscan.HTTPTransport=Transport
    if config.get('native_http'):
        native_checker=checker.HTTPChecker
        class LocalChecker(native_checker):
            def __init__(self,settings):
                def connector(**kwargs):
                    kwargs.pop('socket_factory',None);return aiohttp.TCPConnector(**kwargs)
                super().__init__(settings,connector_factory=connector,resolver=LocalResolver())
            async def check(self,url_id,url):
                event('http',url=url);return await super().check(url_id,url)
        checker.HTTPChecker=LocalChecker
    else:checker.HTTPChecker=Checker
    playwright.PlaywrightCollector=LocalCapture if config.get('real_local_browser') else Capture
    init=orchestrator.Engine.__init__
    def fixture_init(self,path,settings,**kwargs):
        settings=deepcopy(settings)
        settings['collection'].update(min_interval_seconds=.001,backoff_seconds=.001,max_retries=2)
        settings['http'].update(max_concurrency=2,total_timeout=.3)
        settings['browser'].update(concurrent_contexts=1,total_timeout=.6)
        settings.update(http_queue_size=2,capture_queue_size=1,grace_seconds=.12,job_attempts=2)
        if config.get('production_capacities'):
            settings['http'].update(max_concurrency=25)
            settings['browser'].update(concurrent_contexts=4)
            settings.update(http_queue_size=50,capture_queue_size=6)
        if config.get('real_local_browser'):
            settings['browser'].update(total_timeout=40)
        if config.get('native_http'):settings['http'].update(total_timeout=12)
        if config.get('benchmark_http_workers'):settings['http'].update(max_concurrency=config['benchmark_http_workers'],workers=1,concurrency_per_worker=config['benchmark_http_workers'])
        if config.get('benchmark_http_queue'):settings['http_queue_size']=config['benchmark_http_queue']
        if config.get('benchmark_capture_queue'):settings['capture_queue_size']=config['benchmark_capture_queue']
        if config.get('engine_source') and kwargs.get('capture_workers') in (None,settings['browser']['concurrent_contexts']):kwargs.pop('capture_workers',None)
        kwargs['progress_interval']=.05
        init(self,path,settings,**kwargs)
        if config.get('performance_metrics'):
            import atexit
            statistics={};call=self.writer.call
            async def measured(fn,*args,**kwargs):
                name=getattr(fn,'__name__','unknown');start=time.perf_counter()
                try:return await call(fn,*args,**kwargs)
                finally:
                    item=statistics.setdefault(name,{'calls':0,'queued_operation_seconds':0})
                    item['calls']+=1;item['queued_operation_seconds']+=time.perf_counter()-start
            self.writer.call=measured
            original_backpressure=self.backpressure
            async def pressured():
                began=time.perf_counter()
                try:return await original_backpressure()
                finally:
                    metric=statistics.setdefault('__backpressure__',{'calls':0,'guard_seconds':0,'maximum_seconds':0})
                    elapsed=time.perf_counter()-began;metric['calls']+=1;metric['guard_seconds']+=elapsed;metric['maximum_seconds']=max(metric['maximum_seconds'],elapsed)
            self.backpressure=pressured
            atexit.register(lambda:Path(config['performance_metrics']).write_text(json.dumps(statistics)))
    orchestrator.Engine.__init__=fixture_init
    if config.get('hold_after_pages'):
        consume=orchestrator.Engine.consume_page
        async def held_page(self,scans,state):
            await consume(self,scans,state)
            if state.get('cursor')==[config['hold_after_pages']]:
                event('page_held',cursor=state['cursor'])
                while not self.stop.is_set():await asyncio.sleep(.005)
        orchestrator.Engine.consume_page=held_page
    apply=orchestrator.ProgressState.apply
    def observe(self,changes):
        apply(self,changes)
        for change in changes:
            if change[0]=='job' and change[1]=='capture' and change[3]['state']=='COMPLETED':
                event('capture_committed',capture_id=change[3]['capture_id'],url_id=change[3]['id'])
    orchestrator.ProgressState.apply=observe
    # Fixture app subprocesses must never read the project's real saved key.
    from backend.viphish_app.services.tasks import TaskService
    TaskService._saved_urlscan_key=lambda self:''
