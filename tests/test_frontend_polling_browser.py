"""Browser smoke test for on-demand task loading and event-driven updates."""
import json
import shutil
import unittest
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # Browser automation is an optional development dependency.
    sync_playwright = None

ROOT = Path(__file__).resolve().parents[1]
BASE_URL = 'http://127.0.0.1:8000'


class FixtureHandler(SimpleHTTPRequestHandler):
    """Serve the app and harmless API defaults without touching production."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT / 'frontend/public/app'), **kwargs)

    def _json(self, status, value):
        body=json.dumps(value).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type','application/json; charset=utf-8')
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path=urlsplit(self.path).path
        if path=='/api/dashboard/summary':
            zero={'eligible':0,'counts':{'QUALITY':0,'NO_QUALITY':0,'unassigned':0,
                                         'VN_RELEVANT':0,'NOT_VN_RELEVANT':0,'UNDETERMINED':0,
                                         'PHISHING':0,'SAFE':0,'GAMBLING':0,'OTHER':0,
                                         'UNLABELED':0,'INCLUDE':0,'EXCLUDE':0,'PENDING':0}}
            return self._json(200,{'statistics_available':True,
                'system':{'urlscan':{'configured':False,'source':None},
                          'database':{'ready':True}},
                'collection':{'total':0,'with_samples':0,'without_samples':0},
                'sample':{'total':0,'unique_normalized_urls':0},
                'sample_error':{'total':0},
                'stages':{key:{'eligible':0,'counts':zero['counts']} for key in 'ABCD'}})
        if path=='/api/tasks':return self._json(200,{'items':[]})
        if path=='/api/data-center/runs':return self._json(200,{'items':[],'total':0,'page':1,'page_size':5})
        if path=='/api/status':return self._json(200,{'urlscan':{'configured':False,'source':'missing'},'database':{'ready':True,'path':'fixture'}})
        if path.startswith('/api/'):return self._json(404,{'error':'fixture endpoint is not configured'})
        return super().do_GET()

    def do_POST(self):
        if urlsplit(self.path).path=='/api/tasks':return self._json(202,{'id':'fixture-task','status':'RUNNING'})
        if urlsplit(self.path).path.startswith('/api/'):return self._json(404,{'error':'fixture endpoint is not configured'})
        return self._json(405,{'error':'method not allowed'})

    def log_message(self, *args):
        pass


class TaskEventsBrowserTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global BASE_URL
        if sync_playwright is None or not shutil.which('chromium'):
            raise unittest.SkipTest('Cần Playwright Python và Chromium để chạy browser smoke test')
        cls.previous_base_url=BASE_URL
        cls.fixture_server=ThreadingHTTPServer(('127.0.0.1',0),FixtureHandler)
        cls.fixture_thread=Thread(target=cls.fixture_server.serve_forever,daemon=True)
        cls.fixture_thread.start()
        BASE_URL=f'http://127.0.0.1:{cls.fixture_server.server_port}'

    @classmethod
    def tearDownClass(cls):
        global BASE_URL
        if hasattr(cls,'fixture_server'):
            cls.fixture_server.shutdown()
            cls.fixture_server.server_close()
            cls.fixture_thread.join(timeout=3)
            BASE_URL=cls.previous_base_url

    def test_task_events_update_progress_without_api_polling_or_form_reset(self):
        api_requests = []
        errors = []
        task = {
            'id': 'mock-task', 'kind': 'Mock', 'status': 'RUNNING',
            'started_at': '2026-11-20T00:00:00Z', 'config_json': '{}', 'log': 'initial log',
            'statistics': {'discovery': {'provider':'urlscan','requests':2,
                'urlscan_requests':2,'request_budget':10,'total_urls':5,'valid_urls':4,
                'unique_urls':3,'duplicate_urls':1,'rejected_urls':1,'selected_urls':3},
                'live_check': {'checked_urls':3,'live_urls':2,'dead_urls':0,
                    'timeout_urls':1,'unknown_urls':0,'accepted_urls':2},
                'capture': {'capture_target':2,'processed':1,'samples':1,
                    'sample_errors':0,'partial':0,'failed':0,'timeout':0,
                    'unique_sample_urls':1,'artifact_counts':{'html':1,'dom':1,'text':1,'screenshot':0},
                    'errors_by_status':{},'errors_by_code':{}},
                'timestamps': {'source_scan_start':None,'source_scan_end':None,
                    'capture_start':None,'capture_end':None}},
            'progress': {'collection': {'request_budget': 10, 'requests_completed': 0},
                         'stages': {'http': {'accepted': 5, 'completed': 0},
                                    'capture': {'accepted': 5, 'completed': 0}},
                         'storage': {'total': 5, 'completed': 0,
                                     'artifact_counts': {}, 'bytes': 0},
                         'cycle_id':'pipeline-mock',
                         'capture_statuses': {}},
        }
        task_snapshots = 0
        history_snapshots = 0
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=shutil.which('chromium'),
                args=['--no-sandbox', '--disable-dev-shm-usage'],
            )
            page = browser.new_page(viewport={'width': 1366, 'height': 768})
            page.on('pageerror', lambda error: errors.append(str(error)))
            page.on('console', lambda message: errors.append(message.text) if message.type == 'error' else None)
            page.on('request', lambda request: api_requests.append(request.url)
                    if '/api/tasks' in request.url else None)

            def tasks(route):
                nonlocal task_snapshots
                task_snapshots += 1
                snapshot = dict(task)
                if task_snapshots > 1:
                    snapshot['status'] = 'COMPLETED'
                route.fulfill(status=200, content_type='application/json',
                              body=json.dumps({'items': [snapshot]}))

            def runs(route):
                nonlocal history_snapshots
                history_snapshots += 1
                items=[] if history_snapshots==1 else [{
                    'id':49,'name':'Collection-49','collection_type':'URLScan','status':None,
                    'started_at':'2026-11-20T00:00:00Z','finished_at':'2026-11-20T00:00:05Z',
                    'sample_count':0,'error_count':0,'unique_normalized_url_count':0,
                }]
                route.fulfill(status=200, content_type='application/json',
                              body=json.dumps({'items': items, 'total': len(items), 'page': 1, 'page_size': 5}))

            page.route('**/api/tasks**', tasks)
            page.route('**/api/data-center/runs**', runs)
            page.add_init_script("""
              window.__mockSources=[];
              const statistics={discovery:{provider:'urlscan',requests:2,urlscan_requests:2,request_budget:10,total_urls:5,valid_urls:4,unique_urls:3,duplicate_urls:1,rejected_urls:1,selected_urls:3},live_check:{checked_urls:3,live_urls:2,dead_urls:0,timeout_urls:1,unknown_urls:0,accepted_urls:2},capture:{capture_target:2,processed:1,samples:1,sample_errors:0,partial:0,failed:0,timeout:0,unique_sample_urls:1,artifact_counts:{html:1,dom:1,text:1,screenshot:0},errors_by_status:{},errors_by_code:{}},timestamps:{source_scan_start:null,source_scan_end:null,capture_start:null,capture_end:null}};
              class MockEventSource extends EventTarget {
                constructor(url){
                  super();this.url=url;this.closed=false;window.__mockSources.push(this);
                  const update=(count,status='RUNNING')=>{
                    const value={id:'mock-task',kind:'Mock',status,started_at:'2026-11-20T00:00:00Z',finished_at:status==='RUNNING'?null:'2026-11-20T00:00:05Z',config_json:'{}',log:`log ${count}`,statistics,progress:{cycle_id:'pipeline-mock',collection:{request_budget:10,requests_completed:count},stages:{http:{accepted:5,completed:count},capture:{accepted:5,completed:count}},storage:{total:5,completed:count,artifact_counts:{},bytes:0},capture_statuses:{}}};
                    this.dispatchEvent(new MessageEvent('task',{data:JSON.stringify(value)}));
                  };
                  setTimeout(()=>update(1),1000);setTimeout(()=>update(2),1500);setTimeout(()=>update(3,'COMPLETED'),2000);
                }
                close(){this.closed=true;}
              }
              window.EventSource=MockEventSource;
            """)
            try:
                page.goto(f'{BASE_URL}/?page=collection', wait_until='domcontentloaded')
                page.wait_for_selector('#launch')
                page.evaluate("window.__launchForm=document.querySelector('#launch')")
                page.locator('[name=request_budget]').fill('43')
                page.locator('.task-card[data-task-id="mock-task"] .task-collection-statistics summary').click()
                task_statistics=page.locator('.task-card[data-task-id="mock-task"] .task-collection-statistics').inner_text()
                self.assertIn('Tổng URL phát hiện\n5',task_statistics)
                self.assertIn('API Requests\n2',task_statistics)
                self.assertIn('Capture Target\n2',task_statistics)
                page.locator('[name=max_urls]').focus()
                page.wait_for_timeout(2300)
                page.locator('[data-collection-run="49"]').wait_for()
                self.assertEqual(page.locator('.task-card[data-task-id="mock-task"]').count(),0)
                self.assertEqual(page.locator('[data-collection-run="49"] .run-summary-grid > div').first.inner_text(),
                                 'Trạng thái Collection\nThành công')
                history_rows=page.locator('[data-collection-run="49"] .run-summary-grid > div').all_inner_texts()
                self.assertEqual(len(history_rows),6)
                self.assertTrue(history_rows[1].startswith('Bắt đầu\n'))
                self.assertTrue(history_rows[2].startswith('Kết thúc\n'))
                self.assertEqual(history_rows[3:],[
                    'Số mẫu thành công\n0','Số mẫu lỗi\n0','URL chuẩn hóa duy nhất\n0'])
                self.assertEqual(history_snapshots,2,'History được làm mới khi task chuyển sang terminal')
                self.assertEqual(len(api_requests), 1, 'Chỉ truy vấn task một lần khi mở trang')
                self.assertEqual(page.locator('#launch').evaluate('(form)=>form===window.__launchForm'), True)
                self.assertEqual(page.locator('[name=request_budget]').input_value(), '43')
                self.assertTrue(page.evaluate("document.activeElement.name==='max_urls'"))
                debug=page.evaluate("({sources:window.__mockSources.map(source=>({url:source.url,closed:source.closed})),streams:[...state.streams.keys()],task:state.tasks[0],toast:document.querySelector('#toast').textContent})")
                debug['console_errors']=errors
                self.assertEqual(debug['sources'],[{'url':'/api/task/mock-task/events','closed':True}],debug)
                self.assertEqual(errors, [])
            finally:
                browser.close()

    def test_single_collection_page_owns_active_task_stream(self):
        requests=[]
        task={'id':'mock-active','kind':'Mock','status':'RUNNING',
              'started_at':'2026-11-20T00:00:00Z','config_json':'{}','log':'',
              'progress':{'collection':{'request_budget':10,'requests_completed':0}}}
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(
                headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'],
            )
            page=browser.new_page()
            page.on('request',lambda request:requests.append(request.url) if '/api/tasks' in request.url else None)
            page.route('**/api/tasks**',lambda route:route.fulfill(
                status=200,content_type='application/json',body=json.dumps({'items':[task]})))
            page.add_init_script("""
              window.__sources=[];
              class MockEventSource {
                constructor(url){this.url=url;this.closed=false;this.listeners={};window.__sources.push(this);}
                addEventListener(name,callback){this.listeners[name]=callback;}
                close(){this.closed=true;}
              }
              window.EventSource=MockEventSource;
            """)
            try:
                page.goto(f'{BASE_URL}/?page=collection',wait_until='domcontentloaded')
                page.wait_for_selector('#launch')
                self.assertEqual(page.evaluate("window.__sources.length===1 && !window.__sources[0].closed"),True)

                self.assertEqual(page.locator('.nav-item[data-page="tasks"]').count(),0)
                page.locator('.top-nav-dropdown > summary').click()
                self.assertTrue(page.locator('.nav-item[data-page="collection"]').is_visible())

                page.locator('.nav-item[data-page="overview"]').click()
                page.wait_for_timeout(200)
                self.assertEqual(page.evaluate("window.__sources.every(source=>source.closed)"),True)

                page.locator('.top-nav-dropdown > summary').click()
                page.locator('.nav-item[data-page="collection"]').click()
                page.wait_for_selector('#launch')
                self.assertEqual(page.evaluate("window.__sources.length===2 && window.__sources[0].closed && !window.__sources[1].closed"),True)

                page.reload(wait_until='domcontentloaded')
                page.wait_for_selector('#launch')
                self.assertEqual(page.evaluate("window.__sources.length===1 && !window.__sources[0].closed"),True)
                self.assertEqual(len(requests),3,'Mỗi lần mở Thu thập hoặc reload chỉ tải snapshot một lần')
            finally:
                browser.close()

    def test_idle_collection_only_fetches_on_open_or_reload(self):
        requests=[]
        errors=[]
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(
                headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'],
            )
            page=browser.new_page()
            page.on('request',lambda request:requests.append(request.url) if '/api/tasks' in request.url else None)
            page.on('pageerror',lambda error:errors.append(str(error)))
            try:
                page.goto(f'{BASE_URL}/?page=collection',wait_until='domcontentloaded')
                page.wait_for_selector('#launch')
                page.evaluate("window.__mutations=0;new MutationObserver(records=>window.__mutations+=records.length).observe(document.querySelector('#content'),{subtree:true,childList:true,attributes:true,characterData:true})")
                page.wait_for_timeout(1200)
                self.assertEqual(len(requests),1,'Không polling khi collection rảnh')
                page.reload(wait_until='domcontentloaded')
                page.locator('#launch').wait_for()
                page.wait_for_timeout(250)
                self.assertEqual(len(requests),2,'Mở lại trang gửi đúng một GET')
                self.assertEqual(errors,[])
            finally:
                browser.close()

    def test_collection_statistics_compact_layout_is_responsive_and_updates_in_place(self):
        stats={'discovery':{'provider':'urlscan','requests':2,'urlscan_requests':2,
                'request_budget':10,'requests_succeeded':2,'requests_failed':0,
                'requests_unknown':0,'total_urls':5,'valid_urls':4,'unique_urls':3,
                'duplicate_urls':1,'rejected_urls':1,'selected_urls':3},
            'live_check':{'checked_urls':3,'live_urls':2,'dead_urls':0,'timeout_urls':1,
                'unknown_urls':0,'accepted_urls':2},
            'capture':{'capture_target':2,'processed':2,'samples':2,'sample_errors':0,
                'partial':0,'failed':0,'timeout':0,'unique_sample_urls':2,
                'artifact_counts':{'html':2,'dom':2,'text':1,'screenshot':0},
                'errors_by_status':{},'errors_by_code':{}},
            'timestamps':{'source_scan_start':'2026-11-20T00:00:00Z',
                'source_scan_end':'2026-11-20T00:01:00Z','capture_start':'2026-11-20T00:02:00Z',
                'capture_end':'2026-11-20T00:03:00Z'}}
        task={'id':'compact-task','kind':'URLScan','collection_name':'Compact monitoring',
              'status':'RUNNING','started_at':'2026-11-20T00:00:00Z',
              'config_json':'{"source":"urlscan"}','statistics':stats,
              'progress':{'cycle_id':'101','collection':{'source':'urlscan'},'statistics':stats}}
        run={'id':101,'collection_id':101,'name':'Compact history','collection_type':'URLScan',
             'status':None,'started_at':'2026-11-20T00:00:00Z','finished_at':'2026-11-20T00:03:00Z',
             'sample_count':2,'error_count':0,'unique_normalized_url_count':2,'statistics':stats}
        errors=[]
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'])
            page=browser.new_page(viewport={'width':1366,'height':900})
            page.on('pageerror',lambda error:errors.append(str(error)))
            page.route('**/api/tasks**',lambda route:route.fulfill(status=200,content_type='application/json',
                body=json.dumps({'items':[task]})))
            page.route('**/api/data-center/runs**',lambda route:route.fulfill(status=200,
                content_type='application/json',body=json.dumps({'items':[run],'total':1,'page':1,'page_size':5})))
            page.route('**/api/data-center/run/**',lambda route:route.fulfill(status=200,
                content_type='application/json',body=json.dumps(run)))
            page.add_init_script("""
              window.__mockSources=[];
              class MockEventSource extends EventTarget {
                constructor(url){super();this.url=url;this.closed=false;window.__mockSources.push(this)}
                close(){this.closed=true}
              }
              window.EventSource=MockEventSource;
            """)
            try:
                page.goto(f'{BASE_URL}/?page=collection',wait_until='domcontentloaded')
                page.locator('.task-collection-statistics .collection-history-stages').wait_for()
                page.locator('#collection-history-list .collection-run-card').wait_for()
                self.assertEqual(page.locator('[data-collection-run-details="101"]').count(),1)
                self.assertEqual(page.locator('[data-open-review-run="101"]').count(),1)

                def columns(selector):
                    return page.locator(selector).evaluate("el=>new Set([...el.children].map(child=>Math.round(child.getBoundingClientRect().left))).size")

                checks=[(1366,3,6),(900,2,3),(390,1,2)]
                for width,stage_columns,summary_columns in checks:
                    page.set_viewport_size({'width':width,'height':900})
                    page.wait_for_timeout(30)
                    self.assertEqual(columns('.collection-run-card .collection-history-stages'),stage_columns)
                    self.assertEqual(columns('.task-collection-statistics .collection-history-stages'),stage_columns)
                    self.assertEqual(columns('.collection-run-card .run-summary-grid'),summary_columns)
                    self.assertLessEqual(page.evaluate('document.documentElement.scrollWidth'),width)

                page.set_viewport_size({'width':1366,'height':900})
                history_groups=page.locator('.collection-run-card .collection-history-stages')
                self.assertEqual(history_groups.evaluate('el=>getComputedStyle(el).alignItems'),'start')
                page.locator('[data-collection-run-details="101"]').click()
                page.locator('#collection-run-dialog [data-run-detail-body]').get_by_text('Tổng URL phát hiện').wait_for()
                self.assertIn('API Requests',page.locator('#collection-run-dialog').inner_text())
                page.locator('[data-run-detail-close]').click()
                self.assertFalse(page.locator('#collection-run-dialog').evaluate('el=>el.open'))

                initial_height=page.locator('.task-card[data-task-id="compact-task"] .task-collection-statistics').evaluate('el=>el.getBoundingClientRect().height')
                updated_stats={**stats,'discovery':{**stats['discovery'],'requests':999,'total_urls':999}}
                update={'id':'compact-task','kind':'URLScan','collection_name':'Compact monitoring',
                        'status':'RUNNING','started_at':'2026-11-20T00:00:00Z',
                        'config_json':'{"source":"urlscan"}','statistics':updated_stats,
                        'progress':{'cycle_id':'101','collection':{'source':'urlscan'},'statistics':updated_stats}}
                page.evaluate("value=>window.__mockSources[0].dispatchEvent(new MessageEvent('task',{data:JSON.stringify(value)}))",update)
                page.locator('.task-card[data-task-id="compact-task"]').get_by_text('999',exact=True).first.wait_for()
                updated_height=page.locator('.task-card[data-task-id="compact-task"] .task-collection-statistics').evaluate('el=>el.getBoundingClientRect().height')
                self.assertAlmostEqual(initial_height,updated_height,delta=1)
                self.assertEqual(errors,[])
            finally:
                browser.close()

    def test_collection_history_uses_page_navigation_without_accumulating_rows(self):
        requested_pages=[]
        def tasks(route):
            route.fulfill(status=200,content_type='application/json',body=json.dumps({'items':[]}))
        def runs(route):
            from urllib.parse import parse_qs, urlparse
            page_number=int(parse_qs(urlparse(route.request.url).query).get('page',['1'])[0])
            requested_pages.append(page_number)
            start=(page_number-1)*5
            rows=[{'run_id':f'pipeline-{index:02d}','pipeline_id':f'pipeline-{index:02d}',
                   'source':'viphish-orchestrator','status':'CYCLE_COMPLETED',
                   'started_at':f'2026-11-{20-index:02d}T00:00:00Z',
                   'finished_at':f'2026-11-{20-index:02d}T00:05:00Z',
                   'scan_records':10,'discovered_urls':8,'new_urls':8,'duplicate_urls':0,
                   'live_checks':8,'captures':5,'request_count':1,
                   'artifact_counts':{'screenshot':4,'html':5,'dom':5,'text':5}}
                  for index in range(start,min(start+5,7))]
            route.fulfill(status=200,content_type='application/json',body=json.dumps(
                {'items':rows,'total':7,'page':page_number,'page_size':5}))

        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'])
            page=browser.new_page();errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
            page.route('**/api/tasks**',tasks);page.route('**/api/data-center/runs**',runs)
            try:
                page.goto(f'{BASE_URL}/?page=collection',wait_until='domcontentloaded')
                page.locator('#launch').wait_for()
                self.assertEqual(page.locator('#collection-history-list .collection-run-card').count(),5)
                self.assertEqual(page.locator('[data-history-count]').inner_text(),
                                 'Hiển thị 1–5 / 7 Collection')
                self.assertTrue(page.locator('[data-history-page="prev"]').is_disabled())
                page.locator('[data-history-page="next"]').click()
                page.locator('#collection-history-list [data-collection-run="pipeline-06"]').wait_for()
                self.assertEqual(page.locator('#collection-history-list .collection-run-card').count(),2)
                self.assertEqual(page.locator('#collection-history-list [data-collection-run="pipeline-05"]').count(),1)
                self.assertEqual(page.locator('#collection-history-list [data-collection-run="pipeline-06"]').count(),1)
                self.assertEqual(page.locator('[data-history-count]').inner_text(),
                                 'Hiển thị 6–7 / 7 Collection')
                self.assertTrue(page.locator('[data-history-page="next"]').is_disabled())
                page.locator('[data-history-page="1"]').click()
                page.locator('#collection-history-list [data-collection-run="pipeline-00"]').wait_for()
                self.assertEqual(page.locator('#collection-history-list .collection-run-card').count(),5)
                self.assertEqual(requested_pages,[1,2,1])
                self.assertEqual(errors,[])
            finally:
                browser.close()

    def test_collection_history_47_items_supports_direct_last_page_and_back_navigation(self):
        requests=[]
        def tasks(route):
            route.fulfill(status=200,content_type='application/json',body=json.dumps({'items':[]}))
        def runs(route):
            from urllib.parse import parse_qs, urlparse
            query=parse_qs(urlparse(route.request.url).query)
            requested=int(query.get('page',['1'])[0]);source=query.get('collection_source',['all'])[0]
            requests.append((requested,source))
            total=6 if source=='blacklist' else 47
            start=(requested-1)*5
            offset_id=100 if source=='blacklist' else 0
            rows=[{'id':index+1+offset_id,'run_id':str(index+1+offset_id),'collection_source':source,
                   'collection_name':f'Collection-{index+1+offset_id}',
                   'collection_type':'Blacklist' if source=='blacklist' else 'URLScan',
                   'status':'COMPLETED','started_at':f'2026-11-{47-index:02d}T00:00:00Z',
                   'captures':0,'capture_cycles':[],'live_check_cycles':[]}
                  for index in range(start,min(start+5,total))]
            route.fulfill(status=200,content_type='application/json',body=json.dumps(
                {'items':rows,'total':total,'total_items':total,'page':requested,
                 'page_size':5,'total_pages':(total+4)//5}))

        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'])
            page=browser.new_page();errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
            page.route('**/api/tasks**',tasks);page.route('**/api/data-center/runs**',runs)
            try:
                page.goto(f'{BASE_URL}/?page=collection',wait_until='domcontentloaded')
                page.locator('#launch').wait_for()
                self.assertEqual(page.locator('#collection-history-list .collection-run-card').count(),5)
                self.assertEqual(page.locator('[data-history-count]').inner_text(),
                                 'Hiển thị 1–5 / 47 Collection')
                self.assertEqual(page.locator('[data-history-page="1"]').get_attribute('aria-current'),'page')
                page.locator('[data-history-page="10"]').click()
                page.locator('#collection-history-list [data-collection-run="47"]').wait_for()
                self.assertEqual(page.locator('#collection-history-list .collection-run-card').count(),2)
                self.assertEqual(page.locator('[data-history-count]').inner_text(),
                                 'Hiển thị 46–47 / 47 Collection')
                page.locator('[data-history-page="prev"]').click()
                page.locator('#collection-history-list [data-collection-run="42"]').wait_for()
                self.assertEqual(page.locator('#collection-history-list .collection-run-card').count(),5)
                page.locator('[data-history-page="next"]').click()
                page.locator('#collection-history-list [data-collection-run="47"]').wait_for()
                page.locator('[data-history-source]').select_option('blacklist')
                page.locator('#collection-history-list [data-collection-run="105"]').wait_for()
                self.assertEqual(page.locator('[data-history-count]').inner_text(),
                                 'Hiển thị 1–5 / 6 Collection')
                self.assertTrue(page.locator('[data-history-page="prev"]').is_disabled())
                self.assertEqual(requests,[(1,'all'),(10,'all'),(9,'all'),(10,'all'),(1,'blacklist')])
                self.assertEqual(errors,[])
            finally:
                browser.close()

    def test_collection_history_ignores_out_of_order_page_responses(self):
        def tasks(route):
            route.fulfill(status=200,content_type='application/json',body=json.dumps({'items':[]}))
        def runs(route):
            from urllib.parse import parse_qs, urlparse
            requested=int(parse_qs(urlparse(route.request.url).query).get('page',['1'])[0])
            start=(requested-1)*5
            rows=[{'run_id':str(index+1),'collection_source':'urlscan','collection_type':'URLScan',
                   'collection_name':f'Collection-{index+1}','status':'COMPLETED',
                   'started_at':'2026-11-20T00:00:00Z','captures':0,
                   'capture_cycles':[],'live_check_cycles':[]}
                  for index in range(start,min(start+5,20))]
            route.fulfill(status=200,content_type='application/json',body=json.dumps(
                {'items':rows,'total':20,'total_items':20,'page':requested,'page_size':5,'total_pages':4}))

        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'])
            page=browser.new_page();errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
            page.add_init_script("""
              const originalFetch=window.fetch.bind(window);
              window.fetch=(input,init)=>{
                const url=new URL(typeof input==='string'?input:input.url,location.href);
                if(url.pathname==='/api/data-center/runs'&&url.searchParams.get('page')==='2')
                  return new Promise(resolve=>setTimeout(()=>originalFetch(input,init).then(resolve),300));
                return originalFetch(input,init);
              };
            """)
            page.route('**/api/tasks**',tasks);page.route('**/api/data-center/runs**',runs)
            try:
                page.goto(f'{BASE_URL}/?page=collection',wait_until='domcontentloaded')
                page.locator('#launch').wait_for()
                page.evaluate("document.querySelector('[data-history-page=\"2\"]').click();document.querySelector('[data-history-page=\"3\"]').click()")
                page.locator('#collection-history-list [data-collection-run="15"]').wait_for()
                page.wait_for_timeout(400)
                self.assertEqual(page.locator('[data-history-count]').inner_text(),
                                 'Hiển thị 11–15 / 20 Collection')
                self.assertEqual(page.locator('#collection-history-list .collection-run-card').count(),5)
                self.assertEqual(page.locator('[data-history-page="3"]').get_attribute('aria-current'),'page')
                self.assertEqual(errors,[])
            finally:
                browser.close()

    def test_collection_history_poll_refresh_keeps_page_and_updates_new_collection(self):
        requests=[]
        new_collection_visible={'value':False}
        def tasks(route):
            route.fulfill(status=200,content_type='application/json',body=json.dumps({'items':[]}))
        def runs(route):
            from urllib.parse import parse_qs, urlparse
            query=parse_qs(urlparse(route.request.url).query)
            requested=int(query.get('page',['1'])[0]);requests.append(requested)
            total=51 if new_collection_visible['value'] else 50
            start=(requested-1)*5
            ids=list(range(total,0,-1))[start:start+5]
            rows=[{'id':collection_id,'run_id':str(collection_id),'collection_source':'urlscan',
                   'collection_type':'URLScan','collection_name':f'Collection-{collection_id}',
                   'status':'COMPLETED','started_at':f'2026-11-{min(collection_id,28):02d}T00:00:00Z',
                   'captures':0,'capture_cycles':[],'live_check_cycles':[]}
                  for collection_id in ids]
            route.fulfill(status=200,content_type='application/json',body=json.dumps(
                {'items':rows,'total':total,'total_items':total,'page':requested,
                 'page_size':5,'total_pages':(total+4)//5}))

        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'])
            page=browser.new_page();errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
            page.route('**/api/tasks**',tasks);page.route('**/api/data-center/runs**',runs)
            try:
                page.goto(f'{BASE_URL}/?page=collection',wait_until='domcontentloaded')
                page.locator('#launch').wait_for()
                page.locator('[data-history-page="2"]').click()
                page.locator('[data-history-count]').get_by_text('Hiển thị 6–10 / 50 Collection').wait_for()
                new_collection_visible['value']=True
                page.evaluate('window.refreshCollectionHistoryInPlace()')
                page.locator('[data-history-count]').get_by_text(
                    'Hiển thị 6–10 / 51 Collection', exact=True
                ).wait_for()
                self.assertEqual(page.locator('[data-history-page="11"]').count(),1)
                self.assertEqual(page.locator('[data-history-page="2"]').get_attribute('aria-current'),'page')
                self.assertEqual(page.locator('#collection-history-list .collection-run-card').count(),5)
                page.locator('[data-history-page="1"]').click()
                page.locator('#collection-history-list [data-collection-run="51"]').wait_for()
                self.assertEqual(requests,[1,2,2,1])
                self.assertEqual(errors,[])
            finally:
                browser.close()

    def test_urlscan_key_form_posts_to_save_endpoint(self):
        submitted=[]
        saved={'value':False}
        sentinel='test-key-1234567890123456'
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(
                headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'],
            )
            page=browser.new_page()

            def save_key(route):
                submitted.append(json.loads(route.request.post_data))
                saved['value']=True
                route.fulfill(status=200,content_type='application/json',
                              body=json.dumps({'urlscan':{'configured':True,'source':'app'}}))

            page.route('**/api/settings/urlscan',save_key)
            try:
                page.goto(f'{BASE_URL}/?page=overview',wait_until='domcontentloaded')
                page.locator('[data-open-urlscan-key]').click()
                page.locator('#urlscan-key-input').fill(sentinel)
                page.locator('#urlscan-key-form button[type=submit]').click()
                page.locator('#dashboard-system-status').get_by_text('URLScan API Key: Đã nạp').wait_for()
                self.assertEqual(submitted,[{'api_key':sentinel}])
                self.assertEqual(page.locator('#urlscan-key-input').input_value(),'')
                self.assertEqual(page.url,f'{BASE_URL}/?page=overview')
            finally:
                browser.close()

    def test_blacklist_provider_selection_submits_recent_multi_provider_payload(self):
        submitted=[]
        errors=[]
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'])
            page=browser.new_page()
            page.on('pageerror',lambda error:errors.append(str(error)))

            def tasks(route):
                if route.request.method=='POST':
                    submitted.append(json.loads(route.request.post_data))
                    return route.fulfill(status=202,content_type='application/json',body=json.dumps(
                        {'id':'fixture-task','status':'RUNNING'}))
                return route.fulfill(status=200,content_type='application/json',body=json.dumps({'items':[]}))

            page.route('**/api/tasks**',tasks)
            try:
                page.goto(f'{BASE_URL}/?page=collection',wait_until='domcontentloaded')
                page.locator('#launch').wait_for()
                page.locator('#collection-source').select_option('blacklist')
                options=page.locator('#blacklist-options')
                self.assertTrue(options.is_visible())
                options.locator('[name=providers][value=openphish]').uncheck()
                options.locator('[name=providers][value=phishunt]').check()
                options.locator('[name=providers][value=tweetfeed]').check()
                options.locator('[name=collection_mode]').select_option('recent')
                options.locator('[name=recent_days]').select_option('3')
                options.locator('[name=max_unique_urls]').fill('10')
                page.locator('#launch [type=submit]').click()
                page.locator('#toast.show').wait_for()
                self.assertEqual(page.locator('#toast').inner_text(),'Đã khởi chạy tác vụ')
                self.assertEqual(submitted,[{'source':'blacklist','capture_workers':4,'providers':['phishunt','tweetfeed'],
                    'collection_mode':'recent','max_unique_urls':10,'recent_days':3}])
                self.assertEqual(errors,[])
            finally:
                browser.close()

    def test_blacklist_full_of_day_submits_all_three_providers_without_url_cap(self):
        submitted=[]
        errors=[]
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'])
            page=browser.new_page()
            page.on('pageerror',lambda error:errors.append(str(error)))

            def tasks(route):
                if route.request.method=='POST':
                    submitted.append(json.loads(route.request.post_data))
                    return route.fulfill(status=202,content_type='application/json',body=json.dumps(
                        {'id':'fixture-task','status':'RUNNING'}))
                return route.fulfill(status=200,content_type='application/json',body=json.dumps({'items':[]}))

            page.route('**/api/tasks**',tasks)
            try:
                page.goto(f'{BASE_URL}/?page=collection',wait_until='domcontentloaded')
                page.locator('#launch').wait_for()
                page.locator('#collection-source').select_option('blacklist')
                options=page.locator('#blacklist-options')
                options.locator('[name=providers][value=phishunt]').check()
                options.locator('[name=providers][value=tweetfeed]').check()
                options.locator('[name=collection_mode]').select_option('full_of_day')
                self.assertTrue(options.locator('[name=max_unique_urls]').is_disabled())
                page.locator('#launch [type=submit]').click()
                page.locator('#toast.show').wait_for()
                self.assertEqual(submitted,[{'source':'blacklist','capture_workers':4,
                    'providers':['openphish','phishunt','tweetfeed'],
                    'collection_mode':'full_of_day'}])
                self.assertEqual(errors,[])
            finally:
                browser.close()

    def test_dashboard_has_seven_research_cards_and_only_manual_refresh(self):
        api_requests=[]
        summary_requests=[]
        errors=[]
        summary={
            "collection":{"total":25,"with_samples":20,"without_samples":5,"status_available":False},
            "sample":{"total":42,"unique_normalized_urls":12},
            "sample_error":{"total":7},
            "stages":{
                "A":{"eligible":42,"counts":{"QUALITY":30,"NO_QUALITY":7,"unassigned":5}},
                "B":{"eligible":30,"counts":{"VN_RELEVANT":24,"NOT_VN_RELEVANT":3,"UNDETERMINED":1,"unassigned":2}},
                "C":{"eligible":24,"counts":{"PHISHING":8,"SAFE":7,"GAMBLING":3,"OTHER":2,"UNLABELED":1,"unassigned":3}},
                "D":{"eligible":15,"counts":{"INCLUDE":5,"EXCLUDE":4,"PENDING":3,"unassigned":3}},
            },
        }
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'])
            page=browser.new_page(viewport={'width':1920,'height':1000})
            page.on('pageerror',lambda error:errors.append(str(error)))
            page.on('console',lambda message:errors.append(message.text) if message.type=='error' else None)
            page.on('request',lambda request:api_requests.append(urlsplit(request.url).path)
                    if '/api/' in request.url else None)
            def dashboard_summary(route):
                summary_requests.append(1)
                route.fulfill(status=200,content_type='application/json',body=json.dumps(summary))
            page.route('**/api/dashboard/summary*',dashboard_summary)
            try:
                page.goto(f'{BASE_URL}/?page=overview',wait_until='domcontentloaded')
                page.get_by_role('heading',name='Tổng quan dữ liệu ViPhish').wait_for()
                self.assertEqual(page.locator('.dashboard-research-section').count(),2)
                self.assertEqual(page.locator('.dashboard-collection-grid .dashboard-stat-card').count(),3)
                self.assertEqual(page.locator('.dashboard-stage-grid .dashboard-stat-card').count(),4)
                self.assertEqual(page.locator('.dashboard-stat-card').count(),7)
                self.assertEqual(page.locator('.dashboard-collection-grid').evaluate(
                    '(node)=>getComputedStyle(node).gridTemplateColumns.split(" ").length'),3)
                self.assertEqual(page.locator('.dashboard-stage-grid').evaluate(
                    '(node)=>getComputedStyle(node).gridTemplateColumns.split(" ").length'),4)
                self.assertIn('Có Sample',page.locator('.dashboard-collection-grid').inner_text())
                self.assertIn('Không có Sample',page.locator('.dashboard-collection-grid').inner_text())
                self.assertIn('UNLABELED',page.locator('.dashboard-stage-grid').inner_text())
                self.assertIn('PENDING',page.locator('.dashboard-stage-grid').inner_text())
                self.assertEqual(page.locator(
                    '[data-memory-viphish], [data-memory-system], [data-project-storage], '
                    '.memory-metrics, .memory-metric, .metrics, .dashboard-chart-panel, '
                    '.dashboard-operational-grid, canvas, svg, progress').count(),0)
                for label in ('RAM ViPhish','RAM hệ thống','ROM ViPhish','URLScan requests',
                              'Live Check','Capture','Tác vụ đang chạy','URL duy nhất (ưu tiên F0)',
                              'Đủ điều kiện Phishing','Đã gán nhãn Phishing'):
                    self.assertEqual(page.get_by_text(label,exact=True).count(),0)
                self.assertEqual(summary_requests,[1])
                with page.expect_response('**/api/dashboard/summary*'):
                    page.get_by_role('button',name='Làm mới').click()
                self.assertEqual(len(summary_requests),2)
                self.assertFalse(any(path in api_requests for path in (
                    '/api/overview','/api/dashboard/samples','/api/dashboard/sample','/api/memory')))
                page.set_viewport_size({'width':375,'height':812})
                self.assertEqual(page.locator('.dashboard-collection-grid').evaluate(
                    '(node)=>getComputedStyle(node).gridTemplateColumns.split(" ").length'),1)
                self.assertEqual(page.locator('.dashboard-stage-grid').evaluate(
                    '(node)=>getComputedStyle(node).gridTemplateColumns.split(" ").length'),1)
                page.wait_for_timeout(4500)
                self.assertEqual(len(summary_requests),2)
                self.assertEqual(errors,[])
            finally:
                browser.close()

    def test_collection_history_refreshes_when_task_is_paused(self):
        history_snapshots=[]
        task={'id':'mock-pause','kind':'Mock','status':'RUNNING','started_at':'2026-11-20T00:00:00Z',
              'config_json':'{}','log':'','progress':{'cycle_id':'pipeline-pause',
                  'collection':{'request_budget':5,'requests_completed':1}}}
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'])
            page=browser.new_page()
            page_errors=[]
            page.on('pageerror',lambda error:page_errors.append(str(error)))
            page.route('**/api/tasks**',lambda route:route.fulfill(status=200,content_type='application/json',
                body=json.dumps({'items':[task]})))

            def runs(route):
                history_snapshots.append(len(history_snapshots)+1)
                run={'id':74,'name':'Collection-74','collection_type':'URLScan','status':None,
                     'started_at':'2026-11-20T00:00:00Z','finished_at':'2026-11-20T00:00:05Z',
                     'sample_count':0,'error_count':0,'unique_normalized_url_count':0}
                route.fulfill(status=200,content_type='application/json',body=json.dumps(
                    {'items':[run],'total':1,'page':1,'page_size':5}))

            page.route('**/api/data-center/runs**',runs)
            page.add_init_script("""
              class MockEventSource {
                constructor(){this.listeners={};this.closed=false;window.mockStream=this;}
                addEventListener(name,callback){this.listeners[name]=callback;}
                close(){this.closed=true;}
                emit(value){this.listeners.task({data:JSON.stringify(value)});}
              }
              window.EventSource=MockEventSource;
            """)
            try:
                page.goto(f'{BASE_URL}/?page=collection',wait_until='domcontentloaded')
                status_badge=page.locator('[data-collection-run="74"] .run-summary-grid > div').first
                status_badge.wait_for()
                self.assertEqual(status_badge.inner_text(),'Trạng thái Collection\nThành công')
                page.evaluate("window.mockStream.emit({id:'mock-pause',kind:'Mock',status:'PAUSED',started_at:'2026-11-20T00:00:00Z',config_json:'{}',log:'',progress:{cycle_id:'pipeline-pause',collection:{request_budget:5,requests_completed:1}}})")
                page.locator('.task-card[data-task-id="mock-pause"] .badge').get_by_text('Đã tạm dừng').wait_for()
                page.get_by_text('Thành công',exact=True).wait_for(timeout=2500)
                self.assertEqual(page.get_by_text('Bị gián đoạn',exact=True).count(),0)
                self.assertEqual(len(history_snapshots),2,'History phải được tải lại sau thay đổi trạng thái task')
                self.assertEqual(page_errors,[])
            finally:
                browser.close()

    def test_task_controls_pause_resume_and_permanent_stop(self):
        task={
            'id':'mock-control','kind':'Mock','resume_available':True,'status':'RUNNING','started_at':'2026-11-20T00:00:00Z',
            'config_json':'{}','log':'','progress':{'cycle_id':'pipeline-mock','status':'RUNNING',
                'collection':{'request_budget':5,'requests_completed':1},
                'stages':{'http':{'accepted':2,'completed':1},'capture':{'accepted':2,'completed':0}},
                'storage':{'total':2,'completed':0,'artifact_counts':{},'bytes':0},'capture_statuses':{}},
        }
        submitted=[]
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'])
            page=browser.new_page()
            errors=[]
            page.on('pageerror',lambda error:errors.append(str(error)))
            page.on('dialog',lambda dialog:dialog.accept())

            def tasks(route):
                route.fulfill(status=200,content_type='application/json',body=json.dumps({'items':[task]}))

            def run_summary():
                return {'run_id':'pipeline-mock','pipeline_id':'pipeline-mock','source':'urlscan.io',
                        'collection_source':'urlscan','status':'CYCLE_INTERRUPTED','started_at':'2026-11-20T00:00:00Z',
                        'finished_at':'2026-11-20T00:00:05Z','request_count':1,'request_budget':5,
                        'discovered_urls':2,'captures':0,'artifact_counts':{}}

            def runs(route):
                items=[run_summary()] if task['status']=='STOPPED' else []
                route.fulfill(status=200,content_type='application/json',body=json.dumps(
                    {'items':items,'total':len(items),'page':1,'page_size':5}))

            def details(route):
                route.fulfill(status=200,content_type='application/json',body=json.dumps(
                    {**run_summary(),'related_tasks':[dict(task)]}))

            def action(route):
                name=route.request.url.rsplit('/',1)[-1]
                submitted.append(name)
                status={'pause':'PAUSED','resume':'RUNNING','stop':'STOPPED'}[name]
                task['status']=status
                task['progress']['status']='INTERRUPTED' if status in ('PAUSED','STOPPED') else 'RUNNING'
                route.fulfill(status=202,content_type='application/json',body=json.dumps({'id':task['id'],'status':status,'resume_available':True}))

            page.route('**/api/tasks**',tasks)
            page.route('**/api/data-center/runs**',runs)
            page.route('**/api/data-center/run/pipeline-mock',details)
            page.route('**/api/task/mock-control/*',action)
            page.add_init_script("""
              class MockEventSource {
                constructor(){this.listeners={};this.closed=false;}
                addEventListener(name,callback){this.listeners[name]=callback;}
                close(){this.closed=true;}
              }
              window.EventSource=MockEventSource;
            """)
            try:
                page.goto(f'{BASE_URL}/?page=collection',wait_until='domcontentloaded')
                page.locator('[data-task-action="pause"]').wait_for()
                page.locator('[data-task-action="stop"]').wait_for()
                page.locator('[data-task-action="pause"]').click()
                page.locator('[data-task-action="resume"]').wait_for()
                self.assertEqual(page.locator('.task-card[data-task-id="mock-control"] .badge').inner_text(),'Đã tạm dừng')
                page.locator('[data-task-action="resume"]').click()
                page.locator('[data-task-action="pause"]').wait_for()
                self.assertEqual(page.locator('.task-card[data-task-id="mock-control"] .badge').inner_text(),'Đang chạy')
                page.locator('[data-task-action="stop"]').click()
                page.locator('.task-card[data-task-id="mock-control"]').wait_for(state='detached')
                history=page.locator('[data-collection-run="pipeline-mock"]')
                history.wait_for()
                history.locator('[data-task-action="resume"]').click()
                page.locator('.task-card[data-task-id="mock-control"] .badge').get_by_text('Đang chạy').wait_for()
                self.assertEqual(submitted,['pause','resume','stop','resume'])
                self.assertEqual(errors,[])
            finally:
                browser.close()

    def test_legacy_interrupted_task_offers_resume(self):
        task={'id':'old-interrupted','kind':'Mock','resume_available':True,'status':'STOPPED','started_at':'2026-11-20T00:00:00Z',
              'config_json':'{}','log':'','progress':{'cycle_id':'pipeline-old','status':'INTERRUPTED',
                  'collection':{'request_budget':5,'requests_completed':1},'stages':{},'storage':{},'capture_statuses':{}}}
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'])
            page=browser.new_page()
            page.route('**/api/tasks**',lambda route:route.fulfill(status=200,content_type='application/json',
                body=json.dumps({'items':[task]})))
            run={'run_id':'pipeline-old','pipeline_id':'pipeline-old','source':'urlscan.io',
                 'collection_source':'urlscan','status':'CYCLE_INTERRUPTED','started_at':'2026-11-20T00:00:00Z',
                 'finished_at':'2026-11-20T00:00:05Z','request_count':1,'request_budget':5,
                 'discovered_urls':1,'captures':0,'artifact_counts':{}}
            page.route('**/api/data-center/runs**',lambda route:route.fulfill(status=200,content_type='application/json',
                body=json.dumps({'items':[run],'total':1,'page':1,'page_size':5})))
            page.route('**/api/data-center/run/pipeline-old',lambda route:route.fulfill(status=200,content_type='application/json',
                body=json.dumps({**run,'related_tasks':[task]})))
            page.route('**/api/task/old-interrupted/resume',lambda route:route.fulfill(status=202,content_type='application/json',
                body=json.dumps({'id':'old-interrupted','status':'RUNNING','resume_available':True})))
            page.add_init_script("window.EventSource=class{addEventListener(){} close(){}}")
            try:
                page.goto(f'{BASE_URL}/?page=collection',wait_until='domcontentloaded')
                history=page.locator('[data-collection-run="pipeline-old"]')
                history.locator('[data-task-action="resume"]').click()
                page.locator('.task-card[data-task-id="old-interrupted"] .badge').get_by_text('Đang chạy').wait_for()
            finally:
                browser.close()

    def test_collection_history_offers_backend_approved_resume_and_updates_active_tasks(self):
        tasks=[
            {'id':'failed-resumable','kind':'Blacklist','status':'FAILED','resume_available':True,
             'started_at':'2026-12-04T00:00:00Z','config_json':'{}','log':'previous failure',
             'progress':{'cycle_id':'pipeline-resumable','status':'FAILED','collection':{},'stages':{}}},
            {'id':'failed-invalid','kind':'Blacklist','status':'FAILED','resume_available':False,
             'started_at':'2026-12-04T00:00:00Z','config_json':'{}','log':'bad checkpoint',
             'progress':{'cycle_id':'pipeline-invalid','status':'FAILED','collection':{},'stages':{}}},
            {'id':'completed-task','kind':'Blacklist','status':'COMPLETED','resume_available':True,
             'started_at':'2026-12-04T00:00:00Z','config_json':'{}','log':'done',
             'progress':{'cycle_id':'pipeline-completed','status':'COMPLETED','collection':{},'stages':{}}},
        ]
        runs=[
            {'run_id':'pipeline-resumable','pipeline_id':'pipeline-resumable','source':'viphish-orchestrator',
             'collection_source':'blacklist','collection_source_label':'BLACKLIST · Multi-Provider',
             'status':'CYCLE_INTERRUPTED','started_at':'2026-12-04T00:00:00Z','finished_at':None,
             'request_count':2,'discovered_urls':0,'captures':0,'artifact_counts':{}},
            {'run_id':'pipeline-invalid','pipeline_id':'pipeline-invalid','source':'viphish-orchestrator',
             'collection_source':'blacklist','collection_source_label':'BLACKLIST · Multi-Provider',
             'status':'CYCLE_INTERRUPTED','started_at':'2026-12-04T00:00:00Z','finished_at':None,
             'request_count':0,'discovered_urls':0,'captures':0,'artifact_counts':{}},
            {'run_id':'pipeline-completed','pipeline_id':'pipeline-completed','source':'viphish-orchestrator',
             'collection_source':'blacklist','collection_source_label':'BLACKLIST · Multi-Provider',
             'status':'CYCLE_COMPLETED','started_at':'2026-12-04T00:00:00Z','finished_at':'2026-12-04T01:00:00Z',
             'request_count':2,'discovered_urls':2,'captures':2,'artifact_counts':{}},
        ]
        submitted=[];errors=[]
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(headless=True,executable_path=shutil.which('chromium'),
                args=['--no-sandbox','--disable-dev-shm-usage'])
            page=browser.new_page()
            page.on('pageerror',lambda error:errors.append(str(error)))
            page.route('**/api/tasks**',lambda route:route.fulfill(status=200,content_type='application/json',
                body=json.dumps({'items':tasks})))
            page.route('**/api/data-center/runs**',lambda route:route.fulfill(status=200,content_type='application/json',
                body=json.dumps({'items':runs,'total':len(runs),'page':1,'page_size':25})))
            def resume(route):
                submitted.append(route.request.url.rsplit('/',1)[-1])
                route.fulfill(status=202,content_type='application/json',
                    body=json.dumps({'id':'failed-resumable','status':'RUNNING'}))
            page.route('**/api/task/failed-resumable/resume',resume)
            page.add_init_script("window.EventSource=class{addEventListener(){} close(){}}")
            try:
                page.goto(f'{BASE_URL}/?page=collection',wait_until='domcontentloaded')
                eligible=page.locator('[data-collection-run="pipeline-resumable"]')
                eligible.locator('[data-task-action="resume"]').get_by_text('Tiếp tục').wait_for()
                self.assertEqual(page.locator('[data-collection-run] [data-task-action="resume"]').count(),1)
                self.assertEqual(page.locator('[data-collection-run="pipeline-invalid"] [data-task-action="resume"]').count(),0)
                self.assertEqual(page.locator('[data-collection-run="pipeline-completed"] [data-task-action="resume"]').count(),0)
                eligible.locator('[data-task-action="resume"]').click()
                page.locator('#active-task-list .task-card[data-task-id="failed-resumable"]').wait_for()
                self.assertEqual(submitted,['resume'])
                page.locator('[data-collection-run="pipeline-resumable"] [data-task-action="resume"]').wait_for(
                    state='detached'
                )
                self.assertEqual(page.locator('[data-collection-run="pipeline-resumable"] [data-task-action="resume"]').count(),0)
                self.assertEqual(errors,[])
            finally:
                browser.close()


if __name__ == '__main__':
    unittest.main()
