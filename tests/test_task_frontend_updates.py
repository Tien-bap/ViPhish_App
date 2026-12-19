"""Execute task UI functions with mocked DOM/SSE; no pipeline or network calls.

Install the optional JS runtime outside the app environment, for example:
python -m pip install --target /tmp/viphish-task-test quickjs
PYTHONPATH=/tmp/viphish-task-test python -m unittest tests.test_task_frontend_updates
"""
import json
from pathlib import Path
import re
import unittest

try:
    import quickjs
except ImportError:
    quickjs = None

SOURCE = (Path(__file__).resolve().parents[1] / 'frontend/public/app/app.js').read_text()


@unittest.skipIf(quickjs is None, 'Optional QuickJS runtime required')
class TaskFrontendTests(unittest.TestCase):
    def setUp(self):
        self.js = quickjs.Context()
        self.js.eval(r'''
          const fmt=n=>String(Number(n)||0),dt=s=>String(s||''),dtCollection=s=>String(s||'Không có dữ liệu'),durationBetween=(a,b)=>a&&b?'0 giây':'Không có dữ liệu',$=s=>null,
                esc=s=>String(s??'—').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])),
                badge=s=>`<span class="badge">${esc(s)}</span>`,statusName=s=>s||'Chưa rõ';
          const collectionHistoryStableTaskStatuses=new Set(['RUNNING','PAUSED','STOPPED','CANCELLED','FAILED','RECOVERABLE','INTERRUPTED','COMPLETED','PARTIAL','ENDED','FINISHED']);
          let page='collection';
          const state={tasks:[],streams:new Map()};
          let renderCalls=0,fetchCalls=0;
          function render(){renderCalls++}
          function fetch(){fetchCalls++;throw Error('Unexpected fetch')}
          const sources=[],cards=[],replacements=[];
          const launch={disabled:true},note={hidden:false},form={value:'43'};
          const CSS={escape:s=>s};
          class FakeCard {
            constructor(html=''){
              this.dataset={taskStatus:html.match(/data-task-status="([^"]*)"/)?.[1],resumeAvailable:html.match(/data-resume-available="([^"]*)"/)?.[1]};
              this.details={open:false,dataset:{}};
              const parts=html.split('<div class="task-stats">');
              this.head={innerHTML:parts[0]};
              this.stats={innerHTML:parts[1]?.split('<details')[0]||''};
              this.log={textContent:html.match(/<pre data-task-log>(.*?)<\/pre>/)?.[1]||''};
              this.diagnostics={textContent:html.match(/<pre data-task-diagnostics>(.*?)<\/pre>/)?.[1]||''};
              const replaceHead=next=>{this.head=next;next.replaceWith=replaceHead};
              this.head.replaceWith=replaceHead;
            }
            get html(){return this.head.innerHTML+this.stats.innerHTML+this.log.textContent}
            querySelector(selector){return selector==='details'||selector==='details[data-task-details]'?this.details:selector==='.task-head'?this.head:selector==='.task-stats'?this.stats:selector==='[data-task-log]'?this.log:selector==='[data-task-diagnostics]'?this.diagnostics:null}
            querySelectorAll(){return []}
            replaceWith(next){cards[cards.indexOf(this)]=next;replacements.push(next)}
            remove(){this.removed=true}
          }
          const document={
            querySelectorAll:selector=>cards.filter(card=>!card.removed),
            querySelector:selector=>selector==='#launch [type=submit]'?launch:
              selector==='.collection-active-note'?note:selector==='#launch'?form:null,
            createElement:()=>({set innerHTML(html){this.content={firstElementChild:new FakeCard(html)}}})
          };
          class EventSource {
            constructor(url){this.url=url;this.listeners={};this.closed=false;this.readyState=1;sources.push(this)}
            addEventListener(type,fn){this.listeners[type]=fn}
            emit(task){this.listeners.task({data:JSON.stringify(task)})}
            close(){this.closed=true;this.readyState=2}
          }
        ''')
        for name in ['resumable', 'isActionableTask', 'collectionStartErrorMessage', 'fmtMaybe', 'taskCollectionStatisticsMarkup', 'taskProgressStats', 'taskCard',
                     'collectionSourceMarkup', 'collectionName', 'resumableCollectionTask', 'collectionHistoryCards', 'historyStat', 'collectionHistoryStatus', 'detailValue', 'detailRows', 'detailSection', 'runDetailsMarkup',
                     'wireTaskButtons', 'wireTaskDetails', 'updateBlacklistCapacityFromTask',
                     'updateTaskSnapshot', 'syncStreams']:
            match = re.search(r'^(?:async )?function ' + name + r'\(.*?(?=^(?:async )?function |\Z)', SOURCE, re.M | re.S)
            self.assertIsNotNone(match, name)
            self.js.eval(match.group())

    def value(self, expression):
        return json.loads(self.js.eval('JSON.stringify(' + expression + ')'))

    def snapshot(self, status='RUNNING'):
        return {'id': 'mock-task', 'kind': 'Mock collection', 'collection_name': 'Collection-43', 'status': status,
                'started_at': '2026-11-22T14:46:54Z', 'log': 'latest committed progress',
                'progress': {'collection': {'request_budget': 5, 'requests_used': 2,
                                           'requests_completed': 2, 'requests_succeeded': 2,
                                           'requests_failed': 0, 'requests_unconfirmed': 0,
                                           'scans': 1000, 'unique_urls': 995, 'duplicate_urls': 5},
                             'stages': {'http': {'accepted': 142, 'completed': 92, 'failed': 0},
                                        'capture': {'accepted': 48, 'completed': 34, 'failed': 0}},
                             'http_statuses': {'LIVE': 48, 'TIMEOUT': 22},
                             'capture_statuses': {'SUCCESS': 10, 'PARTIAL': 23},
                             'storage': {'total': 48, 'completed': 34,
                                         'artifact_counts': {'html': 32, 'dom': 32, 'screenshot': 32}}}}

    def test_card_reads_the_actual_pipeline_progress_schema(self):
        self.js.eval('const task=' + json.dumps(self.snapshot()))
        legacy_markup=self.js.eval('taskCard(task)')
        for label,value in [('URLScan Requests','2 / 5'),('Collection Scans','1000'),
                            ('Live Check','92 / 142'),('Playwright Capture','34 / 48'),
                            ('Lưu trữ','34 / 48')]:
            self.assertIn(f'<span>{label}</span><b>{value}</b>',legacy_markup)
        self.js.eval('task.statistics='+json.dumps({
            'discovery': {'provider':'urlscan','requests':5,'urlscan_requests':5,
                'request_budget':10,'requests_succeeded':4,'requests_failed':1,
                'requests_unknown':0,'total_urls':25,'valid_urls':20,'unique_urls':18,
                'duplicate_urls':2,'rejected_urls':5,'selected_urls':18},
            'live_check': {'checked_urls':18,'live_urls':10,'dead_urls':2,
                'timeout_urls':0,'unknown_urls':6,'accepted_urls':10},
            'capture': {'capture_target':10,'processed':10,'samples':8,
                'sample_errors':2,'partial':1,'failed':1,'timeout':0,
                'unique_sample_urls':8,
                'artifact_counts':{'html':8,'dom':7,'text':6,'screenshot':0},
                'errors_by_status':{'PARTIAL':1,'FAILED':1},
                'errors_by_code':{'PARTIAL':1,'FIXTURE_ERROR':1}},
            'timestamps': {'source_scan_start':'2026-11-22T14:00:00Z',
                'source_scan_end':'2026-11-22T14:10:00Z',
                'capture_start':'2026-11-22T14:11:00Z',
                'capture_end':'2026-11-22T14:20:00Z'}}))
        markup = self.js.eval('taskCard(task)')
        self.assertNotIn('<span>URLScan Requests</span>',markup)
        self.assertNotIn('<span>Collection Scans</span>',markup)
        self.assertNotIn('<span>Live Check</span><b>92 / 142</b>',markup)
        self.assertNotIn('<span>Playwright Capture</span>',markup)
        self.assertNotIn('<span>Lưu trữ</span>',markup)
        self.assertIn('Collection-43',markup)
        self.assertNotIn('Collection Run ID',markup)
        for value in ['class="collection-history-stages"',
                      'Tổng URL phát hiện</dt><dd>25</dd>',
                      'API Requests</dt><dd>5</dd>',
                      'TIMEOUT</dt><dd>0</dd>',
                      'Errors by Code</dt><dd>FIXTURE_ERROR: 1 · PARTIAL: 1</dd>',
                      'Capture End</dt><dd>2026-11-22T14:20:00Z</dd>']:
            self.assertIn(value,markup)

    def test_live_monitoring_marks_urlscan_requests_not_applicable_for_blacklist(self):
        stats={'discovery':{'provider':'blacklist_multi','requests':3,
                            'urlscan_requests':None,'request_budget':None}}
        markup=self.js.eval('taskCollectionStatisticsMarkup('+json.dumps(stats)+')')
        self.assertIn('API Requests</dt><dd>3</dd>',markup)
        self.assertIn('URLScan Requests</dt><dd>N/A</dd>',markup)
        self.assertIn('Request Budget</dt><dd>N/A</dd>',markup)

    def test_live_and_unresolved_recovery_tasks_are_actionable(self):
        self.assertEqual(self.value("['PENDING','STARTING','RUNNING','PAUSED','STOPPING','RECOVERABLE','INTERRUPTED'].map(status=>isActionableTask({status}))"),[True]*7)
        self.assertEqual(self.value("['COMPLETED','STOPPED','CANCELLED','FAILED','ENDED'].map(status=>isActionableTask({status}))"),[False]*5)

    def test_history_summary_and_detail_render_only_database_contract_with_zero_values(self):
        run={'id':49,'name':'Collection-48','collection_type':'VN Collection','status':None,
             'started_at':'2026-11-20T00:00:00Z','finished_at':'2026-11-20T00:05:00Z',
             'sample_count':0,'error_count':0,'unique_normalized_url_count':0,
             'discovered_urls':900,'request_count':70,'captures':12,'related_tasks':[{
                 'id':'task-manager-id','status':'COMPLETED','log':'private task log',
                 'progress':{'collection':{'unique_urls':800}}}]}
        self.js.eval('var runFixture='+json.dumps(run))
        summary=self.js.eval('collectionHistoryCards([runFixture])')
        self.assertIn('Collection-48',summary);self.assertIn('VN Collection',summary)
        self.assertIn('Xem chi tiết',summary);self.assertIn('Xem mẫu',summary)
        for value in ['Số mẫu thành công</span><b>0','Số mẫu lỗi</span><b>0',
                      'URL chuẩn hóa duy nhất</span><b>0']:
            self.assertIn(value,summary)
        for forbidden in ['Chưa lưu trong SQLite','900','70','private task log','800','Screenshot']:
            self.assertNotIn(forbidden,summary)
        detail=self.js.eval('runDetailsMarkup(runFixture)')
        for text in ['Collection-48','VN Collection','Thành công','Discovery','Live Check','Capture',
                     'Artifacts','Errors by Code','URLScan Request Budget','<dd>0</dd>']:
            self.assertIn(text,detail)
        for forbidden in ['task-manager-id','private task log','900','800','Playwright']:
            self.assertNotIn(forbidden,detail)

        self.assertEqual(self.js.eval("historyStat(0)"), '0')
        self.assertEqual(self.js.eval("historyStat(null)"), '—')
        self.assertEqual(self.js.eval("historyStat(null,true)"), 'N/A')
        self.assertEqual(self.js.eval("collectionHistoryStatus({finished_at:'2026-11-20T00:05:00Z'})"), 'Thành công')
        self.assertEqual(self.js.eval("collectionHistoryStatus({finished_at:null})"), '—')
        self.assertEqual(self.js.eval("collectionHistoryStatus({finished_at:null,recovery_available:true})"), 'Tạm dừng')

        error_only={'id':48,'name':'Errors Only','collection_type':'Blacklist','status':None,
                    'started_at':None,'finished_at':'2026-11-20T00:05:00Z','sample_count':0,
                    'error_count':3,'unique_normalized_url_count':0}
        error_markup=self.js.eval('collectionHistoryCards(['+json.dumps(error_only)+'])')
        self.assertIn('Số mẫu thành công</span><b>0',error_markup)
        self.assertIn('Số mẫu lỗi</span><b>3',error_markup)
        self.assertIn('URL chuẩn hóa duy nhất</span><b>0',error_markup)

    def test_history_resume_button_requires_backend_approval_and_matching_task(self):
        run={'id':49,'name':'Collection-49','collection_type':'Blacklist','status':None,
             'started_at':'2026-12-04T00:00:00Z','finished_at':'2026-12-04T00:01:00Z',
             'sample_count':0,'error_count':0,'unique_normalized_url_count':0}
        task={'id':'resumable-task','status':'FAILED','resume_available':True,
              'progress':{'cycle_id':'49'}}
        self.js.eval('var runFixture='+json.dumps(run))
        self.js.eval('state.tasks='+json.dumps([task]))
        markup=self.js.eval('collectionHistoryCards([runFixture],state.tasks)')
        self.assertIn('data-task-action="resume"',markup)
        self.assertIn('data-task-id="resumable-task"',markup)
        self.assertIn('>Tiếp tục</button>',markup)
        task['resume_available']=False
        self.js.eval('state.tasks='+json.dumps([task]))
        self.assertNotIn('data-task-action="resume"',self.js.eval('collectionHistoryCards([runFixture],state.tasks)'))
        task['resume_available']=True;task['progress']['cycle_id']='50'
        self.js.eval('state.tasks='+json.dumps([task]))
        self.assertNotIn('data-task-action="resume"',self.js.eval('collectionHistoryCards([runFixture],state.tasks)'))
        task['progress']['cycle_id']='49';task['status']='COMPLETED'
        self.js.eval('state.tasks='+json.dumps([task]))
        self.assertNotIn('data-task-action="resume"',self.js.eval('collectionHistoryCards([runFixture],state.tasks)'))
        task['status']='RECOVERABLE';task['resume_available']=True
        self.js.eval('state.tasks='+json.dumps([task]))
        self.assertIn('data-task-action="resume"',self.js.eval('collectionHistoryCards([runFixture],state.tasks)'))

    def test_recovery_card_only_offers_backend_approved_actions(self):
        task={'id':'recoverable-task','collection_name':'Collection-12','status':'RECOVERABLE',
              'recovery':True,'resume_available':True,'stop_available':True,
              'worker_state':'STOPPED','checkpointed_at':'2026-12-18T12:00:00Z',
              'resume_warning':'Worker cũ đã dừng.','progress':{}}
        self.js.eval('var recoveryTask='+json.dumps(task))
        markup=self.js.eval('taskCard(recoveryTask)')
        self.assertIn('data-task-action="resume"',markup)
        self.assertIn('data-task-action="stop"',markup)
        self.assertIn('Dừng an toàn',markup)
        self.assertIn('Worker: STOPPED',markup)
        self.assertIn('Checkpoint: 2026-12-18T12:00:00Z',markup)

        task['resume_available']=False
        task['resume_reason']='Checkpoint manifest is incomplete.'
        self.js.eval('recoveryTask='+json.dumps(task))
        markup=self.js.eval('taskCard(recoveryTask)')
        self.assertNotIn('data-task-action="resume"',markup)
        self.assertIn('data-task-action="stop"',markup)
        self.assertIn('Checkpoint manifest is incomplete.',markup)

        task['stop_available']=False
        task['resume_reason']='Worker state cannot be verified safely.'
        self.js.eval('recoveryTask='+json.dumps(task))
        markup=self.js.eval('taskCard(recoveryTask)')
        self.assertNotIn('data-task-action="resume"',markup)
        self.assertNotIn('data-task-action="stop"',markup)
        self.assertIn('Không có thao tác an toàn khả dụng',markup)
        self.assertIn('Worker state cannot be verified safely.',markup)

    def test_collection_start_conflict_includes_http_409_backend_reason(self):
        error={'status':409,'message':'Conflict',
               'body':{'error':'A recoverable or interrupted Collection must be resumed or stopped first'}}
        self.js.eval('var conflict='+json.dumps(error))
        message=self.js.eval('collectionStartErrorMessage(conflict)')
        self.assertIn('HTTP 409',message)
        self.assertIn(error['body']['error'],message)
        self.assertIn('Tác vụ thu thập',message)

    def test_workers_show_active_waiting_backpressure_stopped_and_missing_runtime(self):
        active=self.snapshot('RUNNING')
        active['progress'].update(runtime={'active':{'http':3,'capture':2},
            'limits':{'http':25,'capture':8},'queues':{'http':0,'capture':0}},backpressure=False)
        self.js.eval('var workerTask='+json.dumps(active))
        markup=self.js.eval('taskCard(workerTask)')
        self.assertIn('<span>Workers</span><b>Live Check 3/25 · Playwright 2/8</b>',markup)
        self.assertIn('Live Check: đang hoạt động',markup)
        self.assertIn('Backpressure: Inactive',markup)

        waiting=self.snapshot('RUNNING')
        waiting['progress'].update(runtime={'active':{'http':0,'capture':0},
            'limits':{'http':25,'capture':8},'queues':{'http':12,'capture':0}},backpressure=True)
        self.js.eval('workerTask='+json.dumps(waiting))
        markup=self.js.eval('taskCard(workerTask)')
        self.assertIn('<span>Workers</span><b>Live Check 0/25 · Playwright 0/8</b>',markup)
        self.assertIn('Live Check đang chờ do backpressure',markup)
        self.assertIn('Backpressure: Active',markup)

        limited=self.snapshot('RUNNING')
        limited['progress'].update(runtime={'configured':{'capture':8},
            'active':{'http':0,'capture':0},'limits':{'http':25,'capture':1},
            'queues':{'http':0,'capture':0}},backpressure=False)
        self.js.eval('workerTask='+json.dumps(limited))
        markup=self.js.eval('taskCard(workerTask)')
        self.assertIn('Playwright 0/1 (cấu hình 8)',markup)

        stopped=self.snapshot('STOPPED')
        stopped['progress'].update(runtime={'active':{'http':0,'capture':0},
            'limits':{'http':25,'capture':8},'queues':{'http':12,'capture':0}},backpressure=True)
        self.js.eval('workerTask='+json.dumps(stopped))
        markup=self.js.eval('taskCard(workerTask)')
        self.assertIn('Task STOPPED',markup)
        self.assertIn('snapshot cuối của Task STOPPED',markup)
        self.assertIn('Backpressure (snapshot cuối): Active',markup)

        missing=self.snapshot('RUNNING')
        self.js.eval('workerTask='+json.dumps(missing))
        markup=self.js.eval('taskCard(workerTask)')
        self.assertIn('<span>Workers</span><b>—</b>',markup)
        self.assertIn('Không có dữ liệu runtime worker hợp lệ',markup)

        invalid=self.snapshot('RUNNING')
        invalid['progress'].update(runtime={'active':{'http':'2','capture':-1},
            'limits':{'http':25,'capture':8}},backpressure='true')
        self.js.eval('workerTask='+json.dumps(invalid))
        markup=self.js.eval('taskCard(workerTask)')
        self.assertIn('<span>Workers</span><b>—</b>',markup)
        self.assertIn('Backpressure: Không có dữ liệu',markup)

    def test_reserved_request_is_shown_as_waiting_not_fake_completed(self):
        task = self.snapshot()
        task['progress']['collection'].update(requests_used=1, requests_completed=0,
                                              requests_succeeded=0, requests_unconfirmed=1)
        self.js.eval('const task=' + json.dumps(task))
        markup = self.js.eval('taskCard(task)')
        self.assertIn('<span>URLScan Requests</span><b>1 / 5</b>', markup)
        self.assertIn('Chưa xác nhận 1', markup)

    def test_legacy_task_snapshot_remains_readable(self):
        self.js.eval('const task={id:"old",status:"COMPLETED",progress:{stages:{live:{done:4,total:7}}}}')
        self.assertIn('<span>Live Check</span><b>4 / 7</b>', self.js.eval('taskCard(task)'))

    def test_sse_updates_card_and_terminal_state_without_render_or_fetch(self):
        self.js.eval('state.tasks=[' + json.dumps(self.snapshot()) + '];cards.push(new FakeCard());cards[0].details.open=true;syncStreams()')
        self.assertEqual(self.value('sources.length'), 1)
        self.js.eval('sources[0].emit(' + json.dumps(self.snapshot('STOPPING')) + ')')
        self.assertIn('STOPPING', self.js.eval('cards[0].html'))
        self.assertIn('<span>Collection Scans</span><b>1000</b>', self.js.eval('cards[0].html'))
        self.assertTrue(self.value('cards[0].details.open'))
        self.assertEqual(self.value('cards[0].details.dataset.loaded'), '1')
        self.js.eval('sources[0].emit(' + json.dumps(self.snapshot('CANCELLED')) + ')')
        self.assertEqual(self.value('state.tasks[0].status'), 'CANCELLED')
        self.assertTrue(self.value('cards[0].removed'), 'terminal tasks leave the active task list')
        self.assertTrue(self.value('sources[0].closed'))
        self.assertEqual(self.value('state.streams.size'), 0)
        self.assertFalse(self.value('launch.disabled'))
        self.assertTrue(self.value('note.hidden'))
        self.assertEqual(self.value('document.querySelector("#launch").value'), '43')
        self.assertEqual(self.value('[renderCalls,fetchCalls]'), [0, 0])
        self.assertIn('latest committed progress', self.js.eval('cards[0].html'))
        self.js.eval('sources[0].emit(' + json.dumps(self.snapshot()) + ')')
        self.assertEqual(self.value('state.tasks[0].status'), 'CANCELLED', 'closed stream cannot revive terminal task')

    def test_blacklist_provider_capacity_updates_from_task_snapshot(self):
        task = self.snapshot()
        task['collection_id'] = 52
        task['progress']['collection'] = {
            'source': 'blacklist', 'mode': 'full',
            'providers': [{'provider': 'openphish', 'complete': True,
                           'source_capacity': {'kind': 'snapshot', 'records_total': 314,
                                               'checked_at': '2026-12-12T00:00:00Z'}}],
        }
        self.js.eval('updateBlacklistCapacityFromTask(' + json.dumps(task) + ')')
        cached = self.value('state.blacklistCapacityCache.openphish')
        self.assertEqual(cached['source_capacity']['records_total'], 314)
        self.assertEqual(cached['collection_id'], 52)

    def test_navigation_closes_stream_and_ignores_late_or_wrong_events(self):
        self.js.eval('state.tasks=[' + json.dumps(self.snapshot()) + '];syncStreams();syncStreams()')
        self.assertEqual(self.value('sources.length'), 1)
        other = self.snapshot('CANCELLED')
        other['id'] = 'other-task'
        self.js.eval('sources[0].emit(' + json.dumps(other) + ')')
        self.assertEqual(self.value('state.tasks[0].status'), 'RUNNING')
        self.js.eval('page="review";syncStreams();sources[0].emit(' + json.dumps(self.snapshot('CANCELLED')) + ')')
        self.assertTrue(self.value('sources[0].closed'))
        self.assertEqual(self.value('state.tasks[0].status'), 'RUNNING')
        self.assertEqual(self.value('[renderCalls,fetchCalls]'), [0, 0])

    def test_frontend_script_syntax(self):
        self.js.eval('new Function(' + json.dumps(SOURCE) + ')')

    def test_resume_button_requires_backend_validated_checkpoint(self):
        for status in ['PAUSED','STOPPED','CANCELLED','FAILED','RECOVERABLE','INTERRUPTED']:
            task=self.snapshot(status)
            self.js.eval('var candidate='+json.dumps(task))
            self.assertNotIn('data-task-action="resume"',self.js.eval('taskCard(candidate)'))
            task['resume_available']=True
            self.js.eval('candidate='+json.dumps(task))
            self.assertIn('data-task-action="resume"',self.js.eval('taskCard(candidate)'))
            if status!='PAUSED':self.assertIn('Tiếp tục thu thập',self.js.eval('taskCard(candidate)'))
        self.js.eval('candidate={id:"bad",status:"FAILED",resume_available:false,resume_reason:"Checkpoint missing"}')
        self.assertIn('Checkpoint missing',self.js.eval('taskCard(candidate)'))
        self.js.eval('candidate={id:"ok",status:"COMPLETED",cycle_id:"pipeline-test"}')
        self.assertIn('Xem dữ liệu',self.js.eval('taskCard(candidate)'))

    def test_stopped_runs_offer_end_and_ended_runs_never_offer_resume(self):
        for status in ('STOPPED','FAILED'):
            task={'id':'closable','kind':'Mock','status':status,'resume_available':True,
                  'started_at':'2026-11-22T00:00:00Z','progress':{}}
            self.js.eval('var closable='+json.dumps(task))
            markup=self.js.eval('taskCard(closable)')
            self.assertIn('Tiếp tục thu thập',markup)
            self.assertIn('Kết thúc thu thập',markup)
        self.js.eval('var unresumable={id:"bad",kind:"Mock",status:"FAILED",resume_available:false,started_at:"2026-11-22T00:00:00Z",progress:{}}')
        markup=self.js.eval('taskCard(unresumable)')
        self.assertNotIn('data-task-action="resume"',markup)
        self.assertIn('data-task-action="end"',markup)
        task={'id':'ended','kind':'Mock','status':'ENDED','resume_available':False,
              'started_at':'2026-11-22T00:00:00Z','progress':{}}
        self.js.eval('var ended='+json.dumps(task))
        markup=self.js.eval('taskCard(ended)')
        self.assertIn('Đã kết thúc',markup)
        self.assertNotIn('data-task-action="resume"',markup)
        self.assertNotIn('data-task-action="end"',markup)
        self.assertIn('Bạn có chắc chắn muốn kết thúc Collection Run này? Dữ liệu đã thu thập sẽ được giữ nguyên và Run sẽ không thể tiếp tục thu thập.',SOURCE)

    def test_end_button_requires_confirmation_before_calling_api(self):
        self.js.eval('''
          var apiCalls=0;
          var window={confirmCalls:[],confirm:function(message){this.confirmCalls.push(message);return false}};
          var endButton={dataset:{taskAction:'end',taskId:'stopped-run'},disabled:false,
            addEventListener:function(name,handler){this.handler=handler},closest:function(){return null}};
          var endRoot={querySelectorAll:function(selector){return selector==='[data-task-action]'?[endButton]:[]}};
          wireTaskButtons(endRoot);endButton.handler();
        ''')
        self.assertEqual(self.value('window.confirmCalls.length'),1)
        self.assertIn('Dữ liệu đã thu thập sẽ được giữ nguyên',self.value('window.confirmCalls[0]'))
        self.assertEqual(self.value('apiCalls'),0)
        self.assertFalse(self.value('endButton.disabled'))

    def test_legacy_paused_api_still_offers_resume_but_never_overrides_denial(self):
        task={'id':'legacy','status':'PAUSED','return_code':130,'progress':{'status':'INTERRUPTED','cycle_id':'pipeline-saved'}}
        self.js.eval('var legacy='+json.dumps(task))
        self.assertTrue(self.value('resumable(legacy)'))
        self.assertIn('Tiếp tục thu thập',self.js.eval('taskCard(legacy)'))
        self.js.eval('legacy.resume_available=false')
        self.assertFalse(self.value('resumable(legacy)'))
        self.js.eval('delete legacy.resume_available;legacy.status="PAUSING"')
        self.assertFalse(self.value('resumable(legacy)'))


if __name__ == '__main__':
    unittest.main()
