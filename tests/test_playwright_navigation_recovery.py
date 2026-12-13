"""Bounded B2 navigation retry contracts using only mocked fixture pages."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from PIL import Image

from backend.modules.collection.live_check.checker import UnsafeTarget
from backend.modules.collection.playwright.artifacts import Bundle
from backend.modules.collection.playwright import collector as collector_module
from backend.modules.collection.playwright.collector import PlaywrightCollector
from backend.modules.collection.playwright.main import CONFIG, validate
from backend.modules.collection.playwright.recovery import (
    browser_url_class,
    navigation_retry_block_reason,
)


class FixtureResponse:
    def __init__(self, status, request=None):
        self.status = status
        self.request = request


class FixtureRequest:
    def __init__(self,url,resource_type="document",failure=None):
        from types import SimpleNamespace
        self.url=url;self.resource_type=resource_type;self.failure=failure
        self.method="GET";self.headers={};self.frame=SimpleNamespace(parent_frame=None)
    def is_navigation_request(self):return self.resource_type=="document"


class FixtureRoute:
    def __init__(self,url):self.request=FixtureRequest(url)
    async def fulfill(self,**_kwargs):return None
    async def abort(self,*_args,**_kwargs):return None


class FixtureSession:
    async def send(self, *_args, **_kwargs):
        return None


class FixturePage:
    def __init__(self, broker_factory,context):
        self.broker_factory = broker_factory
        self.context=context
        self.url = "about:blank"
        self.screenshot_calls = 0
        self.closed=False;self.listeners={}
        self.render_ready_at=0.
        self.primary_evaluate_calls=0;self.content_calls=0;self.locator_calls=0
        image = Image.new("RGB", (80, 45), "#336699")
        stream = BytesIO()
        image.save(stream, format="PNG")
        self.png = stream.getvalue()

    def on(self,event,handler):self.listeners.setdefault(event,[]).append(handler)
    def remove_listener(self,event,handler):
        if handler in self.listeners.get(event,[]):self.listeners[event].remove(handler)
    def emit(self,event,*args):
        for handler in list(self.listeners.get(event,[])):handler(*args)

    async def evaluate(self, script, *_args, **_kwargs):
        if script == "navigator.userAgent":
            return "ViPhish-local-fixture"
        if script==collector_module.EXTRACT:
            self.primary_evaluate_calls+=1
            if self.broker_factory.page_options.get('primary_eval_error'):
                if self.broker_factory.page_options.get('context_closed'):self.closed=True
                raise RuntimeError('private-marker')
            delay=self.render_ready_at-time.monotonic()
            if delay>0:await asyncio.sleep(delay)
            return self.broker_factory.page_options.get('primary_result',{
                "html": "<html><body>Local fixture content</body></html>",
                "dom": {"title": "Local fixture", "visible_text": "Local fixture content"},
                "text": "Local fixture content",
                "truncated": False,
                "render_probe":{"visible_text_length":22,"dom_node_count":4,
                    "loader_indicator_count":self.broker_factory.loader_indicator_count,
                    "ready_state":"complete","first_contentful_paint_ms":12.5},
                "timings_ms": {},
            })
        if script==collector_module.EXTRACT_FALLBACK:
            fallback_error=self.broker_factory.page_options.get('fallback_eval_error')
            if fallback_error=='timeout':raise TimeoutError('private-marker')
            if fallback_error:
                raise RuntimeError('private-marker')
            value={"html":"<html><body>Fallback fixture content</body></html>",
                "dom":{"title":"Fallback fixture","visible_text":"Fallback fixture content",
                    "structure":[{"tag":"html","attributes":{},"children":1}],"truncated":False},
                "text":"Fallback fixture content",
                "render_probe":{"visible_text_length":24,"dom_node_count":2,
                    "loader_indicator_count":0,"ready_state":"complete",
                    "first_contentful_paint_ms":10},"timings_ms":{},"extraction_failures":[]}
            failures=self.broker_factory.page_options.get('fallback_failure_stages',[])
            value['extraction_failures']=failures
            if 'html' in failures:value['html']=None
            if 'dom' in failures:value['dom']=None
            if 'text' in failures:value['text']=None
            return value
        return {
            "truncated": False,
            "render_probe":{"visible_text_length":22,"dom_node_count":4,
                "loader_indicator_count":self.broker_factory.loader_indicator_count,
                "ready_state":"complete","first_contentful_paint_ms":12.5},
            "timings_ms": {},
        }

    async def content(self):
        self.content_calls+=1
        error=self.broker_factory.page_options.get('content_error')
        if error=='timeout':raise TimeoutError('private-marker')
        if error:raise RuntimeError('private-marker')
        return self.broker_factory.page_options.get('content',
            '<html><body>Fallback fixture content</body></html>')

    def locator(self,selector):
        self.locator_calls+=1
        if selector!='body':raise AssertionError(selector)
        return FixtureLocator(self.broker_factory.page_options)

    async def goto(self, url, **_kwargs):
        self.url = url
        status = self.broker_factory.current_status or 200
        self.render_ready_at=time.monotonic()+self.broker_factory.render_delay_seconds
        await self.context.trigger_route(url)
        request=FixtureRequest(url)
        self.emit("request",request);self.emit("response",FixtureResponse(status,request))
        self.emit("domcontentloaded");self.emit("load")
        if self.broker_factory.emit_browser_diagnostics:
            failed=FixtureRequest("https://fixture.example/static.js","script","net::ERR_TIMED_OUT")
            self.emit("request",failed);self.emit("requestfailed",failed)
            self.emit("console",type("ConsoleMessage",(),{"type":"error","text":"token=private-marker"})())
            self.emit("pageerror",RuntimeError("private-marker"))
        return FixtureResponse(status,request)

    async def screenshot(self, **_kwargs):
        self.screenshot_calls += 1
        return self.png

    def is_closed(self):return self.closed
    async def close(self):
        self.closed=True;self.broker_factory.cleanup_order.append("page_close")


class FixtureContext:
    def __init__(self, broker_factory):
        self.broker_factory = broker_factory
        self.page = FixturePage(broker_factory,self)
        self.closed = False
        self.listeners={};self.route_handler=None

    async def route(self, _pattern,handler):self.route_handler=handler

    async def route_web_socket(self, *_args, **_kwargs):
        return None

    async def unroute_web_socket(self,*_args,**_kwargs):self.broker_factory.cleanup_order.append("unroute_web_socket")
    async def unroute_all(self,*,behavior):
        if behavior!="ignoreErrors":raise AssertionError(behavior)
        self.broker_factory.cleanup_order.append("unroute_all")
    async def trigger_route(self,url):
        if self.route_handler:await self.route_handler(FixtureRoute(url))

    async def new_page(self):
        return self.page

    def on(self,event,handler):self.listeners.setdefault(event,[]).append(handler)
    def remove_listener(self,event,handler):
        if handler in self.listeners.get(event,[]):self.listeners[event].remove(handler)

    async def new_cdp_session(self, _page):
        return FixtureSession()

    async def close(self):
        self.closed = True
        self.broker_factory.closed_contexts += 1
        self.broker_factory.cleanup_order.append("context_close")


class FixtureLocator:
    def __init__(self,options):self.options=options
    async def inner_text(self,*,timeout):
        if timeout<1:raise TimeoutError('private-marker')
        if self.options.get('text_error')=='timeout':raise TimeoutError('private-marker')
        if self.options.get('text_error'):raise RuntimeError('private-marker')
        return self.options.get('text','Fallback fixture content')


class FixtureBrowser:
    def __init__(self, broker_factory):
        self.broker_factory = broker_factory

    def is_connected(self):
        return True

    async def new_context(self, **_kwargs):
        context = FixtureContext(self.broker_factory)
        self.broker_factory.contexts.append(context)
        return context


class FixtureBroker:
    def __init__(self, factory, plan_item):
        self.factory = factory
        self.plan_item = plan_item
        self.errors = []
        self.last_navigation_url = None
        self.last_navigation_error = None
        self.last_navigation_phase = None
        self.last_navigation_redirect_count=0;self.diagnostics=None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        self.factory.closed_brokers += 1
        self.factory.cleanup_order.append("broker_exit")

    def error(self, message):
        self.errors.append(message)

    def attach_diagnostics(self,diagnostics):self.diagnostics=diagnostics

    async def navigation(self, url, _headers):
        if isinstance(self.plan_item, tuple) and self.plan_item[0] == "error":
            error = self.plan_item[1]
            self.last_navigation_error = type(error).__name__
            if self.last_navigation_error == "ConnectionTimeoutError":
                self.last_navigation_phase = "connect"
            elif self.last_navigation_error == "SocketTimeoutError":
                self.last_navigation_phase = "read"
            else:
                self.last_navigation_phase = "broker_or_policy_other"
            raise error
        self.factory.current_status = int(self.plan_item)
        self.last_navigation_url = url
        return url

    async def route(self, _route):
        if self.diagnostics:
            self.diagnostics.begin_route("document")
            self.diagnostics.record_fulfilled(0)
        return None


class FixtureBrokerFactory:
    def __init__(self, plan):
        self.plan = list(plan)
        self.instances = []
        self.contexts = []
        self.current_status = 200
        self.closed_brokers = 0
        self.closed_contexts = 0
        self.cleanup_order=[];self.emit_browser_diagnostics=False;self.render_delay_seconds=0.;self.loader_indicator_count=0
        self.page_options={}

    def __call__(self, _config):
        index = len(self.instances)
        plan_item = self.plan[min(index, len(self.plan) - 1)]
        broker = FixtureBroker(self, plan_item)
        self.instances.append(broker)
        return broker


class NavigationRecoveryPolicyTests(unittest.TestCase):
    def test_default_configuration_is_b2_and_timeout_layers_fit(self):
        config = json.loads(CONFIG.read_text())
        validate(config)
        self.assertEqual(config["broker_connect_timeout"], 10)
        self.assertEqual(config["broker_read_timeout"], 10)
        self.assertEqual(config["broker_request_total_timeout"], 20)
        self.assertEqual(config["navigation_timeout"], 25)
        self.assertEqual(config["attempt_total_timeout"], 50)
        self.assertEqual(config["total_timeout"], 100)
        self.assertEqual(config["retry"], 0)
        self.assertEqual(config["navigation_retry_limit"], 1)
        self.assertEqual(config["render_wait"], 2.0)

    def test_retry_policy_rejects_response_security_timeout_and_insufficient_deadline(self):
        common = dict(navigation_success=False, final_url_class="about:blank",
                      retries_used=0, retry_limit=1, deadline_remaining=100,
                      attempt_total_timeout=50)
        for error_category in ("ConnectionTimeoutError","SocketTimeoutError","ClientConnectionResetError"):
            with self.subTest(error_category=error_category):
                self.assertIsNone(navigation_retry_block_reason(
                    navigation_status=None,error_category=error_category,**common))
        self.assertEqual(navigation_retry_block_reason(
            navigation_status=403,error_category="ConnectionTimeoutError",**common),"response_received")
        self.assertEqual(navigation_retry_block_reason(
            navigation_status=None,error_category="ValueError",**common),"error_not_retryable")
        self.assertEqual(navigation_retry_block_reason(
            navigation_status=None,error_category="UnsafeTarget",**common),"error_not_retryable")
        self.assertEqual(navigation_retry_block_reason(
            navigation_status=None,error_category="SSLCertVerificationError",**common),"error_not_retryable")
        self.assertEqual(navigation_retry_block_reason(
            navigation_status=None,error_category="TimeoutError",**common),"error_not_retryable")
        self.assertEqual(navigation_retry_block_reason(
            navigation_status=None,error_category="ConnectionTimeoutError",
            **{**common,"final_url_class":"https"}),"browser_not_about_blank")
        self.assertEqual(navigation_retry_block_reason(
            navigation_status=None,error_category="ConnectionTimeoutError",
            **{**common,"deadline_remaining":50}),"insufficient_deadline")
        self.assertEqual(browser_url_class("about:blank"),"about:blank")
        self.assertEqual(browser_url_class("https://fixture.example/"),"https")


class CollectorNavigationRecoveryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.config = json.loads(CONFIG.read_text())
        self.config.update(navigation_timeout=3,capture_timeout=2,attempt_total_timeout=6,
                           total_timeout=15,render_wait=0,min_free_disk_mb=0,concurrent_contexts=1)

    async def asyncTearDown(self):
        self.temp.cleanup()

    async def capture(self, plan, *, retry=1, page_options=None):
        self.config["navigation_retry_limit"] = retry
        factory = FixtureBrokerFactory(plan)
        factory.page_options=page_options or {}
        collector = PlaywrightCollector(
            self.config,
            Path(self.temp.name),
            broker_factory=factory,
            isolation_check=lambda: asyncio.sleep(0),
        )
        collector.browser = FixtureBrowser(factory)
        collector.io_pool = ThreadPoolExecutor(max_workers=1)
        try:
            with patch.object(collector_module,"RETRY_DELAY_SECONDS",0):
                result = await collector.capture({"id": 75,"capture_url":"https://fixture.example/"})
        finally:
            collector.io_pool.shutdown(wait=True)
        return result,factory,collector

    async def test_success_on_first_navigation_attempt(self):
        result,factory,collector = await self.capture([200])
        self.assertTrue(result["navigation_success"])
        self.assertEqual(result["navigation_recovery"]["navigation_attempt_count"],1)
        self.assertEqual(result["navigation_recovery"]["first_attempt_outcome"]["outcome"],"success")
        self.assertFalse(result["navigation_recovery"]["retry_triggered"])
        self.assertEqual(result["capture_status"],"SUCCESS")
        self.assertIn("screenshot.png",result["bundle"].files)
        self.assertEqual(factory.closed_contexts,1)
        self.assertEqual(collector.active,0)
        self.assertFalse(collector.contexts)
        diagnostics=result["capture_diagnostics"]
        self.assertEqual(len(diagnostics["navigation"]["attempts"]),1)
        self.assertEqual(diagnostics["navigation"]["attempts"][0]["http_status"],200)
        self.assertIn("screenshot_near_blank",diagnostics["screenshot"])
        self.assertFalse(diagnostics["screenshot"]["screenshot_missing"])
        self.assertFalse(diagnostics["screenshot"]["screenshot_suspicious_loading"])
        self.assertEqual(diagnostics["route_lifecycle"].get("http_active",0),0)

    async def test_browser_javascript_network_and_cleanup_diagnostics_are_sanitized(self):
        factory=FixtureBrokerFactory([200]);factory.emit_browser_diagnostics=True
        collector=PlaywrightCollector(self.config,Path(self.temp.name),broker_factory=factory,
            isolation_check=lambda:asyncio.sleep(0))
        collector.browser=FixtureBrowser(factory);collector.io_pool=ThreadPoolExecutor(max_workers=1)
        try:result=await collector.capture({"id":76,"capture_url":"https://fixture.example/"})
        finally:collector.io_pool.shutdown(wait=True)
        diagnostics=result["capture_diagnostics"]
        self.assertEqual(diagnostics["javascript"]["pageerror_count"],1)
        self.assertEqual(diagnostics["javascript"]["console_counts"]["error"],1)
        self.assertEqual(diagnostics["javascript"]["script_loading_failures"]["request_timeout"],1)
        self.assertEqual(diagnostics["network"]["broker_route_callback_count"],1)
        self.assertEqual(diagnostics["network"]["response_fulfilled_count"],1)
        self.assertEqual(diagnostics["route_lifecycle"]["http_completed"],1)
        self.assertGreaterEqual(diagnostics["render"]["domcontentloaded_ms"],0)
        self.assertGreaterEqual(diagnostics["render"]["load_ms"],0)
        self.assertLess(diagnostics["cleanup"]["page_close_ms"],1000)
        self.assertEqual(factory.cleanup_order,
            ["page_close","unroute_all","context_close","broker_exit"])
        serialized=json.dumps(diagnostics,ensure_ascii=False)
        self.assertNotIn("private-marker",serialized)
        self.assertNotIn("fixture.example",serialized)

    async def test_render_wait_observes_delayed_local_fixture_content(self):
        self.config["render_wait"]=.025
        factory=FixtureBrokerFactory([200]);factory.render_delay_seconds=.015;factory.loader_indicator_count=1
        collector=PlaywrightCollector(self.config,Path(self.temp.name),broker_factory=factory,
            isolation_check=lambda:asyncio.sleep(0))
        collector.browser=FixtureBrowser(factory);collector.io_pool=ThreadPoolExecutor(max_workers=1)
        try:result=await collector.capture({"id":77,"capture_url":"https://fixture.example/late-render"})
        finally:collector.io_pool.shutdown(wait=True)
        render=result["capture_diagnostics"]["render"]
        self.assertGreaterEqual(render["render_wait_ms"],20)
        self.assertEqual(render["visible_text_length"],22)
        self.assertEqual(render["loader_indicator_count"],1)
        self.assertEqual(render["ready_state"],"complete")
        self.assertTrue(result["capture_diagnostics"]["screenshot"]["screenshot_suspicious_loading"])

    async def test_combined_extraction_failure_recovers_bounded_html_dom_text_and_keeps_png(self):
        result,factory,_collector=await self.capture([200],page_options={'primary_eval_error':True})
        self.assertTrue(result['navigation_success'])
        self.assertEqual(result['capture_status'],'SUCCESS')
        self.assertEqual(set(result['bundle'].files),{'page.html','dom.json','text.txt','screenshot.png'})
        self.assertIn('Fallback fixture content',Path(result['bundle'].files['page.html']).read_text())
        self.assertEqual(Path(result['bundle'].files['text.txt']).read_text(),'Fallback fixture content')
        self.assertIn('Fallback fixture',Path(result['bundle'].files['dom.json']).read_text())
        self.assertGreater(Path(result['bundle'].files['screenshot.png']).stat().st_size,0)
        diagnostics=result['capture_diagnostics']
        self.assertEqual(diagnostics['failure_stages']['artifact_extraction:javascript_evaluation_failed'],1)
        self.assertNotIn('private-marker',json.dumps(diagnostics))
        self.assertEqual(factory.contexts[0].page.content_calls,0)

    async def test_extraction_fallback_keeps_valid_empty_html_and_text(self):
        empty={'html':'','dom':{'title':'','visible_text':''},'text':'','truncated':False,
            'render_probe':{'visible_text_length':0,'dom_node_count':1,'loader_indicator_count':0}}
        result,factory,_collector=await self.capture([200],page_options={'primary_result':empty})
        self.assertEqual(result['capture_status'],'SUCCESS')
        self.assertEqual(Path(result['bundle'].files['page.html']).read_bytes(),b'')
        self.assertEqual(Path(result['bundle'].files['text.txt']).read_bytes(),b'')
        self.assertEqual(factory.contexts[0].page.content_calls,0)
        self.assertEqual(factory.contexts[0].page.locator_calls,0)

    async def test_extraction_fallback_records_dom_text_timeout_and_context_failures(self):
        result,_,_=await self.capture([200],page_options={
            'primary_eval_error':True,'fallback_failure_stages':['dom'],
        })
        self.assertIn('dom_extraction',result['errors'])
        self.assertEqual(result['errors']['dom_extraction'],'dom_extraction_failed')
        self.assertEqual(result['capture_diagnostics']['failure_stages'][
            'artifact_extraction:dom_extraction_failed'],1)
        self.assertIn('text.txt',result['bundle'].files)

        result,_,_=await self.capture([200],page_options={
            'primary_eval_error':True,'fallback_failure_stages':['text'],
        })
        self.assertEqual(result['errors']['text_extraction'],'text_extraction_failed')
        self.assertNotIn('text.txt',result['bundle'].files)

        result,_,_=await self.capture([200],page_options={
            'primary_eval_error':True,'fallback_eval_error':'timeout',
        })
        self.assertEqual(result['errors']['extraction'],'artifact_timeout')
        self.assertNotIn('page.html',result['bundle'].files)
        self.assertIn('screenshot.png',result['bundle'].files)

        result,_,_=await self.capture([200],page_options={
            'primary_eval_error':True,'context_closed':True,
        })
        self.assertEqual(result['errors']['extraction'],'context_closed')
        self.assertIn('screenshot.png',result['bundle'].files)

    async def test_connection_timeout_retries_once_then_recovers(self):
        class ConnectionTimeoutError(Exception):pass
        result,factory,collector = await self.capture([("error",ConnectionTimeoutError()),200])
        recovery=result["navigation_recovery"]
        self.assertTrue(result["navigation_success"])
        self.assertEqual(recovery["navigation_attempt_count"],2)
        self.assertEqual(recovery["first_attempt_outcome"]["error_category"],"ConnectionTimeoutError")
        self.assertTrue(recovery["retry_triggered"])
        self.assertEqual(recovery["retry_reason"],"ConnectionTimeoutError")
        self.assertEqual(recovery["retry_outcome"]["outcome"],"success")
        self.assertEqual(result["capture_status"],"SUCCESS")
        self.assertIn("screenshot.png",result["bundle"].files)
        self.assertEqual(factory.closed_contexts,2)
        self.assertEqual(factory.closed_brokers,2)
        self.assertEqual(collector.active,0)
        self.assertFalse(collector.contexts)
        staged=list((Path(self.temp.name)/"75").glob(".staging_*"))
        self.assertEqual(len(staged),1,"the failed attempt's unpublished artifacts must be discarded")
        self.assertEqual({path.name for path in staged[0].iterdir()},set(result["bundle"].files))

    async def test_read_timeout_and_connection_reset_are_whitelisted(self):
        for error_name in ("SocketTimeoutError","ClientConnectionResetError"):
            with self.subTest(error_name=error_name):
                error_type=type(error_name,(Exception,),{})
                result,factory,_collector=await self.capture([("error",error_type()),200])
                self.assertTrue(result["navigation_success"])
                self.assertEqual(result["navigation_recovery"]["retry_reason"],error_name)
                self.assertEqual(result["navigation_recovery"]["navigation_attempt_count"],2)
                self.assertEqual(len(result["capture_diagnostics"]["navigation"]["attempts"]),2)

    async def test_persistent_timeout_is_capped_and_never_saves_about_blank_png(self):
        class ConnectionTimeoutError(Exception):pass
        result,factory,_collector = await self.capture([("error",ConnectionTimeoutError())])
        recovery=result["navigation_recovery"]
        self.assertEqual(recovery["navigation_attempt_count"],2)
        self.assertTrue(recovery["retry_triggered"])
        self.assertEqual(recovery["retry_outcome"]["error_category"],"ConnectionTimeoutError")
        self.assertEqual(recovery["final_browser_url_class"],"about:blank")
        self.assertTrue(recovery["about_blank_screenshot_suppressed"])
        self.assertNotIn("screenshot.png",result["bundle"].files)
        self.assertEqual(result["capture_status"],"TIMEOUT")
        self.assertEqual(result["bundle"].files,{})
        self.assertEqual(factory.closed_contexts,2)
        self.assertTrue(all(context.page.screenshot_calls==0 for context in factory.contexts))

    async def test_non_whitelisted_errors_http_status_and_disabled_retry_do_not_retry(self):
        class ConnectionTimeoutError(Exception):pass
        class SSLCertVerificationError(Exception):pass
        scenarios=[
            ([ ("error",ValueError("bad target")) ],1),
            ([ ("error",UnsafeTarget("private target")) ],1),
            ([ ("error",SSLCertVerificationError("certificate rejected")) ],1),
            ([ ("error",TimeoutError("navigation deadline")) ],1),
            ([ ("error",type("ClientConnectorDNSError",(Exception,),{})()) ],1),
            ([403],1),
            ([("error",ConnectionTimeoutError())],0),
        ]
        for plan,retry in scenarios:
            with self.subTest(plan=plan,retry=retry):
                result,factory,_collector=await self.capture(plan,retry=retry)
                self.assertEqual(result["navigation_recovery"]["navigation_attempt_count"],1)
                self.assertFalse(result["navigation_recovery"]["retry_triggered"])
                self.assertEqual(len(factory.instances),1)
                self.assertEqual(factory.closed_contexts,1)

    async def test_retry_result_is_one_capture_object_not_duplicate_capture_records(self):
        class ConnectionTimeoutError(Exception):pass
        result,factory,_collector=await self.capture([("error",ConnectionTimeoutError()),200])
        self.assertEqual(len(factory.instances),2)
        self.assertEqual(result["navigation_recovery"]["navigation_attempt_count"],2)
        # CaptureStore receives one final result; attempts remain diagnostic metadata.
        self.assertEqual(result["bundle"].url_id,75)
        self.assertEqual(result["capture_status"],"SUCCESS")


