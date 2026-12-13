"""Local-only coverage for bounded Playwright capture diagnostics and Broker accounting."""
import asyncio
import builtins
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
from pathlib import Path
import socket
import threading
import time
import unittest
import zlib
from unittest.mock import patch

import aiohttp
from aiohttp.abc import AbstractResolver
from PIL import Image, ImageDraw

from backend.modules.collection.playwright import network
from backend.modules.collection.playwright.diagnostics import (
    BROKER_REASONS, EXTRACTION_FAILURE_REASONS, BrokerFailure, CaptureDiagnostics,
    RouteTaskTracker, classify_exception,
)
from backend.modules.collection.playwright.main import CONFIG, validate
from backend.modules.collection.playwright.quality import evidence_quality, screenshot_diagnostics
from backend.modules.collection.playwright.store import bounded_capture_metadata


def png_bytes(image):
    output=BytesIO();image.save(output,format='PNG');return output.getvalue()


class LocalBrokerFixture(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        owner=self
        class Handler(BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*_args):pass
            def do_GET(self):
                path=self.path.split('?',1)[0]
                status=200;headers={};body=b'local fixture'
                if path.startswith('/concurrent/'):body=(path.encode()+b'X'*1024)[:1024]
                elif path=='/large':body=b'L'*1024
                elif path=='/gzip':
                    body=zlib.compress(b'gzip fixture'*100,wbits=16+zlib.MAX_WBITS);headers['Content-Encoding']='gzip'
                elif path=='/deflate':
                    body=zlib.compress(b'deflate fixture'*100);headers['Content-Encoding']='deflate'
                elif path=='/unsupported':body=b'opaque';headers['Content-Encoding']='br'
                elif path=='/malformed':body=b'not-a-gzip-stream';headers['Content-Encoding']='gzip'
                elif path=='/bomb':
                    body=zlib.compress(b'B'*8192,wbits=16+zlib.MAX_WBITS);headers['Content-Encoding']='gzip'
                elif path=='/forbidden':status=403;body=b'local forbidden fixture'
                elif path=='/redirect':status=302;headers['Location']=f'http://fixture.example:{owner.server.server_port}/final'
                elif path=='/final':body=b'final local response'
                elif path=='/delayed':body=b'ok';headers['delay_body']='1'
                self.send_response(status)
                for name,value in headers.items():
                    if name!='delay_body':self.send_header(name,value)
                self.send_header('Content-Length',str(len(body)));self.end_headers()
                if headers.get('delay_body'):
                    time.sleep(.25)
                try:self.wfile.write(body);self.wfile.flush()
                except (BrokenPipeError,ConnectionResetError):pass
        self.server=ThreadingHTTPServer(('127.0.0.1',0),Handler);self.server.daemon_threads=True
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()

        class LocalResolver(AbstractResolver):
            async def resolve(_self,host,port=0,family=socket.AF_INET):
                if host!='fixture.example':raise AssertionError('External DNS is forbidden in this test')
                return [dict(hostname=host,host='127.0.0.1',port=port,family=socket.AF_INET,
                             proto=socket.IPPROTO_TCP,flags=socket.AI_NUMERICHOST)]
            async def close(_self):pass
        self.connector_patch=patch.object(network,'SecureConnector',aiohttp.TCPConnector)
        self.resolver_patch=patch.object(network,'PublicResolver',LocalResolver)
        self.connector_patch.start();self.resolver_patch.start()
        self.config=json.loads(CONFIG.read_text())
        self.config.update(broker_connect_timeout=1,broker_read_timeout=1,broker_request_total_timeout=2,
                           max_resource_bytes=2*1024*1024,max_page_network_bytes=10*1024*1024,max_requests=100)
        self.base=f'http://fixture.example:{self.server.server_port}'

    async def asyncTearDown(self):
        self.resolver_patch.stop();self.connector_patch.stop()
        await asyncio.to_thread(self.server.shutdown);self.server.server_close();self.thread.join(3)

    async def test_compression_status_and_concurrent_byte_accounting(self):
        async with network.Broker(self.config) as broker:
            for path,expected in (('/gzip',b'gzip fixture'*100),('/deflate',b'deflate fixture'*100)):
                status,_headers,body=await broker.fetch(self.base+path,'GET',{})
                self.assertEqual(status,200);self.assertEqual(body,expected)
            status,_headers,body=await broker.fetch(self.base+'/forbidden','GET',{})
            self.assertEqual(status,403);self.assertEqual(body,b'local forbidden fixture')
        async with network.Broker(self.config) as broker:
            paths=[f'/concurrent/{index}' for index in range(8)]
            responses=await asyncio.gather(*(broker.fetch(self.base+path,'GET',{}) for path in paths))
            expected=sum(len(response[2]) for response in responses)
            self.assertEqual(broker.bytes,expected)
            self.assertEqual(broker.diagnostics.snapshot()['network']['bytes']['encoded_bytes_received'],expected)
            self.assertEqual(broker.diagnostics.snapshot()['network']['upstream_http_request_count'],8)
            self.assertEqual(broker.diagnostics.snapshot()['network']['upstream_http_request_completed'],8)
            events=broker.diagnostics.snapshot()['network']['resource_events']
            self.assertEqual(sorted(event['request_sequence'] for event in events),list(range(1,9)))
            self.assertTrue(all(event['resource_type']=='other' for event in events))

        concurrent_cap=dict(self.config,max_page_network_bytes=4096)
        async with network.Broker(concurrent_cap) as broker:
            async def request(path):
                try:return await broker.fetch(self.base+path,'GET',{})
                except BrokerFailure as exc:return exc
            outcomes=await asyncio.gather(*(request(f'/concurrent/cap-{index}') for index in range(8)))
            self.assertEqual(sum(not isinstance(value,BrokerFailure) for value in outcomes),4)
            self.assertLessEqual(broker.bytes,concurrent_cap['max_page_network_bytes'])
            self.assertEqual(broker.bytes,broker.diagnostics.snapshot()['network']['bytes']['encoded_bytes_received'])
            self.assertEqual(broker.diagnostics.snapshot()['network']['upstream_rejection_reasons']['page_encoded_cap'],4)

    async def test_120_concurrent_route_tasks_honor_request_cap_and_drain_cleanly(self):
        async with network.Broker(self.config) as broker:
            tracker=RouteTaskTracker(broker.diagnostics)
            tasks=[asyncio.create_task(tracker.run('http',broker.fetch(
                self.base+f'/concurrent/burst-{index}','GET',{}))) for index in range(120)]
            outcomes=await asyncio.gather(*tasks,return_exceptions=True)
            successes=[item for item in outcomes if not isinstance(item,BaseException)]
            rejected=[item for item in outcomes if isinstance(item,BrokerFailure)]
            self.assertEqual(len(successes),100)
            self.assertEqual(len(rejected),20)
            self.assertTrue(all(item.reason=='request_cap' for item in rejected))
            before=broker.diagnostics.snapshot()
            self.assertEqual(before['network']['upstream_http_request_count'],100)
            self.assertEqual(before['network']['upstream_rejection_reasons']['request_cap'],20)
            self.assertEqual(before['route_lifecycle']['http_started'],120)
            self.assertEqual(before['route_lifecycle']['http_active'],0)

            class Context:
                async def unroute_all(self,*,behavior):
                    if behavior!='ignoreErrors':raise AssertionError(behavior)
            drained=await tracker.drain(Context(),timeout=.1,cancel_timeout=.1)
            self.assertEqual(drained['still_pending'],0)
            after=broker.diagnostics.snapshot()
            self.assertEqual(after['route_lifecycle']['http_active'],0)

    async def test_navigation_telemetry_counts_document_redirects_without_storing_urls(self):
        async with network.Broker(self.config) as broker:
            final=await broker.navigation(self.base+'/redirect',{'User-Agent':'Local fixture'})
            self.assertEqual(final,self.base+'/final')
            self.assertEqual(broker.last_navigation_redirect_count,1)
            snapshot=broker.diagnostics.snapshot()['network']
            self.assertEqual(snapshot['redirect_count'],1)
            self.assertEqual([event['resource_type'] for event in snapshot['resource_events']],['document','document'])
            self.assertEqual([event['http_status_class'] for event in snapshot['resource_events']],['3xx','2xx'])
            self.assertNotIn('fixture.example',json.dumps(snapshot))

    async def test_resource_page_request_and_decoded_page_caps_have_taxonomy(self):
        resource=dict(self.config,max_resource_bytes=512)
        async with network.Broker(resource) as broker:
            with self.assertRaises(BrokerFailure) as caught:await broker.fetch(self.base+'/large','GET',{})
            self.assertEqual(caught.exception.reason,'resource_encoded_cap')
            self.assertEqual(broker.bytes,0)

        decoded_resource=dict(self.config,max_resource_bytes=1024)
        async with network.Broker(decoded_resource) as broker:
            with self.assertRaises(BrokerFailure) as caught:await broker.fetch(self.base+'/bomb','GET',{})
            self.assertEqual(caught.exception.reason,'resource_decoded_cap')

        page=dict(self.config,max_page_network_bytes=1500)
        async with network.Broker(page) as broker:
            await broker.fetch(self.base+'/large','GET',{})
            with self.assertRaises(BrokerFailure) as caught:await broker.fetch(self.base+'/large','GET',{})
            self.assertEqual(caught.exception.reason,'page_encoded_cap')
            self.assertLessEqual(broker.bytes,page['max_page_network_bytes'])

        requests=dict(self.config,max_requests=1)
        async with network.Broker(requests) as broker:
            await broker.fetch(self.base+'/','GET',{})
            with self.assertRaises(BrokerFailure) as caught:await broker.fetch(self.base+'/','GET',{})
            self.assertEqual(caught.exception.reason,'request_cap')
            snap=broker.diagnostics.snapshot()['network']
            self.assertEqual(snap['upstream_http_request_count'],1)
            self.assertEqual(snap['upstream_rejection_reasons']['request_cap'],1)
            with self.assertRaises(BrokerFailure) as method:await broker.fetch(self.base+'/','POST',{})
            self.assertEqual(method.exception.reason,'method_blocked')

        decoded=dict(self.config,max_page_network_bytes=1024)
        async with network.Broker(decoded) as broker:
            with self.assertRaises(BrokerFailure) as caught:await broker.fetch(self.base+'/bomb','GET',{})
            self.assertEqual(caught.exception.reason,'page_decoded_cap')
            self.assertLessEqual(broker.decoded_bytes,decoded['max_page_network_bytes'])

    async def test_encoding_failures_and_read_timeout_are_distinct(self):
        async with network.Broker(self.config) as broker:
            with self.assertRaises(BrokerFailure) as unsupported:
                await broker.fetch(self.base+'/unsupported','GET',{})
            with self.assertRaises(BrokerFailure) as malformed:
                await broker.fetch(self.base+'/malformed','GET',{})
            events=broker.diagnostics.snapshot()['network']['resource_events']
            self.assertEqual(events[0]['content_encoding'],'br')
            self.assertEqual(events[0]['http_status_class'],'2xx')
            self.assertIsInstance(events[0]['request_sequence'],int)
            self.assertEqual(events[0]['rejection_reason'],'unsupported_encoding')
            self.assertEqual(events[1]['rejection_reason'],'invalid_compression')
        self.assertEqual(unsupported.exception.reason,'unsupported_encoding')
        self.assertEqual(malformed.exception.reason,'invalid_compression')

        timeout_config=dict(self.config,broker_read_timeout=.04,broker_request_total_timeout=.5)
        async with network.Broker(timeout_config) as broker:
            with self.assertRaises(BrokerFailure) as caught:
                await broker.fetch(self.base+'/delayed','GET',{})
            self.assertEqual(caught.exception.reason,'read_timeout')
            self.assertNotIn('fixture.example',str(caught.exception))

        async with network.Broker(self.config) as broker:
            task=asyncio.create_task(broker.fetch(self.base+'/delayed','GET',{}))
            await asyncio.sleep(.02);task.cancel()
            with self.assertRaises(asyncio.CancelledError):await task
            self.assertEqual(broker.diagnostics.snapshot()['network']['upstream_rejection_reasons']['request_cancelled'],1)


class DiagnosticsUnitTests(unittest.IsolatedAsyncioTestCase):
    def test_config_keeps_b2_p2_limits_and_uses_two_second_render_wait(self):
        config=json.loads(CONFIG.read_text());validate(config)
        self.assertEqual(config['render_wait'],2.0)
        for key,value in {'navigation_timeout':25,'capture_timeout':15,'attempt_total_timeout':50,'total_timeout':100,
                          'broker_connect_timeout':10,'broker_read_timeout':10,'broker_request_total_timeout':20,
                          'navigation_retry_limit':1,'concurrent_contexts':8,'max_resource_bytes':2*1024*1024,
                          'max_page_network_bytes':10*1024*1024,'max_requests':100,
                          'viewport_width':1280,'viewport_height':720}.items():
            self.assertEqual(config[key],value,key)

    def test_exception_taxonomy_and_diagnostics_do_not_contain_sensitive_values(self):
        cases=[(type('ClientConnectorDNSError',(Exception,),{})(),'dns_policy'),
               (type('ConnectionTimeoutError',(Exception,),{})(),'connect_timeout'),
               (type('SocketTimeoutError',(Exception,),{})(),'read_timeout'),
               (ConnectionResetError(),'connection_reset'),(ssl_error_fixture(),'tls_error')]
        for error,reason in cases:self.assertEqual(classify_exception(error)[0],reason)
        secret='https://fixture.example/path?token=secret-value'
        diag=CaptureDiagnostics();diag.begin_attempt(2)
        diag.record_request_rejection('ssrf_policy',kind='document',exception_class='UnsafeTarget')
        diag.record_navigation(outcome='failed',status=None,duration_ms=4,redirect_count=0,error_category=secret)
        diag.browser_pageerror('TypeError');diag.browser_console('error')
        encoded=json.dumps(diag.snapshot(),ensure_ascii=False)
        for forbidden in (secret,'secret-value','Cookie','Authorization','response_body'):
            self.assertNotIn(forbidden,encoded)
        failure=BrokerFailure('ssrf_policy',exception_class='UnsafeTarget')
        self.assertNotIn('fixture.example',str(failure))
        required={'resource_encoded_cap','resource_decoded_cap','page_encoded_cap','page_decoded_cap',
            'request_cap','unsupported_encoding','invalid_compression','ssrf_policy','dns_policy',
            'redirect_policy','tls_error','connect_timeout','read_timeout','request_timeout',
            'http_protocol_error','method_blocked','connection_reset','request_cancelled','unknown_error'}
        self.assertTrue(required.issubset(BROKER_REASONS))
        for reason in required:self.assertEqual(BrokerFailure(reason,exception_class='FixtureError').reason,reason)
        self.assertTrue({
            'html_extraction_failed','dom_extraction_failed','text_extraction_failed',
            'javascript_evaluation_failed','artifact_timeout','context_closed',
            'serialization_failed','unknown_extraction_error',
        }.issubset(EXTRACTION_FAILURE_REASONS))
        extraction=CaptureDiagnostics()
        extraction.record_failure('artifact_extraction',reason='javascript_evaluation_failed')
        extraction.record_failure('artifact_extraction',reason='https://fixture.example/private?token=secret')
        extraction_json=json.dumps(extraction.snapshot(),ensure_ascii=False)
        self.assertIn('artifact_extraction:javascript_evaluation_failed',extraction_json)
        self.assertNotIn('fixture.example',extraction_json)
        self.assertNotIn('secret',extraction_json)
        self.assertEqual(classify_exception(type('ClientPayloadError',(Exception,),{})()),
                         ('http_protocol_error','ClientPayloadError'))
        self.assertEqual(classify_exception(type('UnclassifiedTransportError',(Exception,),{})()),
                         ('unknown_error','UnclassifiedTransportError'))

    def test_screenshot_diagnostics_are_image_only_and_handle_blank_dark_solid_sparse_missing_and_corrupt(self):
        white=png_bytes(Image.new('RGB',(320,180),'white'))
        black=png_bytes(Image.new('RGB',(320,180),'black'))
        solid=png_bytes(Image.new('RGB',(320,180),(180,30,40)))
        sparse_image=Image.new('RGB',(320,180),'white');draw=ImageDraw.Draw(sparse_image)
        draw.rectangle((100,55,210,125),fill=(28,75,135));draw.rectangle((112,68,172,73),fill='white')
        draw.rectangle((112,84,195,89),fill=(230,235,240));draw.rectangle((112,100,180,105),fill=(230,235,240))
        sparse=png_bytes(sparse_image)
        self.assertTrue(screenshot_diagnostics(white,320,180)['screenshot_near_blank'])
        self.assertTrue(screenshot_diagnostics(black,320,180)['screenshot_near_blank'])
        self.assertTrue(screenshot_diagnostics(solid,320,180)['screenshot_near_blank'])
        sparse_diag=screenshot_diagnostics(sparse,320,180)
        self.assertFalse(sparse_diag['screenshot_near_blank'])
        self.assertFalse(sparse_diag['screenshot_low_detail'])
        importer=builtins.__import__
        def without_pillow(name,*args,**kwargs):
            if name=='PIL':raise ImportError('Pillow intentionally unavailable in fallback test')
            return importer(name,*args,**kwargs)
        with patch('builtins.__import__',side_effect=without_pillow):
            self.assertTrue(screenshot_diagnostics(white,320,180)['screenshot_near_blank'])
        missing=screenshot_diagnostics(None,320,180,missing=True)
        self.assertTrue(missing['screenshot_missing']);self.assertFalse(missing['image_valid'])
        corrupt=screenshot_diagnostics(b'not png',320,180)
        self.assertFalse(corrupt['image_valid']);self.assertFalse(corrupt['screenshot_missing'])
        unusual=screenshot_diagnostics(white,320,180,expected_width=1280,expected_height=720)
        self.assertTrue(unusual['screenshot_dimensions_unusual'])

        # DOM/Text review readiness cannot cancel the independent near-white screenshot flag.
        class BundleFixture:
            files={'page.html':'page.html','dom.json':'dom.json','text.txt':'text.txt','screenshot.png':'shot.png'}
            sizes={'page.html':20,'dom.json':20,'text.txt':12,'screenshot.png':len(white)}
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp:
            shot=Path(temp)/'shot.png';shot.write_bytes(white);BundleFixture.files={'page.html':'page.html','dom.json':'dom.json','text.txt':'text.txt','screenshot.png':str(shot)}
            config={'viewport_width':320,'viewport_height':180,'max_screenshot_bytes':100_000}
            result=evidence_quality(BundleFixture(),{'errors':{},'navigation_success':True,'review_ready':True},config)
        self.assertFalse(result['likely_blank_screenshot'])
        self.assertTrue(result['screenshot_diagnostics']['screenshot_near_blank'])

    async def test_route_and_aux_task_drain_is_bounded_and_separately_counted(self):
        class HangingContext:
            async def unroute_all(self,behavior):
                if behavior!='ignoreErrors':raise AssertionError(behavior)
                await asyncio.sleep(.15)
        async def hang():await asyncio.Event().wait()
        diagnostics=CaptureDiagnostics();tracker=RouteTaskTracker(diagnostics)
        route_task=asyncio.create_task(tracker.run('http',hang()))
        tracker.spawn('aux',hang())
        await asyncio.sleep(0)
        started=time.monotonic()
        result=await tracker.drain(HangingContext(),timeout=.02,cancel_timeout=.15)
        await asyncio.gather(route_task,return_exceptions=True)
        self.assertLess(time.monotonic()-started,.3)
        self.assertEqual(result['still_pending'],0)
        snapshot=diagnostics.snapshot()
        self.assertEqual(snapshot['route_lifecycle']['http_started'],1)
        self.assertEqual(snapshot['route_lifecycle']['http_cancelled'],1)
        self.assertEqual(snapshot['route_lifecycle']['http_active'],0)
        self.assertEqual(snapshot['background_tasks']['started'],1)
        self.assertEqual(snapshot['background_tasks']['cancelled'],1)
        self.assertEqual(snapshot['background_tasks']['active'],0)
        self.assertTrue(snapshot['cleanup']['unroute_wait_timed_out'])

    async def test_route_drain_timeout_does_not_cancel_playwright_invocation_future(self):
        diagnostics=CaptureDiagnostics();tracker=RouteTaskTracker(diagnostics)
        invocation_complete=asyncio.get_running_loop().create_future()

        async def handler_invocation():
            try:
                await tracker.run('http',asyncio.Event().wait())
            finally:
                invocation_complete.set_result(None)

        handler_task=asyncio.create_task(handler_invocation())
        await asyncio.sleep(0)

        class PlaywrightContext:
            async def unroute_all(self,behavior):
                if behavior!='ignoreErrors':raise AssertionError(behavior)

        result=await tracker.drain(PlaywrightContext(),timeout=.01,cancel_timeout=.1)
        await asyncio.gather(handler_task,return_exceptions=True)
        self.assertTrue(result['wait_timed_out'])
        self.assertEqual(result['still_pending'],0)
        self.assertFalse(invocation_complete.cancelled())
        self.assertTrue(invocation_complete.done())

    async def test_broker_abort_hints_do_not_collide_for_duplicate_request_urls(self):
        broker=network.Broker(json.loads(CONFIG.read_text()))
        url='http://fixture.example/reused-script.js'

        class Request:
            resource_type='script';method='GET';headers={}
            def __init__(self):self.url=url
            def is_navigation_request(self):return False

        class Route:
            def __init__(self,request,reason):self.request=request;self.reason=reason;self.aborts=[]
            async def abort(self,reason):self.aborts.append(reason)

        first_request= Request();second_request=Request()
        first=Route(first_request,'resource_encoded_cap');second=Route(second_request,'request_cap')
        reasons=iter((first.reason,second.reason))

        async def reject(_url,_method,_headers):
            raise network.BrokerFailure(next(reasons),exception_class='FixtureRejection')

        broker.follow=reject
        await asyncio.gather(broker.route(first),broker.route(second))
        first_hint=broker.take_browser_abort_hint(first_request)
        second_hint=broker.take_browser_abort_hint(second_request)
        self.assertEqual({first_hint,second_hint},{'resource_encoded_cap','request_cap'})
        self.assertEqual(first.aborts,['blockedbyclient'])
        self.assertEqual(second.aborts,['blockedbyclient'])
        self.assertNotIn('fixture.example',json.dumps(broker.diagnostics.snapshot()))

    def test_capture_metadata_is_capped_and_truncates_old_resource_events(self):
        events=[{'request_sequence':number,'resource_type':'image','event_payload':'x'*1800} for number in range(100)]
        metadata={'capture_cycle':'fixture','capture_diagnostics':{'schema_version':1,
            'network':{'resource_events':events,'resource_events_truncated':0},'navigation':{'attempts':[]}}}
        bounded=bounded_capture_metadata(metadata,limit=12*1024)
        serialized=json.dumps(bounded,ensure_ascii=False,separators=(',',':')).encode()
        self.assertLessEqual(len(serialized),12*1024)
        self.assertTrue(bounded['capture_diagnostics']['diagnostics_truncated'])
        self.assertGreater(bounded['capture_diagnostics']['network']['resource_events_truncated'],0)


def ssl_error_fixture():
    import ssl
    return ssl.SSLCertVerificationError('must not be persisted')


if __name__=='__main__':unittest.main()
