"""THFR decision tests and bounded real-Chromium localhost fixtures."""
import asyncio
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
from unittest.mock import patch

import aiohttp
from aiohttp.abc import AbstractResolver

from backend.modules.collection.playwright import network
from backend.modules.collection.playwright import collector as collector_module
from backend.modules.collection.playwright.artifacts import Bundle
from backend.modules.collection.playwright.collector import PlaywrightCollector
from backend.modules.collection.playwright.diagnostics import CaptureDiagnostics
from backend.modules.collection.playwright.main import CONFIG, validate
from backend.modules.collection.playwright.thfr import (
    TargetedRecaptureSemaphore, capture_summary, compare_captures, evaluate_eligibility,
    script_resource_cap_events, available_memory_bytes, MIN_AVAILABLE_MEMORY_BYTES,
    looks_like_error_page,
)


def synthetic(attempt=1, *, near_blank=True, low_detail=False, text=0, nodes=56,
              cap_reason="resource_encoded_cap", resource_type="script", mime="javascript",
              destination="script", navigation=True, status=200, screenshot=True):
    events=[];aggregate={}
    if cap_reason:
        events.append({"request_sequence":1,"capture_attempt":attempt,"resource_type":resource_type,
            "mime_bucket":mime,"request_destination":destination,"declared_content_length":3500000,
            "resource_cap_bytes":2097152,"encoded_bytes_received":0,"decoded_bytes_produced":0,
            "rejection_reason":cap_reason,"request_duration_ms":.5})
        key=(f"{resource_type}:{cap_reason}" if resource_type=="script"
             else f"mime:javascript:{destination}:{cap_reason}")
        aggregate[key]=1
    bundle=type("BundleView",(),{"sizes":{"screenshot.png":123} if screenshot else {},"files":{}})()
    result={"bundle":bundle,"navigation_success":navigation,"navigation_status":status,
            "final_url":"https://fixture.invalid/","capture_status":"SUCCESS","errors":{}}
    diagnostics={"render":{"attempts":[{"capture_attempt":attempt,"visible_text_length":text,
        "dom_node_count":nodes,"visible_in_viewport":text>0}]},
        "screenshot":{"attempts":[{"capture_attempt":attempt,"image_valid":screenshot,
            "screenshot_near_blank":near_blank,"screenshot_low_detail":low_detail}]},
        "network":{"resource_events":events,"upstream_rejections_by_attempt":{str(attempt):aggregate}}}
    return result,diagnostics


def _hold_flock_slot(root, ready, release):
    async def hold():
        async with TargetedRecaptureSemaphore(root,1).slot(time.monotonic()+5) as acquired:
            ready.set()
            if acquired:release.wait(5)
    asyncio.run(hold())


def _proc_tree_pss_bytes(root_pid=os.getpid()):
    pending=[root_pid];seen=set();total=0
    while pending:
        pid=pending.pop()
        if pid in seen:continue
        seen.add(pid)
        try:
            children=Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
            pending.extend(int(item) for item in children)
            rollup=Path(f"/proc/{pid}/smaps_rollup").read_text()
            line=next((item for item in rollup.splitlines() if item.startswith("Pss:")),None)
            if line:total+=int(line.split()[1])*1024
            else:
                status=Path(f"/proc/{pid}/status").read_text()
                rss=next((item for item in status.splitlines() if item.startswith("VmRSS:")),None)
                if rss:total+=int(rss.split()[1])*1024
        except (OSError,ValueError,StopIteration):
            continue
    return total


class THFRDecisionTests(unittest.TestCase):
    def test_01_normal_screenshot_does_not_trigger(self):
        result,diag=synthetic(near_blank=False,low_detail=False,text=250,nodes=220,cap_reason=None)
        self.assertFalse(evaluate_eligibility(result,diag,1,max_attempts=1,attempts_used=0)[0])

    def test_02_console_error_without_broker_cap_does_not_trigger(self):
        result,diag=synthetic(cap_reason=None);diag["javascript"]={"console_counts":{"error":3}}
        self.assertFalse(evaluate_eligibility(result,diag,1,max_attempts=1,attempts_used=0)[0])

    def test_03_request_cap_does_not_trigger(self):
        result,diag=synthetic(cap_reason=None)
        diag["network"]["upstream_rejections_by_attempt"]={"1":{"script:request_cap":1}}
        self.assertFalse(evaluate_eligibility(result,diag,1,max_attempts=1,attempts_used=0)[0])

    def test_04_page_cap_does_not_trigger(self):
        result,diag=synthetic(cap_reason=None)
        diag["network"]["upstream_rejections_by_attempt"]={"1":{"script:page_encoded_cap":1}}
        self.assertFalse(evaluate_eligibility(result,diag,1,max_attempts=1,attempts_used=0)[0])

    def test_05_attachment_only_does_not_trigger(self):
        result,diag=synthetic(cap_reason=None)
        diag["network"]["upstream_rejections_by_attempt"]={"1":{"script:download_blocked":1}}
        self.assertFalse(evaluate_eligibility(result,diag,1,max_attempts=1,attempts_used=0)[0])

    def test_06_navigation_failure_does_not_trigger(self):
        result,diag=synthetic(navigation=False,status=None)
        self.assertFalse(evaluate_eligibility(result,diag,1,max_attempts=1,attempts_used=0)[0])

    def test_07_near_blank_with_script_resource_cap_triggers(self):
        result,diag=synthetic(near_blank=True)
        self.assertTrue(evaluate_eligibility(result,diag,1,max_attempts=1,attempts_used=0)[0])

    def test_08_low_detail_with_script_resource_cap_triggers(self):
        result,diag=synthetic(near_blank=False,low_detail=True)
        self.assertTrue(evaluate_eligibility(result,diag,1,max_attempts=1,attempts_used=0)[0])

    def test_09_cap_mime_and_destination_are_supported_when_resource_type_is_other(self):
        result,diag=synthetic(resource_type="other",mime="javascript",destination="script")
        self.assertTrue(script_resource_cap_events(diag,1))
        diag["network"]["resource_events"][0]["request_destination"]="empty"
        diag["network"]["upstream_rejections_by_attempt"]["1"]={}
        self.assertFalse(script_resource_cap_events(diag,1))

    def test_10_attempt_limit_blocks_second_high_fidelity_attempt(self):
        result,diag=synthetic()
        self.assertFalse(evaluate_eligibility(result,diag,1,max_attempts=1,attempts_used=1)[0])

    def test_11_error_page_blocks_eligibility(self):
        result,diag=synthetic()
        self.assertFalse(evaluate_eligibility(result,diag,1,max_attempts=1,attempts_used=0,error_page=True)[0])

    def test_12_http_403_and_404_do_not_trigger(self):
        for status in (403,404):
            result,diag=synthetic(status=status,navigation=False)
            self.assertFalse(evaluate_eligibility(result,diag,1,max_attempts=1,attempts_used=0)[0])

    def test_13_comparison_requires_visual_and_corroborated_growth(self):
        standard={"navigation_success":True,"navigation_status":200}
        std={"visible_text_length":0,"dom_node_count":56}
        high={"navigation_success":True,"navigation_status":200}
        good={"screenshot_present":True,"image_valid":True,"screenshot_near_blank":False,
              "screenshot_low_detail":False,"html_present":True,"dom_present":True,"text_present":True,
              "visible_text_length":120,"dom_node_count":110}
        self.assertEqual(compare_captures(standard,high,std,good),"thfr_selected_visual_recovery")
        no_growth={**good,"visible_text_length":0,"dom_node_count":56}
        self.assertEqual(compare_captures(standard,high,std,no_growth),"thfr_rejected_no_improvement")

    def test_14_comparison_rejects_page_cap(self):
        standard={"navigation_success":True,"navigation_status":200};summary={"visible_text_length":0,"dom_node_count":56}
        high={"navigation_success":True,"navigation_status":200}
        high_summary={"screenshot_present":True,"image_valid":True,"screenshot_near_blank":False,
            "screenshot_low_detail":False,"html_present":True,"dom_present":True,"text_present":True,
            "visible_text_length":120,"dom_node_count":120}
        self.assertEqual(compare_captures(standard,high,summary,high_summary,page_cap_rejected=True),
                         "thfr_rejected_page_cap")

    def test_15_comparison_rejects_mixed_or_missing_artifact_bundle(self):
        standard={"navigation_success":True,"navigation_status":200};summary={"visible_text_length":0,"dom_node_count":56}
        high={"navigation_success":True,"navigation_status":200}
        high_summary={"screenshot_present":True,"image_valid":True,"screenshot_near_blank":False,
            "screenshot_low_detail":False,"html_present":True,"dom_present":False,"text_present":True,
            "visible_text_length":120,"dom_node_count":120}
        self.assertEqual(compare_captures(standard,high,summary,high_summary),"thfr_failed_artifacts")

    def test_15a_extraction_failure_has_a_stage_specific_fallback_reason(self):
        standard={"navigation_success":True,"navigation_status":200}
        standard_summary={"visible_text_length":0,"dom_node_count":56}
        high={"navigation_success":True,"navigation_status":200,"errors":{"extraction":"Error"}}
        high_summary={"screenshot_present":True,"image_valid":True,"screenshot_near_blank":False,
            "screenshot_low_detail":False,"html_present":False,"dom_present":False,"text_present":False}
        self.assertEqual(compare_captures(standard,high,standard_summary,high_summary),
                         "thfr_failed_artifact_extraction")
        high["errors"]={"dom.json":"OSError"}
        self.assertEqual(compare_captures(standard,high,standard_summary,high_summary),
                         "thfr_failed_artifact_persistence")

    def test_15b_empty_visible_text_is_not_treated_as_a_missing_artifact(self):
        bundle=type("SparseBundle",(),{"files":{"page.html":"page","dom.json":"dom",
            "text.txt":"text","screenshot.png":"shot"},
            "sizes":{"page.html":64,"dom.json":96,"text.txt":0,"screenshot.png":128}})()
        diagnostics={"render":{"attempts":[{"capture_attempt":2,"visible_text_length":0,
            "dom_node_count":120}]},"screenshot":{"attempts":[{"capture_attempt":2,
            "image_valid":True,"screenshot_near_blank":False,"screenshot_low_detail":False}]},"network":{}}
        high_summary=capture_summary({"bundle":bundle,"navigation_success":True,"navigation_status":200,
            "capture_status":"PARTIAL"},diagnostics,2,10*1024*1024)
        standard={"navigation_success":True,"navigation_status":200}
        high={"navigation_success":True,"navigation_status":200}
        standard_summary={"visible_text_length":0,"dom_node_count":56}
        self.assertTrue(high_summary["text_present"])
        self.assertEqual(compare_captures(standard,high,standard_summary,high_summary),
                         "thfr_selected_visual_recovery")

    def test_chromium_block_interstitial_is_rejected_as_an_error_page(self):
        with TemporaryDirectory() as temp:
            bundle=Bundle(temp,991)
            bundle.write('text.txt','This page has been blocked by Chromium ERR_BLOCKED_BY_CLIENT',1024)
            self.assertTrue(looks_like_error_page(bundle,65536))
            standard={'navigation_success':True,'navigation_status':200}
            high={'navigation_success':True,'navigation_status':200}
            summary={'visible_text_length':0,'dom_node_count':14}
            high_summary={'screenshot_present':True,'image_valid':True,'screenshot_near_blank':False,
                'screenshot_low_detail':False,'html_present':True,'dom_present':True,'text_present':True,
                'visible_text_length':240,'dom_node_count':180}
            self.assertEqual(compare_captures(standard,high,summary,high_summary,
                error_page=looks_like_error_page(bundle,65536)),'thfr_rejected_error_page')
            bundle.discard()

    def test_16_config_changes_only_resource_cap_for_high_profile(self):
        config=validate(json.loads(CONFIG.read_text()))
        high=dict(config,max_resource_bytes=int(config["thfr_resource_cap_mib"]*1024*1024))
        self.assertEqual(high["max_resource_bytes"],10*1024*1024)
        self.assertEqual(high["max_page_network_bytes"],config["max_page_network_bytes"])
        self.assertEqual(high["max_requests"],config["max_requests"])

    def test_17_config_rejects_attempt_and_resource_cap_escalation(self):
        config=json.loads(CONFIG.read_text())
        with self.assertRaises(ValueError):validate({**config,"thfr_max_attempts":2})
        with self.assertRaises(ValueError):validate({**config,"thfr_resource_cap_mib":11})

    def test_18_deadline_and_memory_headroom_can_be_checked_without_capture(self):
        config=json.loads(CONFIG.read_text())
        self.assertEqual(config["total_timeout"],100)
        self.assertGreaterEqual(config["navigation_timeout"]+config["render_wait"]+
                                config["capture_timeout"],42)
        self.assertIsNone(available_memory_bytes()) if False else self.assertGreater(available_memory_bytes(),0)

    def test_19_diagnostics_do_not_persist_urls_mime_headers_or_secret_values(self):
        diagnostics=CaptureDiagnostics();diagnostics.begin_attempt(1)
        request=diagnostics.begin_upstream("script",4,"script")
        diagnostics.record_response_headers(request,200,"identity",content_type="application/javascript; token=SECRET",
            content_length=3500000,attachment=False,resource_cap_bytes=2097152,page_cap_bytes=10485760)
        diagnostics.record_upstream_finished(request,reason="resource_encoded_cap")
        value=json.dumps(diagnostics.snapshot())
        for forbidden in ("SECRET","application/javascript","fixture.invalid","https://","cookie","authorization"):
            self.assertNotIn(forbidden,value)
        self.assertIn('"declared_content_length": 3500000',value)
        self.assertIn('"mime_bucket": "javascript"',value)

    def test_20_flock_gate_is_shared_across_processes(self):
        with TemporaryDirectory() as temp:
            import multiprocessing
            context=multiprocessing.get_context("fork")
            ready=context.Event();release=context.Event()
            process=context.Process(target=_hold_flock_slot,args=(temp,ready,release));process.start()
            try:
                self.assertTrue(ready.wait(3))
                async def try_slot():
                    async with TargetedRecaptureSemaphore(temp,1).slot(time.monotonic()+.12) as acquired:
                        return acquired
                self.assertFalse(asyncio.run(try_slot()))
            finally:
                release.set();process.join(3)
                if process.is_alive():process.terminate();process.join(1)
            self.assertEqual(process.exitcode,0)

    def test_21_compare_does_not_consult_quality_or_classification_labels(self):
        standard={"navigation_success":True,"navigation_status":200,"quality_label":"bad"}
        high={"navigation_success":True,"navigation_status":200,"quality_label":"good"}
        before=(standard["quality_label"],high["quality_label"])
        summary={"visible_text_length":0,"dom_node_count":56}
        better={"screenshot_present":True,"image_valid":True,"screenshot_near_blank":False,
            "screenshot_low_detail":False,"visible_text_length":150,"dom_node_count":120}
        compare_captures(standard,high,summary,better)
        self.assertEqual((standard["quality_label"],high["quality_label"]),before)

    def test_22_cancelled_slot_wait_returns_completed_standard_bundle(self):
        async def exercise():
            config=json.loads(CONFIG.read_text());config.update(thfr_enabled=True,min_free_disk_mb=0,
                total_timeout=100,attempt_total_timeout=50,navigation_timeout=25,render_wait=2,capture_timeout=15)
            with TemporaryDirectory() as temp:
                collector=PlaywrightCollector(config,temp,isolation_check=lambda:asyncio.sleep(0))
                async def fake_capture_once(row,budget,diagnostics,attempt,**_kwargs):
                    bundle=Bundle(temp,row['id'])
                    for name,data in [('page.html','<html>fixture</html>'),('dom.json','{}'),
                                      ('text.txt',''),('screenshot.png',b'png')]:
                        bundle.write(name,data,1024)
                    diagnostics.begin_attempt(attempt)
                    request=diagnostics.begin_upstream('script',1,'script')
                    diagnostics.record_response_headers(request,200,'identity',
                        content_type='application/javascript',content_length=3*1024*1024,
                        resource_cap_bytes=2*1024*1024,page_cap_bytes=10*1024*1024)
                    diagnostics.record_upstream_finished(request,reason='resource_encoded_cap')
                    diagnostics.set_render(visible_text_length=0,dom_node_count=56,visible_in_viewport=False)
                    diagnostics.set_screenshot(image_valid=True,screenshot_near_blank=True,
                        screenshot_low_detail=True,screenshot_missing=False)
                    return {'bundle':bundle,'navigation_success':True,'navigation_status':200,
                        'final_url':'https://fixture.invalid/','capture_status':'PARTIAL','errors':{},
                        'cancelled':False,'timed_out':False,'review_ready':False,'elapsed':.1,
                        'timings_ms':{},'navigation_attempt':{'outcome':'success','navigation_success':True,
                            'navigation_status':200,'browser_url_class':'https','duration_ms':5}}
                @asynccontextmanager
                async def cancelled_slot(_deadline):
                    raise asyncio.CancelledError()
                    yield False
                collector._capture_once=fake_capture_once
                collector.thfr_semaphore.slot=cancelled_slot
                with patch.object(collector_module,'memory_headroom_ok',return_value=True):
                    return await collector.capture({'id':981,'capture_url':'https://fixture.invalid/'})
        result=asyncio.run(exercise())
        self.assertTrue(result['cancelled'])
        self.assertTrue(result['bundle'].files)
        self.assertFalse(result['targeted_high_fidelity']['attempted'])
        self.assertEqual(result['targeted_high_fidelity']['decision_reason'],'thfr_skipped_cancelled')


@unittest.skipUnless(Path(sys.executable).is_file(),"Python interpreter required")
class THFRLocalChromiumIntegrationTests(unittest.IsolatedAsyncioTestCase):
    """Twenty maximum local capture attempts: A(2)+B(1)+C(2)+D(2)+E(1)+F(12)."""

    async def asyncSetUp(self):
        self._capture_attempts=0;self._path_counts={};self._path_lock=threading.Lock()
        owner=self
        rich_cards=''.join(f'<article><h2>Local service {i}</h2><p>Fixture content for display and browser capture {i}. Support and account information.</p></article>' for i in range(60))
        padding='x'*(3*1024*1024)
        self.large_js={
            "rich":("/*"+padding+"*/document.body.innerHTML="+json.dumps('<main><h1>Fixture content restored</h1>'+rich_cards+'</main>')+";"),
            "paint":("/*"+padding+"*/document.body.style.backgroundColor='#111';"),
            "noop":("/*"+padding+"*/window.fixtureLargeScriptLoaded=true;"),
        }
        class Handler(BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*_args):pass
            def do_GET(self):
                path,_,query=self.path.partition('?');params=dict(item.split('=',1) for item in query.split('&') if '=' in item)
                mode=params.get('mode','rich')
                with owner._path_lock:
                    owner._path_counts[(path,mode)]=owner._path_counts.get((path,mode),0)+1
                    count=owner._path_counts[(path,mode)]
                status=200;mime='text/html';headers={}
                if path=='/large.js':body=owner.large_js.get(mode,owner.large_js['rich']).encode();mime='application/javascript'
                elif path=='/attachment.js':body=b'blocked attachment fixture';mime='application/javascript';headers['Content-Disposition']='attachment; filename="fixture.js"'
                elif path=='/recoverfail' and count>1:status=503;body=b'Service unavailable for local THFR fixture'
                else:
                    source=f'<script src="/large.js?mode={mode}"></script>'
                    if path=='/visible':source='<h1>Local services are available</h1><p>'+('Useful visible fixture content. '*25)+'</p><script src="/large.js?mode=noop"></script>'
                    elif path=='/recoverfail':source='<body>'+source+'</body>'
                    elif path=='/noimprove':source='<body>'+source.replace('mode=rich','mode=paint')+'</body>'
                    elif path=='/attachment':source='<h1>Visible local fixture page</h1><p>'+('Content visible before blocked download. '*20)+'</p><script src="/attachment.js"></script>'
                    body=('<!doctype html><html><head><meta charset="utf-8"><title>Local THFR fixture</title></head><body>'+source+'</body></html>').encode()
                self.send_response(status);self.send_header('Content-Type',mime+'; charset=utf-8')
                self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store')
                for name,value in headers.items():self.send_header(name,value)
                self.end_headers()
                try:self.wfile.write(body);self.wfile.flush()
                except (BrokenPipeError,ConnectionResetError):pass
        class QuietServer(ThreadingHTTPServer):
            def handle_error(self,*_args):pass
        self.server=QuietServer(('127.0.0.1',0),Handler);self.server.daemon_threads=True
        self.server_thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.server_thread.start()

        class LocalResolver(AbstractResolver):
            async def resolve(_self,host,port=0,family=socket.AF_INET):
                if host!='fixture.example':raise AssertionError('Fixture DNS attempted a nonlocal hostname')
                return [dict(hostname=host,host='127.0.0.1',port=port,family=socket.AF_INET,
                    proto=socket.IPPROTO_TCP,flags=socket.AI_NUMERICHOST)]
            async def close(_self):pass
        self._connector_patch=patch.object(network,'SecureConnector',aiohttp.TCPConnector)
        self._resolver_patch=patch.object(network,'PublicResolver',LocalResolver)
        self._connector_patch.start();self._resolver_patch.start()
        self.temp=TemporaryDirectory();self.root=Path(self.temp.name)
        self.config=json.loads(CONFIG.read_text());self.config.update(thfr_enabled=True,concurrent_contexts=8,
            navigation_retry_limit=0,render_wait=2.0,min_free_disk_mb=0,
            broker_connect_timeout=2,broker_read_timeout=2,broker_request_total_timeout=4)
        self.origin=f'http://fixture.example:{self.server.server_port}'
        self.memory_peaks={}

    async def asyncTearDown(self):
        self._resolver_patch.stop();self._connector_patch.stop()
        await asyncio.to_thread(self.server.shutdown);self.server.server_close();self.server_thread.join(3)
        self.temp.cleanup()

    async def _capture(self,collector,path,capture_id):
        return await collector.capture({"id":capture_id,"capture_url":self.origin+path})

    async def _measured_group(self,collector,paths,first_id):
        baseline=_proc_tree_pss_bytes();peak=[baseline]
        tasks=[asyncio.create_task(self._capture(collector,path,first_id+index)) for index,path in enumerate(paths)]
        while not all(task.done() for task in tasks):
            peak[0]=max(peak[0],_proc_tree_pss_bytes())
            await asyncio.sleep(.05)
        results=await asyncio.gather(*tasks)
        peak[0]=max(peak[0],_proc_tree_pss_bytes())
        return results,max(0,peak[0]-baseline)

    async def test_a_through_f_and_memory_benchmark_levels_1_2_4(self):
        if available_memory_bytes() is None or available_memory_bytes()<2*1024**3:
            self.skipTest('2 GiB memory headroom required before the concurrency-4 Chromium fixture')
        collector=PlaywrightCollector(self.config,self.root,isolation_check=lambda:asyncio.sleep(0))
        original_capture_once=collector._capture_once
        async def counted_capture_once(*args,**kwargs):
            self._capture_attempts+=1
            return await original_capture_once(*args,**kwargs)
        collector._capture_once=counted_capture_once
        async with collector:
            # A and concurrency-1 memory sample: script is >2 MiB and <10 MiB.
            a_results,a_delta=await self._measured_group(collector,['/site?mode=rich'],910000)
            a=a_results[0];self.memory_peaks[1]=a_delta
            self.assertTrue(a['targeted_high_fidelity']['attempted'])
            self.assertTrue(a['targeted_high_fidelity']['selected'])
            self.assertEqual(a['targeted_high_fidelity']['decision_reason'],'thfr_selected_visual_recovery')
            self.assertEqual(a['targeted_high_fidelity']['standard']['resource_cap_bytes'],2*1024*1024)
            self.assertEqual(a['targeted_high_fidelity']['high_fidelity']['resource_cap_bytes'],10*1024*1024)
            self.assertEqual(a['navigation_recovery']['navigation_attempt_count'],1)
            self.assertGreater(a['targeted_high_fidelity']['high_fidelity']['visible_text_length'],80)
            self.assertEqual(set(a['bundle'].files),{'page.html','dom.json','text.txt','screenshot.png'})
            self.assertEqual(a['capture_diagnostics']['attempt_profiles'],{
                '1':{'profile':'standard','resource_cap_bytes':2*1024*1024},
                '2':{'profile':'high_fidelity','resource_cap_bytes':10*1024*1024}})
            rejection=next(item for item in a['capture_diagnostics']['network']['resource_events']
                           if item.get('rejection_reason')=='resource_encoded_cap')
            self.assertEqual(rejection['resource_type'],'script')
            self.assertEqual(rejection['mime_bucket'],'javascript')
            self.assertGreater(rejection['declared_content_length'],2*1024*1024)
            self.assertEqual(rejection['resource_cap_bytes'],2*1024*1024)
            self.assertEqual(a['capture_diagnostics']['javascript']['script_loading_failures']
                             .get('resource_encoded_cap'),1)
            self.assertTrue(a['capture_diagnostics']['screenshot']['image_valid'])
            self.assertEqual(a['capture_diagnostics']['render']['visible_text_length'],
                             a['targeted_high_fidelity']['high_fidelity']['visible_text_length'])
            text=Path(a['bundle'].files['text.txt']).read_text()
            self.assertIn('Fixture content restored',text)
            self.assertNotIn('x'*1000,text)
            selected_html=Path(a['bundle'].files['page.html']).read_text()
            self.assertIn('Fixture content restored',selected_html)
            self.assertIn('Fixture content restored',Path(a['bundle'].files['dom.json']).read_text())
            self.assertTrue(Path(a['bundle'].files['screenshot.png']).is_file())
            staging=list((self.root/'910000').glob('.staging_*'))
            self.assertEqual(len(staging),1)
            self.assertEqual({item.name for item in staging[0].iterdir()},set(a['bundle'].files))

            # B: a rejected nonessential script does not cause a second attempt.
            b=await self._capture(collector,'/visible?mode=noop',910010)
            self.assertFalse(b['targeted_high_fidelity']['attempted'])
            self.assertEqual(b['targeted_high_fidelity']['decision_reason'],'thfr_not_eligible')
            self.assertGreater(b['targeted_high_fidelity']['standard']['visible_text_length'],80)

            # C: THFR navigation failure retains every Standard artifact.
            c=await self._capture(collector,'/recoverfail?mode=rich',910011)
            self.assertTrue(c['targeted_high_fidelity']['attempted'])
            self.assertFalse(c['targeted_high_fidelity']['selected'])
            self.assertEqual(c['targeted_high_fidelity']['decision_reason'],'thfr_failed_navigation')
            self.assertIn('large.js',Path(c['bundle'].files['page.html']).read_text())
            self.assertTrue(all(Path(value).exists() for value in c['bundle'].files.values()))

            # D: visual paint with no corroborated text/DOM growth is rejected.
            d=await self._capture(collector,'/noimprove?mode=paint',910012)
            self.assertTrue(d['targeted_high_fidelity']['attempted'])
            self.assertFalse(d['targeted_high_fidelity']['selected'])
            self.assertEqual(d['targeted_high_fidelity']['decision_reason'],'thfr_rejected_no_improvement')
            self.assertIn('large.js',Path(d['bundle'].files['page.html']).read_text())

            # E: attachment blocking remains active and is not a THFR trigger.
            e=await self._capture(collector,'/attachment',910013)
            self.assertFalse(e['targeted_high_fidelity']['attempted'])
            encoded=json.dumps(e['capture_diagnostics'])
            self.assertIn('download_blocked',encoded)
            self.assertNotIn('attachment.js',encoded)

            # F: actual fresh high-fidelity captures at concurrency two and four.
            two,two_delta=await self._measured_group(collector,['/site?mode=rich']*2,910020)
            self.memory_peaks[2]=two_delta
            four_available=available_memory_bytes()
            self.assertIsNotNone(four_available)
            self.assertGreaterEqual(four_available,2*1024**3)
            four,four_delta=await self._measured_group(collector,['/site?mode=rich']*4,910030)
            self.memory_peaks[4]=four_delta
            for group,expected_count in ((two,2),(four,4)):
                self.assertEqual(len(group),expected_count)
                self.assertTrue(all(item['targeted_high_fidelity']['selected'] for item in group))
        self.assertLessEqual(self._capture_attempts,20)
        self.assertEqual(self._capture_attempts,20)
        self.assertLessEqual(four_delta,four_available-MIN_AVAILABLE_MEMORY_BYTES,
            'Concurrency-4 THFR peak must leave at least the runtime 512 MiB reserve')
        print('THFR memory benchmark (PSS delta MiB): '
              f'concurrency=1:{self.memory_peaks[1]/1024**2:.1f},'
              f'2:{self.memory_peaks[2]/1024**2:.1f},4:{self.memory_peaks[4]/1024**2:.1f}; '
              f'available_before_4={four_available/1024**2:.1f} MiB; '
              'A–F captures=20; remaining_reserve>=512 MiB')


if __name__=='__main__':
    unittest.main()
