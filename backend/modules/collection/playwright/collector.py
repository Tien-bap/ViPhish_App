"""One isolated Chromium process, fresh context per URL, partial artifact preservation."""
import asyncio
import contextvars
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import math
import shutil
from pathlib import Path
import time

from .artifacts import Bundle
from .context import browser_context_options
from .quality import evidence_quality
from .network import Broker,browser_launch_options,verify_isolation
from .recovery import RETRY_DELAY_SECONDS,browser_url_class,navigation_retry_block_reason
from .diagnostics import BrokerFailure,CaptureDiagnostics,RouteTaskTracker,classify_exception,safe_class_name
from .thfr import (TargetedRecaptureSemaphore,capture_summary,compare_captures,
                   evaluate_eligibility,looks_like_error_page,memory_headroom_ok)
from backend.modules.collection.live_check.target import target

EXTRACT=Path(__file__).with_name('extract.js').read_text()
EXTRACT_FALLBACK=Path(__file__).with_name('extract_fallback.js').read_text()


class PlaywrightCollector:
    def __init__(self,config,root,*,launch_options=None,broker_factory=Broker,isolation_check=verify_isolation):
        self.config=config;self.root=Path(root)
        self.launch_options=launch_options or browser_launch_options
        self.broker_factory=broker_factory;self.isolation_check=isolation_check
        self.contexts=set();self.browser=None;self.active=0;self.io_pool=None;self.user_agent=None
        self.thfr_semaphore=TargetedRecaptureSemaphore(self.root,int(config.get('thfr_max_concurrency',2)))

    async def __aenter__(self):
        began=time.monotonic();self.startup_timings={}
        await self.isolation_check() # Fail closed before creating a real browser/network request.
        self.startup_timings['isolation_check_ms']=(time.monotonic()-began)*1000
        from playwright.async_api import async_playwright
        stage=time.monotonic()
        self.playwright=await async_playwright().start()
        self.startup_timings['driver_start_ms']=(time.monotonic()-stage)*1000;stage=time.monotonic()
        try:self.browser=await self.playwright.chromium.launch(**self.launch_options(self.playwright))
        except BaseException:
            await self.playwright.stop();raise
        self.startup_timings['chromium_launch_ms']=(time.monotonic()-stage)*1000
        self.startup_timings['browser_startup_ms']=(time.monotonic()-began)*1000
        self.io_pool=ThreadPoolExecutor(max_workers=1,thread_name_prefix='viphish-artifacts')
        return self

    async def __aexit__(self,*exc):
        try:
            if self.browser:await asyncio.wait_for(self.browser.close(),5)
        finally:
            await self.playwright.stop()
            if self.io_pool:self.io_pool.shutdown(wait=True)

    async def _io(self,fn,*args):
        # At most one outstanding operation per bounded capture worker. Drain writes on
        # cancellation before publishing/returning evidence; no late artifact mutation.
        future=asyncio.get_running_loop().run_in_executor(self.io_pool,contextvars.copy_context().run,fn,*args)
        cancelled=False
        while True:
            try:value=await asyncio.shield(future);break
            except asyncio.CancelledError:cancelled=True
        if cancelled:raise asyncio.CancelledError()
        return value

    async def capture(self,row):
        started=time.monotonic();retries_used=0;timings={};attempt_results=[]
        diagnostics=CaptureDiagnostics()
        retry_reason=None;retry_block_reason=None
        retry_outcome=None
        while True:
            elapsed=time.monotonic()-started
            remaining=max(.001,self.config['total_timeout']-elapsed)
            attempt_budget=min(float(self.config.get('attempt_total_timeout',self.config['total_timeout'])),remaining)
            attempt_number=len(attempt_results)+1
            diagnostics.begin_attempt(attempt_number)
            diagnostics.set_attempt_profile(attempt_number,'standard',int(self.config['max_resource_bytes']))
            result=await self._capture_once(row,attempt_budget,diagnostics,attempt_number)
            attempt_results.append(result)
            for key,value in result.get('timings_ms',{}).items():timings[key]=timings.get(key,0)+value
            navigation_attempt=result.get('navigation_attempt',{})
            deadline_remaining=max(0.,self.config['total_timeout']-(time.monotonic()-started))
            block_reason='cancelled' if result['cancelled'] else navigation_retry_block_reason(
                navigation_success=bool(result['navigation_success']),
                navigation_status=result.get('navigation_status'),
                error_category=navigation_attempt.get('error_category'),
                final_url_class=navigation_attempt.get('browser_url_class',browser_url_class(result.get('final_url'))),
                retries_used=retries_used,
                retry_limit=int(self.config.get('navigation_retry_limit',0)),
                deadline_remaining=deadline_remaining,
                attempt_total_timeout=float(self.config.get('attempt_total_timeout',self.config['total_timeout'])),
            )
            if block_reason is not None:
                retry_block_reason=block_reason
                break

            # A failed about:blank navigation may still have HTML/DOM/Text evidence.
            # Discard that attempt before a fresh context so only the final attempt is
            # persisted and a retry can never create duplicate capture rows/artifacts.
            try:
                result['bundle'].discard()
            except Exception as exc:
                result['errors']['retry_cleanup']=type(exc).__name__
                diagnostics.record_failure('browser_cleanup',type(exc).__name__)
                retry_block_reason='attempt_cleanup_failed'
                break

            retry_reason=navigation_attempt.get('error_category')
            retries_used+=1
            await asyncio.sleep(RETRY_DELAY_SECONDS)
            if time.monotonic()-started>=self.config['total_timeout']:
                retry_block_reason='insufficient_deadline_after_delay'
                break

        result=attempt_results[-1]
        actual_retry= len(attempt_results)>1
        first_attempt=attempt_results[0].get('navigation_attempt',{})
        if actual_retry:
            retry_outcome=attempt_results[1].get('navigation_attempt',{})
        final_attempt=result.get('navigation_attempt',{})
        result['retry_attempts']=max(0,len(attempt_results)-1)
        result['navigation_recovery']={
            'navigation_attempt_count':len(attempt_results),
            'first_attempt_outcome':first_attempt,
            'retry_triggered':actual_retry,
            'retry_reason':retry_reason if actual_retry else None,
            'retry_outcome':retry_outcome,
            'retry_block_reason':retry_block_reason,
            'error_category':final_attempt.get('error_category'),
            'navigation_duration_ms':round(sum(
                float(item.get('navigation_attempt',{}).get('duration_ms') or 0)
                for item in attempt_results),3),
            'final_navigation_status':result.get('navigation_status'),
            'final_browser_url_class':browser_url_class(result.get('final_url')),
            'capture_status':result.get('capture_status'),
            'about_blank_screenshot_suppressed':bool(result.get('about_blank_screenshot_suppressed')),
        }

        # THFR runs once after B2 is complete. It receives an independent fresh
        # context/Broker/bundle, but uses the same per-capture deadline and diagnostics.
        standard=result
        standard_attempt=len(attempt_results)
        standard_diagnostics=diagnostics.snapshot()
        standard_cap=int(self.config['max_resource_bytes'])
        standard_summary=capture_summary(standard,standard_diagnostics,standard_attempt,standard_cap)
        standard_error_page=looks_like_error_page(standard['bundle'],65536)
        max_attempts=1
        eligible,trigger=evaluate_eligibility(standard,standard_diagnostics,standard_attempt,
            max_attempts=max_attempts,attempts_used=0,error_page=standard_error_page)
        thfr_metadata={
            'enabled':bool(self.config.get('thfr_enabled',False)),
            'eligible':bool(eligible),'attempted':False,'selected':False,
            'trigger':trigger,'standard':standard_summary,'high_fidelity':None,
            'decision_reason':'thfr_not_eligible',
        }
        selected_attempt=standard_attempt
        high_result=None
        if eligible:
            if not thfr_metadata['enabled']:
                thfr_metadata['decision_reason']='thfr_disabled'
            elif not memory_headroom_ok():
                thfr_metadata['decision_reason']='thfr_skipped_memory'
            else:
                navigation_timeout=float(self.config['navigation_timeout'])
                render_wait=float(self.config['render_wait'])
                capture_timeout=float(self.config['capture_timeout'])
                minimum_budget=navigation_timeout+render_wait+capture_timeout+3.0
                elapsed=time.monotonic()-started
                deadline=self.config['total_timeout']
                remaining=max(0.0,float(deadline)-elapsed)
                if remaining<minimum_budget:
                    thfr_metadata['decision_reason']='thfr_skipped_deadline'
                else:
                    lock_deadline=started+float(deadline)-minimum_budget
                    thfr_attempt_number=standard_attempt+1
                    try:
                        async with self.thfr_semaphore.slot(lock_deadline) as slot_acquired:
                            if not slot_acquired:
                                current_remaining=max(0.0,float(deadline)-(time.monotonic()-started))
                                thfr_metadata['decision_reason']=('thfr_skipped_deadline'
                                    if current_remaining<minimum_budget else 'thfr_skipped_concurrency')
                            elif not memory_headroom_ok():
                                thfr_metadata['decision_reason']='thfr_skipped_memory'
                            else:
                                remaining=max(0.0,float(deadline)-(time.monotonic()-started))
                                if remaining<minimum_budget:
                                    thfr_metadata['decision_reason']='thfr_skipped_deadline'
                                else:
                                    high_cap=int(float(self.config.get('thfr_resource_cap_mib',10))*1024*1024)
                                    high_budget=min(float(self.config.get('attempt_total_timeout',deadline)),remaining)
                                    diagnostics.begin_attempt(thfr_attempt_number)
                                    diagnostics.set_attempt_profile(thfr_attempt_number,'high_fidelity',high_cap)
                                    thfr_metadata['attempted']=True
                                    high_result=await self._capture_once(row,high_budget,diagnostics,
                                        thfr_attempt_number,config_overrides={'max_resource_bytes':high_cap},
                                        tolerate_memory_error=True)
                                    high_diagnostics=diagnostics.snapshot()
                                    high_summary=capture_summary(high_result,high_diagnostics,
                                        thfr_attempt_number,high_cap)
                                    high_error_page=looks_like_error_page(high_result['bundle'],65536)
                                    page_cap_rejected=high_summary['page_cap_rejections']>0
                                    decision=compare_captures(standard,high_result,standard_summary,
                                        high_summary,page_cap_rejected=page_cap_rejected,
                                        error_page=high_error_page)
                                    if high_result.get('errors',{}).get('memory'):
                                        decision='thfr_failed_memory'
                                    thfr_metadata['high_fidelity']=high_summary
                                    thfr_metadata['decision_reason']=decision
                                    if high_result.get('cancelled'):
                                        standard['cancelled']=True
                                    if decision=='thfr_selected_visual_recovery':
                                        try:
                                            standard['bundle'].discard()
                                        except Exception:
                                            decision='thfr_rejected_artifact_cleanup'
                                            thfr_metadata['decision_reason']=decision
                                        else:
                                            result=high_result
                                            result['navigation_recovery']=standard['navigation_recovery']
                                            result['retry_attempts']=standard['retry_attempts']
                                            thfr_metadata['selected']=True
                                            selected_attempt=thfr_attempt_number
                                    if not thfr_metadata['selected']:
                                        try:high_result['bundle'].discard()
                                        except Exception:
                                            thfr_metadata['decision_reason']='thfr_rejected_artifact_cleanup'
                    except asyncio.CancelledError:
                        # Cancellation while waiting for a shared THFR slot still
                        # returns the already completed Standard evidence to runner.
                        standard['cancelled']=True
                        thfr_metadata['decision_reason']='thfr_skipped_cancelled'
                        if high_result is not None:
                            try:high_result['bundle'].discard()
                            except Exception:pass
                    except MemoryError:
                        # The standard Bundle remains unpublished and intact; preserve it.
                        thfr_metadata['attempted']=True
                        thfr_metadata['decision_reason']='thfr_failed_memory'
                        if high_result is not None:
                            try:high_result['bundle'].discard()
                            except Exception:pass
                    except OSError:
                        # A lock path/owner problem fails closed without bypassing the gate.
                        thfr_metadata['decision_reason']=('thfr_failed_capture'
                            if thfr_metadata['attempted'] else 'thfr_skipped_memory')
                        if high_result is not None:
                            try:high_result['bundle'].discard()
                            except Exception:pass
                    except Exception as exc:
                        thfr_metadata['attempted']=bool(thfr_metadata['attempted'])
                        thfr_metadata['failure_class']=safe_class_name(exc)
                        thfr_metadata['decision_reason']='thfr_failed_capture'
                        if high_result is not None:
                            try:high_result['bundle'].discard()
                            except Exception:pass

        diagnostics.select_attempt(selected_attempt)
        result['navigation_recovery']['capture_status']=result.get('capture_status')
        result['targeted_high_fidelity']=thfr_metadata
        result['elapsed']=round(time.monotonic()-started,6)
        timings['total_capture_ms']=(time.monotonic()-started)*1000
        if thfr_metadata['attempted'] and high_result is not None:
            for key,value in high_result.get('timings_ms',{}).items():
                timings[key]=timings.get(key,0)+value
        result['timings_ms']=timings
        capture_diagnostics=diagnostics.snapshot()
        capture_diagnostics['navigation']['recovery']=result['navigation_recovery']
        result['capture_diagnostics']=capture_diagnostics
        return result

    async def _capture_once(self,row,budget,diagnostics=None,attempt_number=1,*,config_overrides=None,
                            tolerate_memory_error=False):
        diagnostics=diagnostics or CaptureDiagnostics()
        diagnostics.begin_attempt(attempt_number)
        config=dict(self.config,total_timeout=budget)
        if config_overrides:
            config.update(config_overrides)
        self.root.mkdir(parents=True,exist_ok=True)
        worst_case=sum(config[k] for k in ('max_html_bytes','max_dom_bytes','max_text_bytes','max_screenshot_bytes'))
        if shutil.disk_usage(self.root).free < config['min_free_disk_mb']*1024*1024+worst_case*config['concurrent_contexts']:
            raise OSError('Insufficient free artifact storage; free space before resume')
        bundle=Bundle(self.root,row['id'])
        result=dict(url_id=row['id'],bundle=bundle,final_url=row['capture_url'],navigation_status=None,
                    navigation_success=False,errors={},timed_out=False,cancelled=False,
                    review_ready=False,elapsed=0.,about_blank_screenshot_suppressed=False)
        started=time.monotonic();context=None;context_closed=False;broker=None;page=None;tracker=None;timings={}
        result['timings_ms']=timings
        def phase(name,begin):timings[name]=(time.monotonic()-begin)*1000
        def page_context_closed():
            if page is None:return True
            try:return bool(page.is_closed())
            except Exception:return True
        def error(name,exc,reason=None):
            if isinstance(exc,MemoryError):raise exc
            result['errors'][name]=type(exc).__name__
            stage={'navigation':'navigation','resources':'network','extraction':'artifact_extraction',
                   'screenshot.png':'screenshot','cleanup':'browser_cleanup'}.get(name,'capture')
            diagnostics.record_failure(stage,type(exc).__name__,reason=reason)

        def extraction_reason(exc, stage):
            name=safe_class_name(exc) or 'Exception'
            low=name.lower()
            if page_context_closed() or ('closed' in low):return 'context_closed'
            if isinstance(exc,TimeoutError) or 'timeout' in low:return 'artifact_timeout'
            return {
                'html':'html_extraction_failed','dom':'dom_extraction_failed',
                'text':'text_extraction_failed','javascript':'javascript_evaluation_failed',
                'serialization':'serialization_failed',
            }.get(stage,'unknown_extraction_error')

        def extraction_failure(key,reason,*,diagnostic_only=False):
            if reason not in {
                'html_extraction_failed','dom_extraction_failed','text_extraction_failed',
                'javascript_evaluation_failed','artifact_timeout','context_closed',
                'serialization_failed','unknown_extraction_error',
            }:reason='unknown_extraction_error'
            if not diagnostic_only:result['errors'][key]=reason
            diagnostics.record_failure('artifact_extraction',reason=reason)

        def utc_now():
            return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')

        def browser_failure_category(failure):
            # Chromium's failure string is inspected only in memory; persist only this fixed taxonomy.
            value=str(failure or '').upper()
            mapping=(('ERR_NAME_NOT_RESOLVED','dns_policy'),('ERR_CONNECTION_RESET','connection_reset'),
                     ('ERR_TIMED_OUT','request_timeout'),('ERR_ABORTED','request_cancelled'),
                     ('ERR_CERT_','tls_error'),('ERR_SSL_','tls_error'))
            return next((category for marker,category in mapping if marker in value),'unknown_error')

        try:
            async with asyncio.timeout(config['total_timeout']):
                try:target(row['capture_url'])
                except Exception as exc:
                    diagnostics.record_request_rejection('ssrf_policy',kind='document',exception_class=type(exc).__name__)
                    diagnostics.record_failure('navigation',type(exc).__name__,reason='ssrf_policy')
                    raise
                if not self.browser.is_connected():raise RuntimeError('Chromium disconnected')
                setup=time.monotonic()
                context=await self.browser.new_context(**browser_context_options(config))
                self.contexts.add(context);self.active+=1
                broker=self.broker_factory(config)
                if hasattr(broker,'attach_diagnostics'):broker.attach_diagnostics(diagnostics)
                async with broker:
                    tracker=RouteTaskTracker(diagnostics)
                    async def no_websocket(websocket):
                        async def close_socket():
                            if hasattr(broker,'error'):
                                broker.error(BrokerFailure('websocket_blocked',exception_class='PolicyBlocked'),
                                             kind='websocket',record=True)
                            try:await websocket.close()
                            except Exception as exc:
                                diagnostics.record_failure('network',type(exc).__name__,reason='websocket_blocked')
                                raise
                        try:return await tracker.run('websocket',close_socket())
                        except asyncio.CancelledError:raise
                        except Exception:return None
                    async def timed_route(route):
                        begin=time.monotonic()
                        try:return await tracker.run('http',broker.route(route))
                        finally:timings['resource_route_total_ms']=timings.get('resource_route_total_ms',0)+(time.monotonic()-begin)*1000
                    await asyncio.gather(context.route('**/*',timed_route),context.route_web_socket('**/*',no_websocket))
                    page=await context.new_page()
                    try:
                        listeners=[];attempt_started=time.monotonic();event_times={}
                        def listen(emitter,event,handler):
                            emitter.on(event,handler);listeners.append((emitter,event,handler))
                        def on_request(request):diagnostics.browser_request(getattr(request,'resource_type','other'))
                        def on_response(response):
                            diagnostics.browser_response(getattr(getattr(response,'request',None),'resource_type','other'),
                                                         getattr(response,'status',None))
                        def on_request_failed(request):
                            kind=getattr(request,'resource_type','other')
                            hinted=broker.take_browser_abort_hint(request) \
                                if hasattr(broker,'take_browser_abort_hint') else None
                            diagnostics.browser_failure(kind,hinted or browser_failure_category(getattr(request,'failure',None)))
                        def on_console(message):diagnostics.browser_console(getattr(message,'type','other'))
                        def on_pageerror(exc):
                            diagnostics.browser_pageerror(type(exc).__name__)
                            diagnostics.record_failure('javascript',type(exc).__name__)
                        def on_dcl():event_times.setdefault('domcontentloaded_ms',(time.monotonic()-attempt_started)*1000)
                        def on_load():event_times.setdefault('load_ms',(time.monotonic()-attempt_started)*1000)
                        listen(page,'request',on_request);listen(page,'response',on_response)
                        listen(page,'requestfailed',on_request_failed);listen(page,'console',on_console)
                        listen(page,'pageerror',on_pageerror);listen(page,'domcontentloaded',on_dcl);listen(page,'load',on_load)

                        async def run_aux(event_name,action):
                            try:
                                await action()
                                diagnostics.browser_event_count(event_name)
                            except asyncio.CancelledError:raise
                            except Exception as exc:
                                diagnostics.record_failure('rendering',type(exc).__name__)
                                raise
                        def on_dialog(dialog):tracker.spawn('aux',run_aux('dialog_dismissed',dialog.dismiss))
                        def on_download(download):tracker.spawn('aux',run_aux('download_cancelled',download.cancel))
                        async def deny_popup(popup):
                            if popup is not page:
                                try:await popup.close();diagnostics.browser_event_count('popup_closed')
                                except asyncio.CancelledError:raise
                                except Exception as exc:
                                    diagnostics.record_failure('rendering',type(exc).__name__)
                                    raise
                        def on_page(popup):
                            if popup is not page:tracker.spawn('aux',deny_popup(popup))
                        listen(page,'dialog',on_dialog);listen(page,'download',on_download);listen(context,'page',on_page)

                        session=await context.new_cdp_session(page)
                        await session.send('Network.enable')
                        await session.send('Network.setBlockedURLs',{'urls':['file:*','ftp:*','ws:*','wss:*']})
                        phase('context_setup_ms',setup)
                        navigation=time.monotonic();navigation_error_category=None;navigation_reason=None
                        try:
                            async with asyncio.timeout(config['navigation_timeout']):
                                navigation_url=row['capture_url']
                                if hasattr(broker,'navigation'):
                                    begin=time.monotonic()
                                    try:
                                        if self.user_agent is None:self.user_agent=await page.evaluate('navigator.userAgent')
                                        navigation_url=await broker.navigation(navigation_url,{'User-Agent':self.user_agent})
                                    finally:timings['document_fetch_ms']=(time.monotonic()-begin)*1000
                                response=await page.goto(navigation_url,wait_until='domcontentloaded',timeout=config['navigation_timeout']*1000)
                            result['final_url']=page.url;target(page.url)
                            result['redirect_chain']=list(getattr(broker,'last_navigation_redirect_chain',[]) or [])
                            result['navigation_status']=response.status if response else None
                            result['navigation_success']=response is not None and 200<=response.status<300
                            if not result['navigation_success']:result['errors']['navigation']='Non-successful navigation status'
                        except Exception as exc:
                            navigation_error_category=getattr(broker,'last_navigation_error',None) or type(exc).__name__
                            navigation_reason=getattr(broker,'last_navigation_reason',None) or classify_exception(exc)[0]
                            error('navigation',exc,reason=navigation_reason)
                            if 'Timeout' in type(exc).__name__:result['timed_out']=True
                        finally:
                            phase('navigation_ms',navigation)
                        if result['navigation_success']:navigation_outcome='success'
                        elif result['navigation_status'] is not None:
                            navigation_outcome='response_received'
                            navigation_error_category='http_status'
                        else:navigation_outcome='failed'
                        diagnostics.record_navigation(outcome=navigation_outcome,status=result['navigation_status'],
                            duration_ms=timings.get('navigation_ms',0),
                            redirect_count=getattr(broker,'last_navigation_redirect_count',0),
                            error_category=(getattr(broker,'last_navigation_reason',None) or navigation_reason or navigation_error_category))
                        result['navigation_attempt']={'outcome':navigation_outcome,
                            'navigation_success':bool(result['navigation_success']),
                            'error_category':navigation_error_category,'navigation_status':result['navigation_status'],
                            'browser_url_class':browser_url_class(getattr(page,'url',None)),
                            'duration_ms':round(float(timings.get('navigation_ms',0)),3)}

                        render=time.monotonic()
                        try:
                            if config['render_wait']:await asyncio.sleep(config['render_wait'])
                        finally:
                            phase('render_wait_ms',render)
                            diagnostics.set_render(render_wait_ms=timings['render_wait_ms'])
                        async with asyncio.timeout(config['capture_timeout']):
                            extraction=time.monotonic();extraction_started_at=utc_now()
                            diagnostics.set_render(extraction_started_at=extraction_started_at)
                            extracted=None;fallback_extracted=None;artifact_values={
                                'page.html':None,'dom.json':None,'text.txt':None}
                            extraction_truncated=False
                            extraction_options=dict(maxNodes=config['max_dom_nodes'],
                                maxElements=config['max_elements'],maxText=config['max_text_bytes'],
                                maxHtml=config['max_html_bytes'],maxDom=config['max_dom_bytes'])
                            try:
                                try:
                                    extracted=await page.evaluate(EXTRACT,extraction_options)
                                    if not isinstance(extracted,dict):
                                        extraction_failure('extraction','unknown_extraction_error',diagnostic_only=True)
                                        extracted=None
                                except asyncio.CancelledError:
                                    raise
                                except MemoryError:
                                    raise
                                except Exception as exc:
                                    reason=extraction_reason(exc,'javascript')
                                    extraction_failure('extraction',reason,
                                        diagnostic_only=reason!='context_closed')
                                if extracted is not None:
                                    extraction_timings=extracted.get('timings_ms')
                                    if not isinstance(extraction_timings,dict):extraction_timings={}
                                    for key,value in extraction_timings.items():
                                        if key in ('html_extraction_ms','dom_extraction_ms','text_extraction_ms') and isinstance(value,(int,float)) and math.isfinite(value) and value>=0:timings[key]=value
                                    probe=extracted.get('render_probe') if isinstance(extracted.get('render_probe'),dict) else {}
                                    diagnostics.set_render(visible_text_length=probe.get('visible_text_length'),
                                        dom_node_count=probe.get('dom_node_count'),loader_indicator_count=probe.get('loader_indicator_count'),
                                        ready_state=probe.get('ready_state'),first_contentful_paint_ms=probe.get('first_contentful_paint_ms'),
                                        visible_in_viewport=probe.get('visible_in_viewport'),
                                        domcontentloaded_ms=event_times.get('domcontentloaded_ms'),load_ms=event_times.get('load_ms'))
                                    artifact_values['page.html']=extracted.get('html')
                                    artifact_values['dom.json']=extracted.get('dom')
                                    artifact_values['text.txt']=extracted.get('text')
                                    extraction_truncated=bool(extracted.get('truncated'))
                            finally:
                                phase('extraction_ms',extraction)
                                diagnostics.set_render(extraction_completed_at=utc_now(),extraction_ms=timings['extraction_ms'])

                            # A failure in the combined page.evaluate must not erase every
                            # artifact. The fallback runs in Chromium and returns only the
                            # configured bounded slices, under one short shared deadline.
                            missing_artifacts=[name for name,value in artifact_values.items() if value is None]
                            if missing_artifacts:
                                loop=asyncio.get_running_loop()
                                fallback_deadline=loop.time()+min(1.5,max(.05,float(config['capture_timeout'])))

                                async def bounded_fallback(call):
                                    remaining=fallback_deadline-loop.time()
                                    if remaining<=0:raise TimeoutError()
                                    async with asyncio.timeout(remaining):
                                        return await call(remaining)

                                if not page_context_closed():
                                    try:
                                        fallback_extracted=await bounded_fallback(
                                            lambda _remaining:page.evaluate(EXTRACT_FALLBACK,extraction_options))
                                        if not isinstance(fallback_extracted,dict):
                                            raise TypeError()
                                    except asyncio.CancelledError:
                                        raise
                                    except MemoryError:
                                        raise
                                    except Exception as exc:
                                        extraction_failure('extraction',extraction_reason(exc,'javascript'))

                                if fallback_extracted is not None:
                                    failed={value for value in (fallback_extracted.get('extraction_failures') or ())
                                            if value in {'html','dom','text'}}
                                    if ('page.html' in missing_artifacts and 'html' not in failed
                                            and isinstance(fallback_extracted.get('html'),str)):
                                        artifact_values['page.html']=fallback_extracted['html']
                                    elif 'page.html' in missing_artifacts and 'extraction' not in result['errors']:
                                        extraction_failure('html_extraction','html_extraction_failed')

                                    fallback_dom=fallback_extracted.get('dom')
                                    if ('dom.json' in missing_artifacts and 'dom' not in failed
                                            and isinstance(fallback_dom,dict)):
                                        artifact_values['dom.json']=fallback_dom
                                        extraction_truncated=extraction_truncated or bool(
                                            fallback_dom.get('truncated'))
                                    elif 'dom.json' in missing_artifacts and 'extraction' not in result['errors']:
                                        extraction_failure('dom_extraction','dom_extraction_failed')

                                    fallback_text=fallback_extracted.get('text')
                                    if ('text.txt' in missing_artifacts and 'text' not in failed
                                            and isinstance(fallback_text,str)):
                                        artifact_values['text.txt']=fallback_text
                                    elif 'text.txt' in missing_artifacts and 'extraction' not in result['errors']:
                                        extraction_failure('text_extraction','text_extraction_failed')

                                    fallback_probe=fallback_extracted.get('render_probe')
                                    if not isinstance(fallback_probe,dict):fallback_probe={}
                                    diagnostics.set_render(
                                        visible_text_length=(None if 'text' in failed else
                                            fallback_probe.get('visible_text_length')),
                                        dom_node_count=fallback_probe.get('dom_node_count'),
                                        loader_indicator_count=fallback_probe.get('loader_indicator_count'),
                                        ready_state=fallback_probe.get('ready_state'),
                                        first_contentful_paint_ms=fallback_probe.get('first_contentful_paint_ms'),
                                        domcontentloaded_ms=event_times.get('domcontentloaded_ms'),
                                        load_ms=event_times.get('load_ms'))

                            artifacts=[]
                            for name,value,limit in (
                                ('page.html',artifact_values['page.html'],config['max_html_bytes']),
                                ('dom.json',artifact_values['dom.json'],config['max_dom_bytes']),
                                ('text.txt',artifact_values['text.txt'],config['max_text_bytes'])):
                                if value is None:
                                    key={'page.html':'html_extraction','dom.json':'dom_extraction',
                                         'text.txt':'text_extraction'}[name]
                                    if key not in result['errors'] and 'extraction' not in result['errors']:
                                        stage={'page.html':'html','dom.json':'dom','text.txt':'text'}[name]
                                        extraction_failure(key,extraction_reason(RuntimeError(),stage))
                                    continue
                                try:
                                    data=(json.dumps(value,ensure_ascii=False).encode('utf-8')
                                          if name=='dom.json' else value.encode('utf-8'))
                                    if len(data)>limit:raise ValueError()
                                    artifacts.append((name,data,limit))
                                except (AttributeError,TypeError,ValueError,UnicodeError,OverflowError):
                                    key={'page.html':'html_extraction','dom.json':'dom_extraction',
                                         'text.txt':'text_extraction'}[name]
                                    extraction_failure(key,'serialization_failed')
                            # An about:blank document after a failed navigation is
                            # Chromium's empty initial page, not evidence about the
                            # requested URL. Keep diagnostics, but never persist it as
                            # a research Sample.
                            if (browser_url_class(getattr(page,'url',None))=='about:blank'
                                    and not result['navigation_success']):
                                artifacts.clear()
                            text_value=artifact_values['text.txt']
                            result['review_ready']=bool(text_value.strip()) if isinstance(text_value,str) else False

                            # Capture the image before artifact fsyncs so HTML/DOM/Text and PNG
                            # describe as close a render instant as the existing format allows.
                            screenshot=time.monotonic();screenshot_started_at=utc_now()
                            diagnostics.set_render(screenshot_started_at=screenshot_started_at)
                            image=None
                            if browser_url_class(getattr(page,'url',None))=='about:blank':
                                result['about_blank_screenshot_suppressed']=True;phase('screenshot_ms',screenshot)
                            else:
                                try:
                                    image=await page.screenshot(type='png',full_page=False,timeout=config['capture_timeout']*1000)
                                    phase('screenshot_ms',screenshot)
                                except Exception as exc:error('screenshot.png',exc)
                                finally:
                                    if 'screenshot_ms' not in timings:phase('screenshot_ms',screenshot)
                            screenshot_completed_at=utc_now()
                            diagnostics.set_render(screenshot_completed_at=screenshot_completed_at)

                            serialize_started=time.monotonic()
                            timings['artifact_serialization_ms']=(time.monotonic()-serialize_started)*1000

                            def persist_artifacts():
                                begin=time.monotonic();errors={}
                                for name,data,limit in artifacts:
                                    try:
                                        if data is None:raise ValueError('Extraction/size limit exceeded')
                                        bundle.write(name,data,limit)
                                    except MemoryError:raise
                                    except Exception as exc:errors[name]=type(exc).__name__
                                return errors,(time.monotonic()-begin)*1000
                            if artifacts:
                                failures,duration=await self._io(persist_artifacts)
                                result['errors'].update(failures);timings['artifact_persistence_ms']=duration
                                for _name,kind in failures.items():diagnostics.record_failure('artifact_extraction',kind)
                                if extraction_truncated:
                                    result['errors']['extraction']='DOM/text truncated by configured limit'
                                    diagnostics.record_failure('artifact_extraction','ConfiguredLimit')
                            if image is not None:
                                return_duration=[0.]
                                def persist_image():
                                    begin=time.monotonic()
                                    try:bundle.write('screenshot.png',image,config['max_screenshot_bytes'])
                                    finally:return_duration[0]=(time.monotonic()-begin)*1000
                                try:await self._io(persist_image)
                                except Exception as exc:error('screenshot.png',exc)
                                finally:timings['artifact_persistence_ms']=timings.get('artifact_persistence_ms',0)+return_duration[0]
                        result['final_url']=getattr(broker,'last_navigation_url',None) or page.url
                        if browser_url_class(result['final_url']) in {'http','https'}:target(result['final_url'])
                    finally:
                        cleanup_started=time.monotonic()
                        for emitter,event,handler in reversed(locals().get('listeners',[])):
                            try:
                                remover=getattr(emitter,'remove_listener',None) or getattr(emitter,'off',None)
                                if remover:remover(event,handler)
                            except Exception:pass
                        page_close_started=time.monotonic()
                        page_closer=getattr(page,'close',None) if page is not None else None
                        page_is_closed=getattr(page,'is_closed',lambda:False)() if page is not None else True
                        if page_closer and not page_is_closed:
                            try:await asyncio.wait_for(page_closer(),1.0)
                            except Exception as exc:
                                error('cleanup',exc)
                                diagnostics.set_cleanup(cleanup_error_class=safe_class_name(exc))
                        diagnostics.set_cleanup(page_close_ms=(time.monotonic()-page_close_started)*1000)
                        unroute_started=time.monotonic()
                        if tracker is not None:
                            drained=await tracker.drain(context,timeout=2.0,cancel_timeout=.5)
                            if drained.get('still_pending'):
                                result['errors']['cleanup']='PendingRouteTasks'
                                diagnostics.record_failure('browser_cleanup','PendingRouteTasks')
                                diagnostics.set_cleanup(cleanup_error_class='PendingRouteTasks')
                        # Playwright exposes route_web_socket() but no unroute_web_socket().
                        # Closing this fresh context ends that handler after tracked callbacks drain.
                        context_close_started=time.monotonic()
                        try:
                            await asyncio.wait_for(context.close(),2.0)
                            context_closed=True
                            diagnostics.set_cleanup(websocket_routes_ended_by_context_close=True)
                        except Exception as exc:
                            error('cleanup',exc)
                            diagnostics.set_cleanup(cleanup_error_class=safe_class_name(exc),
                                websocket_routes_ended_by_context_close=False)
                        diagnostics.set_cleanup(context_close_ms=(time.monotonic()-context_close_started)*1000)
                        diagnostics.set_cleanup(unroute_wait_ms=(time.monotonic()-unroute_started)*1000,
                                               route_drain_ms=(time.monotonic()-cleanup_started)*1000)
        except asyncio.CancelledError:
            result['cancelled']=True;result['errors']['interrupted']='Cancelled during capture'
            diagnostics.record_failure('capture','CancelledError',reason='request_cancelled')
        except TimeoutError:
            result['timed_out']=True;result['errors']['timeout']='Capture/URL deadline exceeded'
            diagnostics.record_failure('capture','TimeoutError',reason='request_timeout')
        except MemoryError:
            if not tolerate_memory_error:raise
            result['timed_out']=True;result['errors']['memory']='MemoryError'
            diagnostics.record_failure('capture','MemoryError',reason='request_timeout')
        except Exception as exc:
            error('capture',exc)
        finally:
            if 'setup' in locals() and 'context_setup_ms' not in timings:phase('context_setup_ms',setup)
            if broker and broker.errors:result['errors']['resources']=list(broker.errors)
            cleanup=time.monotonic()
            if context and not context_closed:
                try:
                    await asyncio.wait_for(context.close(),3)
                    context_closed=True
                    diagnostics.set_cleanup(websocket_routes_ended_by_context_close=True,
                                            context_close_ms=(time.monotonic()-cleanup)*1000)
                except Exception as exc:error('cleanup',exc)
            if context:
                self.contexts.discard(context);self.active-=1
                phase('cleanup_ms',cleanup)
        result['elapsed']=round(time.monotonic()-started,6)
        if len(bundle.files)==4 and not result['errors'] and result['navigation_success']:status='SUCCESS'
        elif bundle.files:status='PARTIAL'
        elif result['timed_out']:status='TIMEOUT'
        else:status='FAILED'
        result['capture_status']=status
        inspection=time.monotonic()
        try:result['evidence_quality']=await self._io(evidence_quality,bundle,result,config)
        except asyncio.CancelledError:
            result['cancelled']=True
            result['evidence_quality']={'inspection_unavailable':'cancelled'}
        except MemoryError:
            if not tolerate_memory_error:raise
            result['timed_out']=True;result['errors']['memory']='MemoryError'
            result['evidence_quality']={'inspection_unavailable':'memory'}
            diagnostics.record_failure('screenshot','MemoryError',reason='request_timeout')
        finally:
            diagnostics.set_render(screenshot_diagnostics_ms=(time.monotonic()-inspection)*1000)
        quality=result.get('evidence_quality',{})
        image_diag=quality.pop('screenshot_diagnostics',{}) if isinstance(quality,dict) else {}
        render_snapshot=diagnostics.snapshot().get('render',{})
        screenshot_values=dict(image_diag)
        screenshot_values.update(screenshot_timestamp=render_snapshot.get('screenshot_started_at'),
            screenshot_completed_at=render_snapshot.get('screenshot_completed_at'),
            screenshot_bytes=bundle.sizes.get('screenshot.png',0),
            screenshot_missing=not bool(bundle.sizes.get('screenshot.png')),
            screenshot_suspicious_loading=bool(render_snapshot.get('loader_indicator_count',0)))
        diagnostics.set_screenshot(**screenshot_values)
        result['review_ready']=result['review_ready'] and result['capture_status']=='SUCCESS'
        bundle.discard_empty()
        result['capture_diagnostics']=diagnostics.snapshot()
        return result
