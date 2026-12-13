"""Chromium has no network namespace egress. Python fulfills allowed web requests.

All real network connections use the existing pinned/public connector and TLS.
No automatic redirects, decompression, cookie jar, proxy environment, or POSTs.
Limits apply to subresources too. This is additional defense to mandatory browser
network isolation, not a claim that request interception alone contains Chromium.
"""
import asyncio
import contextvars
import os
from pathlib import Path
import shutil
import sys
import threading
from urllib.parse import urljoin,urlsplit

import aiohttp
from backend.modules.collection.live_check.target import UnsafeTarget, target
from .network_safety import PublicResolver, SecureConnector
from .diagnostics import BrokerFailure,CaptureDiagnostics,classify_exception,resource_type,safe_class_name
from .safe_storage import redact_url
from .streaming import fetch_streaming


async def verify_isolation():
    if not sys.platform.startswith('linux') or shutil.which('unshare') is None:
        raise RuntimeError('Chromium requires Linux user+network namespaces; use an isolated container/VM')
    script="""import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.settimeout(.2)
try:s.connect(('1.1.1.1',443))
except OSError:sys.exit(0)
else:sys.exit(1)
finally:s.close()
"""
    # No host request: numeric test socket exists only inside the new empty network namespace.
    p=await asyncio.create_subprocess_exec('unshare','--user','--map-current-user','--net',
        sys.executable,'-I','-S','-c',script,stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.PIPE)
    try:
        _,_=await asyncio.wait_for(p.communicate(),5)
    except BaseException:
        if p.returncode is None:p.kill();await p.wait()
        raise
    if p.returncode:
        raise RuntimeError('Browser network isolation unavailable; no collection started. Use a container/VM allowing isolated user+network namespaces.')


class Broker:
    def __init__(self,config):
        self.config=config;self.requests=0;self.bytes=0;self.decoded_bytes=0;self.decoded_produced_bytes=0
        self.errors=[];self.cache={};self.last_navigation_url=None
        self.last_navigation_redirect_chain=[];self._last_redirect_chain=[]
        self.last_navigation_error=None;self.last_navigation_phase=None;self.last_navigation_reason=None
        self.last_navigation_redirect_count=0;self.redirect_count=0
        self.diagnostics=CaptureDiagnostics();self._budget_lock=threading.RLock();self._encoded_reserved=0
        self._resource_type=contextvars.ContextVar(f'broker_resource_type_{id(self)}',default='other')
        self._route_sequence=contextvars.ContextVar(f'broker_route_sequence_{id(self)}',default=None)
        self._request_destination=contextvars.ContextVar(f'broker_request_destination_{id(self)}',default='empty')
        # Transient Playwright Request identity lets requestfailed retain the Broker's
        # fixed reason without persisting URLs or colliding concurrent requests to the
        # same URL. Hints are consumed immediately and capped at 128 entries.
        self._browser_abort_hints={}
        self.slots=asyncio.Semaphore(8)
        self.session=None

    def attach_diagnostics(self,diagnostics):
        if isinstance(diagnostics,CaptureDiagnostics):self.diagnostics=diagnostics

    def error(self,error,*,kind=None,record=False):
        if isinstance(error,BrokerFailure):
            reason=error.reason;exception_class=error.exception_class
        elif isinstance(error,BaseException):
            reason,exception_class=classify_exception(error)
        else:
            # Only known, fixed policy notices are accepted; arbitrary strings are never persisted.
            text=str(error)
            if text=='WebSocket blocked':
                reason='websocket_blocked'
                self.diagnostics.record_request_rejection(reason,kind='websocket',exception_class='PolicyBlocked')
            elif text=='Redirected dynamic navigation; render origin differs':
                reason='redirect_policy'
                self.diagnostics.warning('dynamic_navigation_redirect_origin_mismatch')
            elif text=='Content decoding rejected':reason='unsupported_encoding'
            else:reason='unknown_error'
            exception_class=None
        event={'reason':reason,'exception_class':safe_class_name(exception_class),
               'resource_type':resource_type(kind or self._resource_type.get())}
        if len(self.errors)<50:self.errors.append(event)
        if record:self.diagnostics.record_request_rejection(reason,kind=kind or self._resource_type.get(),exception_class=exception_class)

    def begin_upstream_request(self,kind=None):
        return self.diagnostics.begin_upstream(kind or self._resource_type.get(),self._route_sequence.get(),
                                               self._request_destination.get())

    def take_browser_abort_hint(self,request):
        if request is None:return None
        return self._browser_abort_hints.pop(id(request),None)

    def consume_request_budget(self):
        with self._budget_lock:
            self.requests+=1
            return self.requests>int(self.config['max_requests'])

    def encoded_capacity_remaining(self):
        with self._budget_lock:
            return max(0,int(self.config['max_page_network_bytes'])-self.bytes-self._encoded_reserved)

    def reserve_encoded_chunk(self,request,chunk_size):
        with self._budget_lock:
            resource_remaining=int(self.config['max_resource_bytes'])-request.encoded_received_bytes
            page_remaining=int(self.config['max_page_network_bytes'])-self.bytes-self._encoded_reserved
            if resource_remaining<=0:return 0,'resource_encoded_cap'
            if page_remaining<=0:return 0,'page_encoded_cap'
            allowed=min(int(chunk_size),resource_remaining,page_remaining)
            self._encoded_reserved+=allowed
            return allowed,None

    def commit_encoded_chunk(self,request,reserved,chunk):
        length=len(chunk)
        with self._budget_lock:
            self._encoded_reserved=max(0,self._encoded_reserved-int(reserved))
            if length>reserved:
                raise RuntimeError('Broker stream exceeded reserved encoded capacity')
            self.bytes+=length
            self.diagnostics.record_encoded_received(request,length)

    def release_encoded_chunk(self,reserved):
        with self._budget_lock:self._encoded_reserved=max(0,self._encoded_reserved-int(reserved))

    def account_decoded_chunk(self,request,chunk):
        length=len(chunk)
        with self._budget_lock:
            self.decoded_produced_bytes+=length
            self.diagnostics.record_decoded_produced(request,length)
            if self.decoded_bytes+length>int(self.config['max_page_network_bytes']):
                return 'page_decoded_cap'
            self.decoded_bytes+=length
            return None

    async def __aenter__(self):
        self.resolver=PublicResolver()
        # Reuse verified sockets only inside this page's broker. Each new socket
        # still validates DNS/numeric peer/TLS; contexts and sessions never cross pages.
        connector=SecureConnector(resolver=self.resolver,use_dns_cache=False,force_close=False,limit=8,
                                  limit_per_host=2)
        timeout=aiohttp.ClientTimeout(
            total=float(self.config.get('broker_request_total_timeout',10)),
            connect=float(self.config.get('broker_connect_timeout',5)),
            sock_read=float(self.config.get('broker_read_timeout',5)),
        )
        self.session=aiohttp.ClientSession(connector=connector,trust_env=False,auto_decompress=False,
            cookie_jar=aiohttp.DummyCookieJar(),timeout=timeout)
        return self

    async def __aexit__(self,*exc):
        if self.session:await self.session.close()
        await self.resolver.close()
        self._browser_abort_hints.clear()

    async def fetch(self,url,method,headers):
        try:return await fetch_streaming(self,url,method,headers,target)
        except BrokerFailure as exc:
            # Preserve the existing direct-fetch policy exception contract while keeping
            # its sanitized taxonomy event in diagnostics.
            if exc.reason=='ssrf_policy':
                cause=exc.__cause__
                while cause is not None and not isinstance(cause,UnsafeTarget):cause=cause.__cause__
                if isinstance(cause,UnsafeTarget):
                    try:cause._viphish_diagnostics_recorded=exc.recorded
                    except Exception:pass
                    raise cause from exc
            raise

    async def follow(self,url,method,headers):
        seen=set();headers=dict(headers);chain=[]
        for hop in range(6):
            try:target(url)
            except Exception as exc:
                reason='redirect_policy' if hop else 'ssrf_policy'
                raise BrokerFailure(reason,exception_class=type(exc).__name__) from exc
            if url in seen:raise BrokerFailure('redirect_policy',exception_class='RedirectLoop')
            chain.append(redact_url(url))
            seen.add(url)
            status,response_headers,body=await self.fetch(url,method,headers)
            location=next((v for k,v in response_headers.items() if k.lower()=='location'),None)
            if status not in (301,302,303,307,308) or not location:
                self._last_redirect_chain=chain
                return url,status,response_headers,body
            destination=urljoin(url,location)
            try:target(destination)
            except Exception as exc:raise BrokerFailure('redirect_policy',exception_class=type(exc).__name__) from exc
            self.redirect_count+=1;self.diagnostics.record_redirect()
            if urlsplit(url).netloc!=urlsplit(destination).netloc:
                headers={k:v for k,v in headers.items() if k.lower() not in ('cookie','referer','origin')}
            url=destination
        raise BrokerFailure('redirect_policy',exception_class='RedirectLimitExceeded')

    async def navigation(self,url,headers):
        self.last_navigation_error=None;self.last_navigation_phase=None;self.last_navigation_reason=None
        redirects_before=self.redirect_count
        token_type=self._resource_type.set('document')
        try:
            final,status,response_headers,body=await self.follow(url,'GET',headers)
            self.last_navigation_redirect_chain=list(self._last_redirect_chain)
            self.cache[final]=(status,response_headers,body)
            self.last_navigation_url=final
            self.last_navigation_redirect_count=self.redirect_count-redirects_before
            return final
        except Exception as exc:
            reason,exception_class=classify_exception(exc)
            self.last_navigation_error=exception_class
            self.last_navigation_reason=reason
            self.last_navigation_redirect_count=self.redirect_count-redirects_before
            if reason=='connect_timeout':self.last_navigation_phase='connect'
            elif reason=='read_timeout':self.last_navigation_phase='read'
            else:self.last_navigation_phase=reason
            self.error(exc,kind='document')
            if not ((isinstance(exc,BrokerFailure) and exc.recorded) or getattr(exc,'_viphish_diagnostics_recorded',False)):
                self.diagnostics.record_request_rejection(reason,kind='document',exception_class=exception_class)
            raise
        finally:self._resource_type.reset(token_type)

    async def route(self,route):
        request_type=getattr(route.request,'resource_type','other')
        token_type=self._resource_type.set(request_type)
        request_headers=getattr(route.request,'headers',{}) or {}
        destination=next((value for key,value in request_headers.items() if str(key).lower()=='sec-fetch-dest'),'empty')
        token_destination=self._request_destination.set(destination)
        route_sequence=self.diagnostics.begin_route(request_type)
        token_route=self._route_sequence.set(route_sequence)
        response_bytes=0
        try:
            request=route.request
            cached=self.cache.pop(request.url,None) if request.method=='GET' else None
            if cached:
                final=request.url;status,headers,body=cached
            else:
                final,status,headers,body=await self.follow(request.url,request.method,request.headers)
            response_bytes=len(body)
            if request.is_navigation_request() and request.frame.parent_frame is None:
                self.last_navigation_url=final
                if final!=request.url:self.error('Redirected dynamic navigation; render origin differs')
            await route.fulfill(status=status,headers=headers,body=body)
            self.diagnostics.record_fulfilled(response_bytes)
            return 'fulfilled'
        except asyncio.CancelledError:raise
        except Exception as exc:
            reason,exception_class=classify_exception(exc)
            self.error(exc,kind=request_type)
            if not ((isinstance(exc,BrokerFailure) and exc.recorded) or getattr(exc,'_viphish_diagnostics_recorded',False)):
                self.diagnostics.record_request_rejection(reason,kind=request_type,exception_class=exception_class)
            self.diagnostics.record_route_rejected(response_bytes)
            request=getattr(route,'request',None)
            if request is not None:
                if len(self._browser_abort_hints)>=128:
                    self._browser_abort_hints.pop(next(iter(self._browser_abort_hints)))
                self._browser_abort_hints[id(request)]=reason
            try:await route.abort('blockedbyclient')
            except Exception:pass
            return 'rejected'
        finally:
            self._route_sequence.reset(token_route);self._request_destination.reset(token_destination)
            self._resource_type.reset(token_type)


def browser_launch_options(playwright):
    env=dict(os.environ)
    for key in tuple(env):
        if 'proxy' in key.lower() or key=='URLSCAN_API_KEY':env.pop(key,None)
    env['VIPHISH_CHROMIUM_EXECUTABLE']=playwright.chromium.executable_path
    return dict(headless=True,chromium_sandbox=True,executable_path=str(Path(__file__).with_name('isolate_browser.sh')),
                env=env,args=['--disable-background-networking','--disable-quic',
                              '--force-webrtc-ip-handling-policy=disable_non_proxied_udp','--js-flags=--max-old-space-size=128'])
