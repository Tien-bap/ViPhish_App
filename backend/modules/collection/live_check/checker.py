"""Header-only async GET with validated numeric destinations and verified peers.

No response.read/text/json(), no automatic redirects, proxy env, or disabled TLS.
Total deadline includes DNS, per-host pacing/semaphores, socket and all redirects.
"""
import asyncio
import errno
import ipaddress
import json
import os
import sys
import socket
import ssl
import time
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from urllib.parse import urljoin,urlsplit

import aiohttp
from aiohttp.abc import AbstractResolver
from .settings import normalize

STATUSES=('LIVE','DEAD','BLOCKED','TIMEOUT','UNKNOWN','UNSAFE')
REDIRECTS={301,302,303,307,308}


def now():
    """UTC timestamp helper independent of the removed legacy database layer."""
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')


class UnsafeTarget(ValueError):
    pass


def public_ip(value):
    try:
        ip=ipaddress.ip_address(value)
    except ValueError:
        raise UnsafeTarget('Destination is not a numeric IP') from None
    if (not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified
        or getattr(ip,'ipv4_mapped',None) or getattr(ip,'sixtofour',None) or getattr(ip,'teredo',None)):
        raise UnsafeTarget('Nonpublic or transition IP rejected')
    if ip.version==6 and any(ip in ipaddress.ip_network(n) for n in ('64:ff9b::/96','64:ff9b:1::/48')):
        raise UnsafeTarget('NAT64 destination rejected')
    if str(ip)=='168.63.129.16':
        raise UnsafeTarget('Cloud platform endpoint rejected')
    return ip


def target(url):
    if not isinstance(url,str) or not url or any(ord(c)<=32 or ord(c)==127 for c in url) or '\\' in url:
        raise UnsafeTarget('Invalid URL characters')
    try:
        p=urlsplit(url)
        if p.scheme.lower() not in ('http','https') or not p.hostname or p.username is not None or p.password is not None:
            raise UnsafeTarget('Only HTTP(S) URLs without credentials allowed')
        host=p.hostname.encode('idna').decode('ascii').lower().rstrip('.')
        port=p.port or (443 if p.scheme.lower()=='https' else 80)
        if not 1<=port<=65535 or '%' in host:
            raise UnsafeTarget('Invalid hostname or port')
    except (ValueError,UnicodeError) as exc:
        raise UnsafeTarget('Invalid URL authority') from exc
    try:
        literal=ipaddress.ip_address(host)
    except ValueError:
        literal=None
    if literal is not None:
        public_ip(host)
    elif ('.' not in host or host=='localhost' or host.endswith(('.localhost','.local','.internal','.localdomain','.lan','.home'))
          or host in {'metadata.goog','metadata.google.internal','instance-data.ec2.internal'}):
        raise UnsafeTarget('Local/metadata hostname rejected')
    return host,port


DNS_SCRIPT = r"""
import json,socket,sys
try:
    rows=socket.getaddrinfo(sys.argv[1],int(sys.argv[2]),family=int(sys.argv[3]),type=socket.SOCK_STREAM)
    if len(rows)>128: raise socket.gaierror(socket.EAI_FAIL,'Too many addresses')
    print(json.dumps({'addresses':[[r[0],r[2],r[4][0],r[4][1]] for r in rows]}))
except socket.gaierror as exc:
    print(json.dumps({'error':exc.errno}))
"""


class ProcessResolver(AbstractResolver):
    """Cancellable system DNS without abandoned default-executor DNS threads.

    A short-lived isolated Python process runs libc getaddrinfo. On a DNS/connect
    or URL deadline it is killed and reaped before returning, including on Ctrl+C.
    This keeps asyncio.run() shutdown from waiting for a stuck resolver thread.
    """
    async def resolve(self,host,port=0,family=socket.AF_UNSPEC):
        env=dict(os.environ);env.pop('URLSCAN_API_KEY',None)
        process=await asyncio.create_subprocess_exec(sys.executable,'-I','-S','-B','-c',DNS_SCRIPT,
            host,str(port),str(int(family)),stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL,env=env)
        try:
            output,_=await process.communicate()
            if process.returncode:raise socket.gaierror(socket.EAI_FAIL,'DNS helper failed')
            data=json.loads(output)
            if 'error' in data:raise socket.gaierror(data['error'],'DNS lookup failed')
            return [dict(hostname=host,host=ip,port=returned_port,family=af,proto=proto,
                         flags=socket.AI_NUMERICHOST) for af,proto,ip,returned_port in data['addresses']]
        finally:
            if process.returncode is None:
                try:process.kill()
                except ProcessLookupError:pass
                await process.wait()

    async def close(self):pass


class PublicResolver(AbstractResolver):
    def __init__(self, delegate=None):
        self.delegate=delegate or ProcessResolver()

    async def resolve(self,host,port=0,family=socket.AF_UNSPEC):
        answers=await self.delegate.resolve(host,port,family)
        if not answers:
            raise socket.gaierror(socket.EAI_NONAME,'DNS returned no addresses')
        # Reject mixed public/private responses too; connector receives only numeric safe IPs.
        for answer in answers:public_ip(answer['host'])
        return answers

    async def close(self):
        await self.delegate.close()


def safe_socket(address_info):
    family,kind,protocol,_,address=address_info
    public_ip(address[0])
    return socket.socket(family,kind,protocol)


def verify_peer(transport,addresses):
    peer=transport.get_extra_info('peername')
    if not peer:
        raise UnsafeTarget('Connected peer unavailable')
    actual=public_ip(peer[0])
    expected={public_ip(a[4][0]) for a in addresses}
    if actual not in expected:
        raise UnsafeTarget('Connected peer differs from validated numeric destinations')


class SecureConnector(aiohttp.TCPConnector):
    async def _wrap_create_connection(self,*args,addr_infos,**kwargs):
        for address in addr_infos:public_ip(address[4][0])
        transport,protocol=await super()._wrap_create_connection(*args,addr_infos=addr_infos,**kwargs)
        try:
            verify_peer(transport,addr_infos)
        except BaseException:
            transport.close()
            raise
        return transport,protocol


class HostLimiter:
    def __init__(self,concurrency,interval):
        self.concurrency,self.interval=concurrency,interval
        self.hosts={}

    @asynccontextmanager
    async def slot(self,host):
        # One semaphore per canonical hostname, irrespective of scheme or destination port.
        # Runner prunes expired entries between batches, bounding bookkeeping memory.
        state=self.hosts.setdefault(host,[asyncio.Semaphore(self.concurrency),asyncio.Lock(),0.])
        async with state[0]:
            async with state[1]:
                wait=max(0,state[2]-time.monotonic())
                if wait:await asyncio.sleep(wait)
                state[2]=time.monotonic()+self.interval
            yield


def classify(status):
    if 200<=status<300:return 'LIVE'
    if status in (401,403,407,429,451):return 'BLOCKED'
    if status in (404,410):return 'DEAD'
    return 'UNKNOWN'


def exception_status(exc):
    if isinstance(exc,UnsafeTarget):return 'UNSAFE'
    if isinstance(exc,(TimeoutError,asyncio.TimeoutError)):return 'TIMEOUT'
    if isinstance(exc,(ssl.SSLError,aiohttp.ClientSSLError,aiohttp.ClientConnectorCertificateError)):
        return 'UNKNOWN'
    underlying=getattr(exc,'os_error',exc)
    if isinstance(underlying,socket.gaierror) and underlying.errno in (socket.EAI_NONAME,getattr(socket,'EAI_NODATA',socket.EAI_NONAME)):
        return 'DEAD'
    if isinstance(underlying,OSError) and underlying.errno in (errno.ECONNREFUSED,errno.ENETUNREACH,errno.EHOSTUNREACH):
        return 'DEAD'
    return 'UNKNOWN'


class HTTPChecker:
    def __init__(self,config,*,connector_factory=None,resolver=None):
        self.config=normalize(config)
        config=self.config
        self.request_slots=asyncio.Semaphore(config['max_concurrency'])
        # Injection is Python-only for loopback test fixtures; CLI never accepts unsafe bypasses.
        self.connector_factory=connector_factory or SecureConnector
        self.resolver=resolver
        self.session=None
        self.limiter=HostLimiter(config['per_host_concurrency'],config['per_host_interval'])

    async def __aenter__(self):
        c=self.config
        resolver=self.resolver or PublicResolver()
        self.active_resolver=resolver
        connector=self.connector_factory(resolver=resolver,use_dns_cache=False,force_close=True,
            limit=c['max_concurrency'],limit_per_host=c['per_host_concurrency'],
            ssl=ssl.create_default_context(),socket_factory=safe_socket)
        timeout=aiohttp.ClientTimeout(total=None,connect=c['connect_timeout'],sock_connect=c['connect_timeout'],sock_read=c['read_timeout'])
        self.session=aiohttp.ClientSession(connector=connector,timeout=timeout,trust_env=False,
            auto_decompress=False,read_bufsize=1024,max_line_size=8190,max_field_size=8190,
            headers={'User-Agent':'ViPhish-HTTP-Live-Check/1.0','Accept':'*/*','Accept-Encoding':'identity','Connection':'close'})
        return self

    async def __aexit__(self,*exc):
        if self.session is not None:await self.session.close()
        await self.active_resolver.close()

    async def _headers(self,url):
        host,_=target(url)
        async with self.limiter.slot(host):
            async with self.request_slots:
                response=await self.session.get(url,allow_redirects=False,read_until_eof=False)
                try:
                    return response.status,response.headers.get('Location')
                finally:
                    response.close() # Never consume the body; close also on redirect/error.

    async def check(self,url_id,url):
        started=time.monotonic()
        result=dict(url_id=url_id,http_status=None,live_status='UNKNOWN',final_url=url,
                    response_time=0.,redirect_count=0,checked_at=None,error_reason=None)
        seen={url};retries=0
        try:
            async with asyncio.timeout(self.config['total_timeout']):
                while True:
                    target(result['final_url']) # Enforce policy even for injected HTTP test transports.
                    try:
                        status,location=await self._headers(result['final_url'])
                    except Exception as exc:
                        kind=exception_status(exc)
                        if kind in ('TIMEOUT','UNKNOWN') and retries<self.config['retry']:
                            retries+=1
                            continue
                        raise
                    if type(status) is not int or not 100<=status<=599:
                        # Retain the diagnostic without violating SQLite's HTTP
                        # status constraint or failing an otherwise saved job.
                        result['http_status']=None
                        result['error_reason']='Unresolved HTTP status '+str(status)
                        break
                    result['http_status']=status
                    if status in REDIRECTS and location:
                        if result['redirect_count']>=self.config['max_redirects']:
                            result['error_reason']='Redirect limit exceeded'
                            break
                        next_url=urljoin(result['final_url'],location)
                        if next_url in seen:
                            result['error_reason']='Redirect loop'
                            break
                        seen.add(next_url)
                        result['final_url']=next_url
                        result['redirect_count']+=1
                        result['http_status']=None
                        continue
                    if status>=500 and retries<self.config['retry']:
                        retries+=1
                        continue
                    result['live_status']=classify(status)
                    if result['live_status']=='UNKNOWN':result['error_reason']='Unresolved HTTP status '+str(status)
                    break
        except Exception as exc:
            result['live_status']=exception_status(exc)
            # No raw transport exception/URL credentials are printed or stored as errors.
            result['error_reason']=type(exc).__name__+': '+result['live_status']
        # CancelledError inherits BaseException: cancellation never produces a fake result row.
        result['response_time']=round(time.monotonic()-started,6)
        result['checked_at']=now()
        return result
