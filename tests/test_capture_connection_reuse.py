"""Native Broker socket reuse and isolation with a loopback-only DNS fixture."""
import asyncio
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
from pathlib import Path
import socket
import threading
import unittest
from unittest.mock import patch

import aiohttp
from aiohttp.abc import AbstractResolver
from backend.modules.collection.playwright import network
from backend.modules.collection.live_check.target import UnsafeTarget

class BrokerReuseTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.calls=[];owner=self
        class Site(BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*args):pass
            def do_GET(self):
                owner.calls.append((self.path,self.client_address,self.headers.get('Cookie'),self.headers.get('Origin'),self.headers.get('Referer')))
                redirect=self.path=='/redirect';body=b'x'*2048 if self.path=='/large' else b'fixture'
                self.send_response(302 if redirect else 200)
                if redirect:self.send_header('Location',f'http://other.fixture.example:{owner.server.server_port}/final')
                self.send_header('Set-Cookie','hidden=never-forwarded');self.send_header('Content-Length',str(len(body)))
                if self.path=='/close':self.send_header('Connection','close')
                self.end_headers()
                try:self.wfile.write(body)
                except (BrokenPipeError,ConnectionResetError):pass
        self.server=ThreadingHTTPServer(('127.0.0.1',0),Site);self.server.daemon_threads=True
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        class LocalResolver(AbstractResolver):
            async def resolve(self,host,port=0,family=socket.AF_INET):
                if host not in ('fixture.example','other.fixture.example'):raise AssertionError('External DNS prohibited')
                return [dict(hostname=host,host='127.0.0.1',port=port,family=socket.AF_INET,proto=socket.IPPROTO_TCP,flags=socket.AI_NUMERICHOST)]
            async def close(self):pass
        self.connector=patch.object(network,'SecureConnector',aiohttp.TCPConnector);self.resolver=patch.object(network,'PublicResolver',LocalResolver)
        self.connector.start();self.resolver.start()
        self.config=json.loads(Path('backend/modules/collection/playwright/config.json').read_text())
        self.base=f'http://fixture.example:{self.server.server_port}'

    async def asyncTearDown(self):
        self.resolver.stop();self.connector.stop()
        await asyncio.to_thread(self.server.shutdown);self.server.server_close();self.thread.join(3)

    async def test_reuse_within_page_but_no_cookie_or_session_reuse_between_pages(self):
        async with network.Broker(self.config) as page:
            self.assertEqual(page.session.timeout.connect,10)
            self.assertEqual(page.session.timeout.sock_read,10)
            self.assertEqual(page.session.timeout.total,20)
            await page.fetch(self.base+'/first','GET',{'Cookie':'explicit=first'})
            await page.fetch(self.base+'/second','GET',{})
            self.assertEqual(self.calls[0][1],self.calls[1][1])
            self.assertEqual([c[2] for c in self.calls],['explicit=first',None])
        async with network.Broker(self.config) as page:
            await page.fetch(self.base+'/new-page','GET',{})
            self.assertNotEqual(self.calls[-1][1],self.calls[0][1]);self.assertIsNone(self.calls[-1][2])

    async def test_close_redirect_and_budget_policies_remain_enforced(self):
        async with network.Broker(self.config) as page:
            self.assertEqual((await page.fetch(self.base+'/close','GET',{}))[0],200)
            self.assertEqual((await page.fetch(self.base+'/next','GET',{}))[0],200)
            self.assertNotEqual(self.calls[0][1],self.calls[1][1])
            final,status,_,_=await page.follow(self.base+'/redirect','GET',{'Cookie':'private=yes','Origin':self.base,'Referer':self.base})
            self.assertEqual(status,200);self.assertIn('other.fixture.example',final)
            self.assertEqual(self.calls[-1][2:],(None,None,None))
            with self.assertRaises(UnsafeTarget):await page.fetch(f'http://127.0.0.1:{self.server.server_port}/','GET',{})
            with self.assertRaises(ValueError):await page.fetch(self.base+'/','POST',{})
        async with network.Broker(dict(self.config,max_page_network_bytes=1024)) as page:
            with self.assertRaisesRegex(ValueError,'budget'):await page.fetch(self.base+'/large','GET',{})
