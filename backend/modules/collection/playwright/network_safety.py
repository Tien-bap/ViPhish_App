"""Pinned public DNS and peer verification for the isolated Chromium broker."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import sys

import aiohttp
from aiohttp.abc import AbstractResolver

from backend.modules.collection.live_check.target import UnsafeTarget, public_ip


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
    """Run libc DNS in a disposable subprocess so cancellation always reaps it."""

    async def resolve(self, host, port=0, family=socket.AF_UNSPEC):
        env = dict(os.environ)
        env.pop("URLSCAN_API_KEY", None)
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-I", "-S", "-B", "-c", DNS_SCRIPT,
            host, str(port), str(int(family)), stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, env=env,
        )
        try:
            output, _ = await process.communicate()
            if process.returncode:
                raise socket.gaierror(socket.EAI_FAIL, "DNS helper failed")
            data = json.loads(output)
            if "error" in data:
                raise socket.gaierror(data["error"], "DNS lookup failed")
            return [dict(hostname=host, host=ip, port=returned_port, family=af,
                         proto=proto, flags=socket.AI_NUMERICHOST)
                    for af, proto, ip, returned_port in data["addresses"]]
        finally:
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()

    async def close(self):
        return None


class PublicResolver(AbstractResolver):
    def __init__(self, delegate=None):
        self.delegate = delegate or ProcessResolver()

    async def resolve(self, host, port=0, family=socket.AF_UNSPEC):
        answers = await self.delegate.resolve(host, port, family)
        if not answers:
            raise socket.gaierror(socket.EAI_NONAME, "DNS returned no addresses")
        for answer in answers:
            public_ip(answer["host"])
        return answers

    async def close(self):
        await self.delegate.close()


def safe_socket(address_info):
    family, kind, protocol, _, address = address_info
    public_ip(address[0])
    return socket.socket(family, kind, protocol)


def verify_peer(transport, addresses):
    peer = transport.get_extra_info("peername")
    if not peer:
        raise UnsafeTarget("Connected peer unavailable")
    actual = public_ip(peer[0])
    expected = {public_ip(address[4][0]) for address in addresses}
    if actual not in expected:
        raise UnsafeTarget("Connected peer differs from validated numeric destinations")


class SecureConnector(aiohttp.TCPConnector):
    async def _wrap_create_connection(self, *args, addr_infos, **kwargs):
        for address in addr_infos:
            public_ip(address[4][0])
        transport, protocol = await super()._wrap_create_connection(
            *args, addr_infos=addr_infos, **kwargs
        )
        try:
            verify_peer(transport, addr_infos)
        except BaseException:
            transport.close()
            raise
        return transport, protocol
