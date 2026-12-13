"""Bounded streaming HTTP content decoding used by the Playwright Network Broker."""
from __future__ import annotations

import asyncio
from typing import Any

from backend.modules.collection.live_check.target import UnsafeTarget
from .diagnostics import BrokerFailure,classify_exception,encoding_bucket
from .streaming_decoder import (
    StreamingDecodeError, StreamingEntityDecoder, normalize_content_encoding,
)


async def fetch_streaming(broker: Any, url: str, method: str, headers: dict[str, str], target) -> tuple[int, dict, bytes]:
    """Fetch and bounded-decode one response without buffering encoded bodies.

    `broker.bytes` tracks encoded entity bytes for the page; `decoded_bytes`
    tracks bytes delivered to Chromium. Each has its own page cap, and each
    entity has both encoded-input and decoded-output caps.
    """
    attempt=broker.begin_upstream_request()
    failure_reason=None;failure_class=None
    try:
        try:
            target(url)
        except UnsafeTarget as exc:
            raise BrokerFailure("ssrf_policy",exception_class=type(exc).__name__) from exc
        except Exception as exc:
            reason,kind=classify_exception(exc)
            raise BrokerFailure(reason,exception_class=kind) from exc
        if method not in ("GET","HEAD"):
            raise BrokerFailure("method_blocked",exception_class="ValueError")
        if broker.consume_request_budget():
            raise BrokerFailure("request_cap",exception_class="ValueError")

        allowed={key:value for key,value in headers.items()
                 if key.lower() in ("accept","accept-language","user-agent","cookie","referer","origin")}
        allowed["Accept-Encoding"]="identity"
        max_resource=int(broker.config["max_resource_bytes"])
        max_page=int(broker.config["max_page_network_bytes"])

        async with broker.slots:
            broker.diagnostics.mark_http_request_started(attempt)
            async with broker.session.request(method,url,headers=allowed,
                                              allow_redirects=False,read_until_eof=False) as response:
                raw_encoding=list(response.headers.getall("Content-Encoding",[]))
                coding_label=encoding_bucket(raw_encoding)
                attachment="attachment" in response.headers.get("Content-Disposition","").lower()
                broker.diagnostics.record_response_headers(
                    attempt,response.status,coding_label,
                    content_type=response.headers.get("Content-Type"),
                    content_length=response.content_length,attachment=attachment,
                    resource_cap_bytes=max_resource,page_cap_bytes=max_page)
                if attachment:
                    raise BrokerFailure("download_blocked",exception_class="ValueError")
                try:
                    coding=normalize_content_encoding(raw_encoding)
                except StreamingDecodeError as exc:
                    raise BrokerFailure("unsupported_encoding",exception_class=type(exc).__name__) from exc

                body_expected=response.status not in (301,302,303,307,308) and method!="HEAD"
                transformed=body_expected and coding in {"gzip","deflate"}
                if transformed and response.status==206:
                    raise BrokerFailure("unsupported_encoding",exception_class="ValueError")

                output=bytearray()
                encoded_length=response.content_length if body_expected else 0
                if encoded_length is not None and encoded_length>max_resource:
                    raise BrokerFailure("resource_encoded_cap",exception_class="ValueError")
                if encoded_length is not None and encoded_length>broker.encoded_capacity_remaining():
                    raise BrokerFailure("page_encoded_cap",exception_class="ValueError")
                decoder=StreamingEntityDecoder(coding,max_input_bytes=max_resource,max_output_bytes=max_resource)
                chunk_size=int(broker.config.get("broker_stream_chunk_bytes",16_384))
                if not 1<=chunk_size<=65_536:
                    raise BrokerFailure("unknown_error",exception_class="ValueError")
                while body_expected:
                    if encoded_length is not None and attempt.encoded_received_bytes>=encoded_length:
                        break
                    if encoded_length is None and response.content.at_eof():
                        break
                    read_size=chunk_size
                    if encoded_length is not None:
                        read_size=min(read_size,encoded_length-attempt.encoded_received_bytes)
                    allowed_bytes,capacity_reason=broker.reserve_encoded_chunk(attempt,read_size)
                    if capacity_reason:
                        raise BrokerFailure(capacity_reason,exception_class="ValueError")
                    try:
                        chunk=await response.content.read(allowed_bytes)
                    except BaseException:
                        broker.release_encoded_chunk(allowed_bytes)
                        raise
                    broker.commit_encoded_chunk(attempt,allowed_bytes,chunk)
                    if not chunk:
                        break
                    try:
                        page_remaining=max_page-broker.decoded_bytes
                        for decoded in decoder.feed(chunk,page_output_remaining=page_remaining):
                            page_reason=broker.account_decoded_chunk(attempt,decoded)
                            if page_reason:
                                raise BrokerFailure(page_reason,exception_class="ValueError")
                            output.extend(decoded)
                            if coding!="identity":await asyncio.sleep(0)
                    except StreamingDecodeError as exc:
                        reason=("page_decoded_cap" if "page byte" in exc.reason else
                                "resource_decoded_cap" if "resource byte" in exc.reason else "invalid_compression")
                        raise BrokerFailure(reason,exception_class=type(exc).__name__) from exc
                try:
                    decoder.finish(page_output_remaining=max_page-broker.decoded_bytes)
                except StreamingDecodeError as exc:
                    reason=("page_decoded_cap" if "page byte" in exc.reason else
                            "resource_decoded_cap" if "resource byte" in exc.reason else "invalid_compression")
                    raise BrokerFailure(reason,exception_class=type(exc).__name__) from exc

                body=bytes(output)
                excluded={"content-encoding","content-length","transfer-encoding","connection","content-disposition"}
                if transformed:
                    excluded.update({"content-md5","digest","content-digest","repr-digest","etag","content-range","accept-ranges"})
                response_headers={key:value for key,value in response.headers.items() if key.lower() not in excluded}
                if transformed:
                    vary=next((value for key,value in response.headers.items() if key.lower()=="vary"),None)
                    if vary:
                        remaining_vary=[part.strip() for part in vary.split(",") if part.strip().lower()!="accept-encoding"]
                        response_headers={key:value for key,value in response_headers.items() if key.lower()!="vary"}
                        if remaining_vary:response_headers["Vary"] = ", ".join(remaining_vary)
                return response.status,response_headers,body
    except asyncio.CancelledError as exc:
        failure_reason="request_cancelled";failure_class=type(exc).__name__
        raise
    except BrokerFailure as exc:
        failure_reason=exc.reason;failure_class=exc.exception_class or type(exc).__name__
        raise BrokerFailure(failure_reason,exception_class=failure_class,recorded=True) from exc
    except Exception as exc:
        failure_reason,failure_class=classify_exception(exc)
        raise BrokerFailure(failure_reason,exception_class=failure_class,recorded=True) from exc
    finally:
        broker.diagnostics.record_upstream_finished(attempt,reason=failure_reason,exception_class=failure_class)
