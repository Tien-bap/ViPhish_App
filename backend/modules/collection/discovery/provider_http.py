"""Small bounded HTTP client shared by public blacklist feed adapters."""
from dataclasses import dataclass
from time import sleep as _sleep
from urllib.error import HTTPError
from urllib.request import Request, build_opener

from .openphish import retry_after_seconds


USER_AGENT = 'ViPhish-Research-Collector/1.0 (+academic research)'
DEFAULT_TIMEOUT_SECONDS = 12
DEFAULT_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_RETRIES = 2
MAX_RETRY_WAIT_SECONDS = 8


class ProviderAPIError(RuntimeError):
    def __init__(self, code, *, status=None, retry_after=None, attempts=None, requests_used=None):
        super().__init__(code)
        self.code = code
        self.status = status
        self.retry_after = retry_after
        self.attempts = attempts
        self.requests_used = requests_used if requests_used is not None else attempts


@dataclass(frozen=True)
class APIResponse:
    status: int
    headers: object
    body: bytes
    attempts: int = 1


def header(headers, name):
    getter = getattr(headers, 'get', None)
    if callable(getter):
        value = getter(name)
        if value is not None:
            return value
        value = getter(name.lower())
        if value is not None:
            return value
    if isinstance(headers, dict):
        return next((value for key, value in headers.items()
                     if str(key).lower() == name.lower()), None)
    return None


def request_bytes(url, *, headers=None, timeout=DEFAULT_TIMEOUT_SECONDS,
                  max_bytes=DEFAULT_MAX_RESPONSE_BYTES, opener=None,
                  retries=MAX_RETRIES, sleep=_sleep):
    """Request one documented API resource with strict time/size/retry bounds."""
    request_headers = {'Accept': 'application/json', 'User-Agent': USER_AGENT}
    request_headers.update(headers or {})
    request = Request(url, headers=request_headers)
    client = opener or build_opener()
    for attempt in range(retries + 1):
        try:
            try:
                response = client.open(request, timeout=timeout)
            except HTTPError as exc:
                response = exc
            status = getattr(response, 'status', getattr(response, 'code', 0))
            response_headers = getattr(response, 'headers', {})
            if status == 304:
                return APIResponse(status, response_headers, b'',attempt+1)
            if status in (429, 500, 502, 503, 504):
                wait = retry_after_seconds(header(response_headers, 'Retry-After'))
                close = getattr(response, 'close', None)
                if callable(close):
                    close()
                if attempt < retries and (wait is None or wait <= MAX_RETRY_WAIT_SECONDS):
                    sleep(wait if wait is not None else min(0.5 * (2 ** attempt), 4))
                    continue
                raise ProviderAPIError('http_' + str(status), status=status,
                                       retry_after=wait,attempts=attempt+1,requests_used=attempt+1)
            if status != 200:
                close = getattr(response, 'close', None)
                if callable(close):
                    close()
                raise ProviderAPIError('http_' + str(status), status=status,attempts=attempt+1,requests_used=attempt+1)
            length = header(response_headers, 'Content-Length')
            if length:
                try:
                    if int(length) > max_bytes:
                        raise ProviderAPIError('response_too_large', status=status,attempts=attempt+1,requests_used=attempt+1)
                except ValueError:
                    pass
            body = bytearray()
            try:
                while True:
                    chunk = response.read(min(65536, max_bytes + 1 - len(body)))
                    if not chunk:
                        break
                    body.extend(chunk)
                    if len(body) > max_bytes:
                        raise ProviderAPIError('response_too_large', status=status,attempts=attempt+1,requests_used=attempt+1)
            finally:
                close = getattr(response, 'close', None)
                if callable(close):
                    close()
            return APIResponse(status, response_headers, bytes(body),attempt+1)
        except ProviderAPIError:
            raise
        except (TimeoutError, OSError) as exc:
            category = 'timeout' if isinstance(exc, TimeoutError) or 'timed out' in str(exc).lower() else 'request_error'
            if attempt < retries:
                sleep(min(0.5 * (2 ** attempt), 4))
                continue
            raise ProviderAPIError(category,attempts=attempt+1,requests_used=attempt+1) from None
    raise ProviderAPIError('request_error')
