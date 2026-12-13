"""Small Chromium CDP driver used only against controlled local test servers."""
import json,time,base64
from pathlib import Path
from urllib.request import urlopen,Request
import websocket

class Browser:
    def __init__(self, debug_port, base, read_only=False):
        self.base = base
        self.read_only = read_only
        target = json.load(urlopen(Request(f'http://127.0.0.1:{debug_port}/json/new?about:blank', method='PUT')))
        self.socket = websocket.create_connection(target['webSocketDebuggerUrl'], timeout=3,
                                                   suppress_origin=True)
        self.serial = 0
        self.responses = []
        self.requests = {}
        self.blocked_mutations = []
        self.finished = set()
        self.errors = []
        self.call('Page.enable')
        self.call('Runtime.enable')
        self.call('Network.enable', {'maxTotalBufferSize': 100_000_000, 'maxResourceBufferSize': 20_000_000})
        self.call('Emulation.setDeviceMetricsOverride', {'width': 1500, 'height': 1000, 'deviceScaleFactor': 1, 'mobile': False})
        self.call('Fetch.enable', {'patterns': [{'urlPattern': '*', 'requestStage': 'Request'}]})

    def send(self, method, params=None):
        self.serial += 1
        self.socket.send(json.dumps({'id': self.serial, 'method': method, 'params': params or {}}))
        return self.serial

    def call(self, method, params=None, timeout=45):
        serial = self.send(method, params)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                message = json.loads(self.socket.recv())
            except websocket.WebSocketTimeoutException:
                continue
            event = message.get('method')
            data = message.get('params', {})
            if event == 'Fetch.requestPaused':
                url = data['request']['url']
                allowed = url.startswith(self.base + '/') or url.startswith(('data:', 'about:', 'blob:'))
                if self.read_only and data['request']['method'] != 'GET':
                    self.blocked_mutations.append({'url': url, 'method': data['request']['method']})
                    allowed = False
                self.send('Fetch.continueRequest' if allowed else 'Fetch.failRequest',
                          {'requestId': data['requestId']} | ({} if allowed else {'errorReason': 'BlockedByClient'}))
            elif event == 'Network.requestWillBeSent':
                self.requests[data['requestId']] = data['request']
            elif event == 'Network.responseReceived':
                self.responses.append(data)
            elif event == 'Network.loadingFinished':
                self.finished.add(data['requestId'])
            elif event == 'Runtime.exceptionThrown':
                self.errors.append(data)
            elif event == 'Page.javascriptDialogOpening':
                self.send('Page.handleJavaScriptDialog', {'accept': True})
            if message.get('id') == serial:
                if 'error' in message:
                    raise RuntimeError(message['error'])
                return message.get('result', {})
        raise TimeoutError(method)

    def evaluate(self, expression):
        response = self.call('Runtime.evaluate', {'expression': expression, 'returnByValue': True, 'awaitPromise': True})
        if 'exceptionDetails' in response:
            raise RuntimeError(response['exceptionDetails'])
        return response.get('result', {}).get('value')

    def wait(self, expression, timeout=35):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.evaluate(expression):
                return
            time.sleep(.06)
        raise AssertionError('Browser condition timed out: ' + expression)

    def goto(self, path):
        self.call('Page.navigate', {'url': self.base + path})
        self.wait('document.readyState === "complete" && !!document.querySelector("#content")')

    def click(self, selector):
        self.wait(f'!!document.querySelector({json.dumps(selector)}) && !document.querySelector({json.dumps(selector)}).disabled')
        point = self.evaluate(f'''(()=>{{const e=document.querySelector({json.dumps(selector)});e.scrollIntoView({{block:'center'}});const r=e.getBoundingClientRect();return {{x:r.x+r.width/2,y:r.y+r.height/2}}}})()''')
        assert point['x'] >= 0 and point['y'] >= 0, (selector, point)
        self.call('Input.dispatchMouseEvent', {'type': 'mousePressed', 'button': 'left', 'clickCount': 1, **point})
        self.call('Input.dispatchMouseEvent', {'type': 'mouseReleased', 'button': 'left', 'clickCount': 1, **point})

    def post_click(self, selector, suffix, after_click=None):
        start = len(self.responses)
        self.click(selector)
        if after_click:
            after_click()
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            self.evaluate('document.readyState')  # pumps CDP network events
            for response in self.responses[start:]:
                if (response['response']['url'].endswith(suffix) and response['requestId'] in self.finished
                        and self.requests.get(response['requestId'], {}).get('method') == 'POST'):
                    body = self.call('Network.getResponseBody', {'requestId': response['requestId']})
                    raw = base64.b64decode(body['body']).decode() if body.get('base64Encoded') else body['body']
                    result = json.loads(raw)
                    assert response['response']['status'] in (200,202), result
                    return result
            time.sleep(.05)
        raise AssertionError('No completed response for actual click: ' + suffix)

    def screenshot(self, path):
        data = self.call('Page.captureScreenshot', {'captureBeyondViewport': False})
        Path(path).write_bytes(base64.b64decode(data['data']))

    def close(self):
        self.socket.close()
