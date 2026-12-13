"""Offline URL validation, normalization and deduplication."""
import json
import os
from pathlib import Path
import shutil
import subprocess

BRIDGE = Path(__file__).with_name('bridge.cjs')


class NodeRuntime:
    def __init__(self, binary=None):
        self.binary = binary or os.environ.get('NODE_BINARY') or shutil.which('node') or shutil.which('nodejs')
        if not self.binary and Path('/usr/share/code/code').is_file():
            self.binary = '/usr/share/code/code'
        if not self.binary:
            raise RuntimeError('Node.js required: set NODE_BINARY or install node on PATH')
        self.env = dict(os.environ, ELECTRON_RUN_AS_NODE='1')
        self.env.pop('URLSCAN_API_KEY',None)
        # No browser is launched; Electron fallback executes strictly as the Node runtime.
        result = subprocess.run([self.binary, '--version'], env=self.env, capture_output=True,
                                text=True, timeout=10, check=True)
        if not result.stdout.strip().startswith('v'):
            raise RuntimeError('NODE_BINARY does not provide a Node runtime')

    def call(self, mode, urls):
        response = subprocess.run([self.binary, str(BRIDGE)],
                                  input=json.dumps({'mode':mode, 'urls':urls}, allow_nan=False),
                                  text=True, capture_output=True, env=self.env, timeout=180, check=True)
        rows = json.loads(response.stdout)
        if not isinstance(rows,list) or len(rows)!=len(urls):
            raise RuntimeError('JavaScript bridge returned an invalid batch')
        return rows


class URLProcessor:
    def __init__(self, runtime=None):
        self.runtime = runtime or NodeRuntime()

    def process_batch(self, urls):
        """Return one result per input, including error_reason for rejected URLs.

        WHATWG URL serialization normalizes scheme/IDNA host/default ports/path and
        removes fragments only for dedup. Query order, path case and trailing slash
        semantics are preserved. Registered domains use bundled tldts with private PSL.
        """
        return self.runtime.call('process', urls)

    def process(self, url):
        return self.process_batch([url])[0]
