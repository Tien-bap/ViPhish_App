"""Node bridge for reproducing the archived feature extraction experiment."""
import json
import os
from pathlib import Path
import shutil
import subprocess

BRIDGE = Path(__file__).with_name('bridge.cjs')


class FeatureRuntime:
    def __init__(self, binary=None):
        self.binary = binary or os.environ.get('NODE_BINARY') or shutil.which('node') or shutil.which('nodejs')
        if not self.binary and Path('/usr/share/code/code').is_file():
            self.binary = '/usr/share/code/code'
        if not self.binary:
            raise RuntimeError('Node.js required for archived feature reproduction')
        self.env = dict(os.environ, ELECTRON_RUN_AS_NODE='1')
        self.env.pop('URLSCAN_API_KEY', None)
        subprocess.run([self.binary, '--version'], env=self.env, capture_output=True,
                       text=True, timeout=10, check=True)

    def call(self, urls):
        response = subprocess.run([self.binary, str(BRIDGE)],
            input=json.dumps({'mode':'features','urls':urls}, allow_nan=False),
            text=True, capture_output=True, env=self.env, timeout=180, check=True)
        rows = json.loads(response.stdout)
        if not isinstance(rows, list) or len(rows) != len(urls):
            raise RuntimeError('Archived feature bridge returned an invalid batch')
        return rows
