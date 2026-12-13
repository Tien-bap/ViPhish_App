"""Best-effort display only: no checkpoint writes, network, or heartbeat-thread DB access."""
import sys
import threading
import time


class NullProgress:
    enabled = False

    def phase(self, status, detail=''):
        pass

    def sync(self, state):
        pass

    def measure_urls(self, processed, lookup):
        return 0, 0

    def page_committed(self, counts):
        pass

    def close(self):
        pass


class CollectionProgress(NullProgress):
    """TTY tqdm request bar; periodic plain-text heartbeat when redirected.

    Request/scan totals come from existing persisted counters. New/duplicate
    URL metrics are session-only, by normalized identity (including within-page
    duplicates), measured before UPSERT and applied only after page commit.
    Exceptions in output/metrics are swallowed so display cannot abort collection.
    """
    enabled = True

    def __init__(self, *, stream=None, heartbeat_seconds=5.0, clock=time.monotonic):
        from tqdm import tqdm
        if heartbeat_seconds <= 0:
            raise ValueError('heartbeat_seconds must be positive')
        self.stream = sys.stderr if stream is None else stream
        self.clock = clock
        self.interval = heartbeat_seconds
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.closed = False
        self.started = self.changed = clock()
        self.status = 'PROCESSING'
        self.detail = 'initializing'
        self.counters = dict(requests=0, budget=0, scans=0, new=0, duplicate=0)
        self.tty = bool(getattr(self.stream, 'isatty', lambda: False)())
        self.bar = None
        if self.tty:
            try:
                self.bar = tqdm(total=None, unit='req', file=self.stream, dynamic_ncols=True,
                                mininterval=0.25, desc=self.status,
                                bar_format='{desc}: {percentage:3.0f}%|{bar}| requests={n_fmt}/{total_fmt} [{elapsed}, {postfix}]')
            except Exception:
                self.tty = False
        self.thread = threading.Thread(target=self._heartbeat, name='url-collection-heartbeat', daemon=True)
        self.thread.start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _render(self, *, heartbeat=False):
        # Caller holds the lock. Only immutable/scalar snapshots are used here.
        c = self.counters
        elapsed = max(0, int(self.clock()-self.started))
        phase_elapsed = max(0, int(self.clock()-self.changed))
        fields = dict(scans_saved=c['scans'], new_session=c['new'], dup_session=c['duplicate'],
                      phase_s=phase_elapsed)
        if self.tty and self.bar is not None:
            self.bar.total = c['budget'] or None
            self.bar.n = c['requests']
            self.bar.set_description_str(self.status + (' '+self.detail if self.detail else ''), refresh=False)
            self.bar.set_postfix(fields, refresh=False)
            self.bar.refresh()  # Heartbeat refreshes elapsed while a request or commit blocks.
        else:
            marker = 'heartbeat' if heartbeat else 'progress'
            values = ' '.join(str(k)+'='+str(v) for k,v in fields.items())
            self.stream.write(f'[{marker} {elapsed}s] {self.status} {self.detail} '
                              f'requests={c["requests"]}/{c["budget"]} {values}\n')
            self.stream.flush()

    def phase(self, status, detail=''):
        try:
            with self.lock:
                if self.closed:
                    return
                if (self.status,self.detail)!=(status,detail):
                    self.changed = self.clock()
                self.status,self.detail = status,detail
                self._render()
        except Exception:
            pass

    def sync(self, state):
        try:
            with self.lock:
                if self.closed:
                    return
                self.counters.update(requests=state['requests_used'],budget=state['max_requests'],
                                     scans=state['scans_added'])
                if self.tty:
                    self._render()
        except Exception:
            pass

    def measure_urls(self, processed, lookup):
        """Main-thread read-only lookups; never pass a DB connection to heartbeat."""
        try:
            seen = set()
            new = duplicate = 0
            for row in processed:
                if row.get('error_reason'):
                    continue
                key = row['normalized_url']
                if key in seen or lookup(key) is not None:
                    duplicate += 1
                else:
                    new += 1
                seen.add(key)
            return new, duplicate
        except Exception:
            return 0, 0

    def page_committed(self, counts):
        try:
            with self.lock:
                if self.closed:
                    return
                self.counters['new'] += counts[0]
                self.counters['duplicate'] += counts[1]
                self._render()
        except Exception:
            pass

    def _heartbeat(self):
        while not self.stop.wait(self.interval):
            try:
                with self.lock:
                    if not self.closed:
                        self._render(heartbeat=True)
            except Exception:
                pass

    def close(self):
        self.stop.set()
        if threading.current_thread() is not self.thread:
            self.thread.join()
        try:
            with self.lock:
                if self.closed:
                    return
                self.closed = True
                self._render()
                if self.bar is not None:
                    self.bar.close()
        except Exception:
            pass
