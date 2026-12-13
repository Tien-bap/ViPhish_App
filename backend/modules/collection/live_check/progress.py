"""Batch-throttled tqdm with heartbeat, never prints URL strings."""
import sys
import threading
import time
from collections import Counter
from tqdm import tqdm


class LiveProgress:
    def __init__(self,state,interval=5,stream=None):
        self.stream=sys.stderr if stream is None else stream
        self.tty=bool(self.stream.isatty())
        self.counts=Counter(state['counts']);self.completed=state['completed']
        self.total=state['selected'];self.initial=self.completed;self.started=time.monotonic()
        self.worker_total=state.get('config',{}).get('workers',1)
        self.active=Counter()
        self.status='STARTING';self.lock=threading.RLock();self.stop=threading.Event()
        self.last=0.;self.closed=False
        self.bar=tqdm(total=self.total,initial=self.initial,unit='URL',desc='Live Check',file=self.stream,
                      disable=not self.tty,dynamic_ncols=True,mininterval=.5)
        self.thread=threading.Thread(target=self._heartbeat,args=(interval,),daemon=True,name='live-check-heartbeat')
        self.thread.start()

    def phase(self,status):self.status=status

    def worker_activity(self,group,delta):
        with self.lock:
            self.active[group]+=delta

    def result(self,status):
        with self.lock:
            self.counts[status]+=1;self.completed+=1
            self._render()

    def _render(self,force=False):
        now=time.monotonic()
        if not force and now-self.last<.5:return
        self.last=now
        active=sum(n>0 for n in self.active.values())
        fields=dict(self.counts,status=self.status,workers=str(active)+'/'+str(self.worker_total))
        try:
            if self.tty:
                self.bar.update(self.completed-self.bar.n)
                self.bar.set_postfix(fields,refresh=False);self.bar.refresh()
            else:
                elapsed=now-self.started;speed=(self.completed-self.initial)/elapsed if elapsed else 0
                eta=(self.total-self.completed)/speed if speed else None
                self.stream.write(f'Live Check: {self.completed}/{self.total} {dict(self.counts)} '
                                  f'{self.status} workers={active}/{self.worker_total} speed={speed:.2f} URLs/s elapsed={elapsed:.1f}s ETA={eta}\n')
                self.stream.flush()
        except Exception:pass

    def _heartbeat(self,interval):
        while not self.stop.wait(interval):
            with self.lock:self._render(True)

    def close(self):
        self.stop.set();self.thread.join()
        with self.lock:
            if self.closed:return
            self.closed=True;self._render(True)
            self.bar.close()
