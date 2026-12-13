import sys
import threading
import time
from collections import Counter
from tqdm import tqdm


class Progress:
    def __init__(self,state,interval):
        self.counts=Counter(state['counts']);self.done=state['completed'];self.initial=self.done
        self.total=state['selected'];self.active=0;self.started=time.monotonic()
        self.lock=threading.RLock();self.stop=threading.Event();self.tty=sys.stderr.isatty();self.last=0
        self.bar=tqdm(total=self.total,initial=self.done,desc='Playwright',unit='URL',disable=not self.tty,dynamic_ncols=True)
        self.thread=threading.Thread(target=self.beat,args=(interval,),daemon=True);self.thread.start()
    def activity(self,delta):
        with self.lock:self.active+=delta
    def result(self,status):
        with self.lock:self.counts[status]+=1;self.done+=1;self.render()
    def render(self,force=False):
        if not force and time.monotonic()-self.last<.5:return
        self.last=time.monotonic();elapsed=self.last-self.started;speed=(self.done-self.initial)/elapsed if elapsed else 0
        try:
            if self.tty:
                self.bar.update(self.done-self.bar.n);self.bar.set_postfix(dict(self.counts,active=self.active),refresh=False);self.bar.refresh()
            else:
                eta=(self.total-self.done)/speed if speed else None
                print(f'Playwright {self.done}/{self.total} {dict(self.counts)} active={self.active} '
                      f'URLs/s={speed:.2f} elapsed={elapsed:.1f}s ETA={eta}',file=sys.stderr,flush=True)
        except Exception:pass
    def beat(self,interval):
        while not self.stop.wait(interval):
            with self.lock:self.render(True)
    def close(self):
        self.stop.set();self.thread.join()
        with self.lock:self.render(True);self.bar.close()
