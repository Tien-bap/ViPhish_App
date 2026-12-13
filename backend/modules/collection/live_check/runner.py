"""Bounded async workers; durable results only, including during Ctrl+C cancellation."""
import asyncio

from .checker import HTTPChecker
from .progress import LiveProgress
from .settings import normalize


async def run_cycle(store,check_id,*,checker_factory=HTTPChecker,progress_factory=LiveProgress):
    _,state=store.load(check_id)
    config=normalize(state['config'])
    progress=progress_factory(dict(state,config=config),config['heartbeat_seconds'])
    interrupted=False;cursor=0;workers=[];completed=[]
    async def worker(items,checker,group):
        for row in items:
            # An iterator shared by bounded workers, next() has no await/race.
            activity=getattr(progress,'worker_activity',None)
            if activity:activity(group,1)
            try:
                result=await checker.check(row['id'],row['original_url'])
                completed.append(result)
                progress.result(result['live_status'])
            finally:
                if activity:activity(group,-1)
    def flush():
        if completed:
            progress.phase('WRITING_DB')
            store.save_batch(check_id,completed)
            completed.clear()
    try:
        async with checker_factory(config) as checker:
            try:
                while rows:=store.pending(check_id,cursor=cursor,limit=config['batch_size']):
                    cursor=rows[-1]['id'];items=iter(rows)
                    progress.phase('REQUESTING')
                    workers=[asyncio.create_task(worker(items,checker,group),name=f'live-group-{group}-slot-{slot}')
                             for group in range(config['workers'])
                             for slot in range(config['concurrency_per_worker'])
                             if group*config['concurrency_per_worker']+slot<len(rows)]
                    await asyncio.gather(*workers)
                    flush()
                    # Expired host pacing state is disposable only between finished batches.
                    if hasattr(checker,'limiter'):
                        import time
                        checker.limiter.hosts={k:v for k,v in checker.limiter.hosts.items() if v[2]>time.monotonic()}
            except asyncio.CancelledError:
                interrupted=True;progress.phase('STOPPING')
                for task in workers:task.cancel()
                await asyncio.gather(*workers,return_exceptions=True)
                flush() # Only check() results already returned; never synthesize cancellation errors.
            except BaseException:
                for task in workers:task.cancel()
                await asyncio.gather(*workers,return_exceptions=True)
                flush()
                store.finish(check_id,interrupted=True)
                raise
        return store.finish(check_id,interrupted=interrupted)
    finally:
        progress.close()
