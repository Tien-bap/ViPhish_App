"""One SQLite writer, bounded async contexts, no fake cancellation failures."""
import asyncio
import time
from .progress import Progress


async def run_cycle(store,cycle,collector,*,progress_factory=Progress):
    _,state=store.load(cycle);config=state['config'];started=time.monotonic()
    progress=progress_factory(state,config['heartbeat_seconds']);results=[];tasks=[];cursor=0;interrupted=False
    async def worker(items):
        for row in items:
            if getattr(collector,'browser',None) is not None and not collector.browser.is_connected():return
            progress.activity(1)
            try:
                result=await collector.capture(row)
                if result['cancelled']:
                    if result['bundle'].files:
                        results.append((row,result));progress.result(result['capture_status'])
                    return
                results.append((row,result));progress.result(result['capture_status'])
            finally:progress.activity(-1)
    def flush():
        if results:store.save_batch(cycle,results);results.clear()
    try:
        try:
            while rows:=store.pending(cycle,cursor,config['batch_size']):
                cursor=rows[-1]['id'];items=iter(rows)
                tasks=[asyncio.create_task(worker(items)) for _ in range(min(config['concurrent_contexts'],len(rows)))]
                await asyncio.gather(*tasks);flush()
                if getattr(collector,'browser',None) is not None and not collector.browser.is_connected():break
        except asyncio.CancelledError:
            interrupted=True
            for task in tasks:task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True);flush()
        except BaseException:
            for task in tasks:task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True);flush()
            store.finish(cycle,time.monotonic()-started,True)
            raise
        return store.finish(cycle,time.monotonic()-started,interrupted)
    finally:progress.close()
