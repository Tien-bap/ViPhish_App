"""Runtime-only configuration normalization; never rewrites saved checkpoints."""
import math


def normalize(config):
    c=dict(config)
    if 'concurrency' in c:
        if any(k in c for k in ('workers','concurrency_per_worker','max_concurrency')):
            raise ValueError('Do not mix legacy concurrency with worker settings')
        # Old cycles retain their original total parallelism on resume.
        limit=c.pop('concurrency')
        c.update(workers=1,concurrency_per_worker=limit,max_concurrency=limit)
    fields={'connect_timeout','read_timeout','total_timeout','max_redirects','workers','concurrency_per_worker',
            'max_concurrency','per_host_concurrency','batch_size','retry','per_host_interval','heartbeat_seconds'}
    if set(c)!=fields:raise ValueError('Missing or unexpected config fields')
    for key,value in c.items():
        if isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(value) or value<0:
            raise ValueError('Invalid config value: '+key)
    for key in ('max_redirects','workers','concurrency_per_worker','max_concurrency','per_host_concurrency','batch_size','retry'):
        if not isinstance(c[key],int):raise ValueError(key+' must be an integer')
    for key in fields-{'max_redirects','retry'}:
        if c[key]<=0:raise ValueError(key+' must be positive')
    if (c['workers']>500 or c['concurrency_per_worker']>500 or c['workers']*c['concurrency_per_worker']>500
        or c['max_concurrency']>c['workers']*c['concurrency_per_worker'] or c['batch_size']>10000
        or c['max_redirects']>20 or c['retry']>5):
        raise ValueError('Concurrency/batch/redirect/retry exceeds supported bound')
    if c['per_host_concurrency']>c['max_concurrency']:
        raise ValueError('per_host_concurrency must not exceed max_concurrency')
    return c
