#!/usr/bin/env python3
"""Linux process-tree pilot for authenticated GetTaskRun over Connect JSON."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import statistics
import subprocess
import tempfile
import time

from verify_login import PIN,call,jwt,servers,sql
from verify_logout import app
from verify_org_read import OWNER
from verify_rollout_read import seed_rollouts
from verify_task_run_read import NAME

WARMUP=50
COUNT=500
PAIRS=5


def memory(pid):
    proc=Path('/proc')/str(pid)
    # A backend child or sidecar invalidates single-process accounting.
    children=set()
    for thread in (proc/'task').iterdir():
        try:
            children.update((thread/'children').read_text().split())
        except FileNotFoundError:
            pass
    assert not children,children
    fields={}
    for line in (proc/'smaps_rollup').read_text().splitlines():
        key,*values=line.split()
        if key in ('Rss:','Pss:'):
            fields[key[:-1].lower()+'_kib']=int(values[0])
    assert len(fields)==2
    group=(proc/'cgroup').read_text().strip().split('::')[-1]
    current=Path('/sys/fs/cgroup')/group.lstrip('/')/'memory.current'
    if current.is_file():
        fields['shared_cgroup_bytes']=int(current.read_text())
    return fields


def ticks(pid):
    fields=(Path('/proc')/str(pid)/'stat').read_text().rsplit(')',1)[1].split()
    return int(fields[11])+int(fields[12])


def trial(port,process,expected):
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    def request():
        response=call(port,dict(name=NAME),'','/bytebase.v1.RolloutService/GetTaskRun',headers)
        assert response['status']==200 and response['body']['name']==NAME
        assert response['body']['status']=='DONE' and not response['cookies']
        if not expected:
            expected.update(response)
        assert expected==response
    time.sleep(1)
    idle=memory(process.pid)
    for _ in range(WARMUP):
        request()
    samples=[]
    durations=[]
    before=ticks(process.pid)
    begin=time.perf_counter_ns()
    for i in range(COUNT):
        start=time.perf_counter_ns()
        request()
        durations.append(round((time.perf_counter_ns()-start)/1000))
        if (i+1)%25==0:
            samples.append(memory(process.pid))
    elapsed=(time.perf_counter_ns()-begin)/1e9
    cpu=(ticks(process.pid)-before)/os.sysconf('SC_CLK_TCK')
    metrics={'requests_per_second':COUNT/elapsed,'cpu_ms_per_request':cpu*1000/COUNT}
    for key in ('pss_kib','rss_kib'):
        readings=[s[key] for s in samples]
        metrics['idle_'+key]=idle[key]
        metrics['median_'+key]=statistics.median(readings)
        metrics['sampled_peak_'+key]=max(readings)
    for q in (50,95,99):
        metrics[f'p{q}_us']=sorted(durations)[math.ceil(q*COUNT/100)-1]
    return dict(metrics=metrics,elapsed_seconds=elapsed,idle=idle,samples=samples,latency_us=durations,failures=0)


def summarize(runs):
    result={}
    for key in runs[0]['metrics']:
        row={}
        for name in ['go','rust']:
            values=[r['metrics'][key] for r in runs if r['backend']==name]
            row[name]=dict(median=statistics.median(values),low=min(values),high=max(values))
        go,rust=row['go']['median'],row['rust']['median']
        row['go_minus_rust_pct']=round((go-rust)*100/go,2) if go else None
        result[key]=row
    return result


def main():
    parser=argparse.ArgumentParser()
    for key in ('source','binary','go-binary'):
        parser.add_argument('--'+key,required=True,type=Path)
    args=parser.parse_args()
    repo=Path(__file__).resolve().parents[1]
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=args.source,check=True)
    binaries=[args.go_binary.resolve(),args.binary.resolve()]
    expected={}
    runs=[]
    metadata=[]
    with tempfile.TemporaryDirectory(prefix='bb-read-') as tmp:
        root=Path(tmp)
        def measure(urls):
            seed_rollouts(urls)
            for url in urls:
                sql(url,"DELETE FROM audit_log; DELETE FROM replica_heartbeat")
                metadata.append(dict(version=sql(url,'SHOW server_version'),
                    database_bytes=int(sql(url,'SELECT pg_database_size(current_database())')),
                    attempts=int(sql(url,'SELECT count(*) FROM task_run'))))
            for pair in range(PAIRS):
                for index in ([0,1] if pair%2==0 else [1,0]):
                    url=urls[index]
                    with app(binaries[index],url,root,go=index==0,go_args=['--ha'],prefix='read-pilot',logsuffix=f'-{pair}',with_process=True) as (port,proc):
                        run=trial(port,proc,expected)
                        assert sql(url,'SELECT count(*) FROM audit_log')=='0'
                        runs.append(dict(backend=['go','rust'][index],pair=pair+1,**run))
        with servers(root,*binaries,prefix='read-pilot-init',after_stop=measure):
            pass
    # Identify a candidate measured before the verified milestone commit.
    diff=subprocess.check_output(['git','diff','--binary','HEAD','--','src','Cargo.toml','Cargo.lock'],cwd=repo)
    result=dict(source=PIN,rust_src_diff_sha256=hashlib.sha256(diff).hexdigest() if diff else None,rust_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip(),
        binaries_sha256=[hashlib.file_digest(path.open('rb'),'sha256').hexdigest() for path in binaries],
        kernel=platform.release(),arch=platform.machine(),os=platform.freedesktop_os_release()['PRETTY_NAME'],
        cpu=next(l.split(':',1)[1].strip() for l in Path('/proc/cpuinfo').read_text().splitlines() if l.startswith('model name')),
        memory=Path('/proc/meminfo').read_text().splitlines()[0],metadata=metadata,
        concurrency=1,warmup=WARMUP,requests=COUNT,clock_ticks_per_second=os.sysconf('SC_CLK_TCK'),
        response=expected,metrics=summarize(runs),runs=runs,services_cleaned=True)
    Path('benchmarks/results/task-read-pilot.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result['metrics'],indent=2))


if __name__=='__main__':
    main()
