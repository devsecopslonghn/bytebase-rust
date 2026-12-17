#!/usr/bin/env python3
"""Linux startup pilot on fresh PostgreSQL databases and immediately restarted servers."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import tempfile
import time
from measure_task_read import memory, ticks, summarize
from run_go_baseline import free_port
from verify_metadata_startup import source_check, history, schema
from verify_sessions import sql, pg_tool
from verify_http import PIN

PAIRS=5
POLL=.005
IDLE=1


def digest(path):
    with path.open('rb') as file:
        return hashlib.file_digest(file,'sha256').hexdigest()


def trial(root,url,binary,name,pair,phase):
    port=free_port()
    env={k:v for k,v in os.environ.items() if k in ['PATH','HOME','LANG']}
    cmd=[str(binary)]
    if name=='go':
        cmd.extend(['--port',str(port),'--data',str(root),'--ha'])
        env['PG_URL']=url
    else:
        env.update(BYTEBASE_LISTEN=f'127.0.0.1:{port}',BYTEBASE_METADATA_URL=url)
    log=root/(name+'.log')
    with log.open('w') as out:
        start=time.perf_counter()
        process=subprocess.Popen(cmd,env=env,stdout=out,stderr=subprocess.STDOUT)
        try:
            while True:
                assert process.poll() is None and time.perf_counter()-start<60,log.read_text()[-500:]
                connection=http.client.HTTPConnection('127.0.0.1',port,timeout=1)
                try:
                    connection.request('GET','/healthz')
                    response=connection.getresponse()
                    if response.status==200 and response.read()==b'OK':
                        break
                except OSError:
                    pass
                finally:
                    connection.close()
                time.sleep(POLL)
            latency=round((time.perf_counter()-start)*1000,3)
            cpu=ticks(process.pid)
            ready=memory(process.pid)
            time.sleep(IDLE)
            idle=memory(process.pid)
            peak=next(int(line.split()[1]) for line in (Path('/proc')/str(process.pid)/'status')
                      .read_text().splitlines() if line.startswith('VmHWM:'))
            assert history(url)=='3.25.3'
            assert sql(url,"SELECT count(*),min(length(payload->>'authSecret')) FROM server_config")=='1|32'
            size=int(sql(url,"SELECT pg_database_size(current_database())"))
            structure=hashlib.sha256(schema(url).encode()).hexdigest()
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
    return dict(backend=name,pair=pair,phase=phase,failures=0,ready=ready,idle=idle,
        metadata_bytes=size,schema_sha256=structure,metrics=dict(
            ready_ms=latency,ready_cpu_ms=cpu*1000/os.sysconf('SC_CLK_TCK'),
            idle_pss_kib=idle['pss_kib'],idle_rss_kib=idle['rss_kib'],peak_rss_kib=peak))


def main():
    parser=argparse.ArgumentParser()
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key,required=True,type=Path)
    args=parser.parse_args()
    source_check(args.source.resolve())
    repo=Path(__file__).resolve().parents[1]
    binaries=dict(go=args.go_binary.resolve(),rust=args.binary.resolve())
    runs=[]
    with tempfile.TemporaryDirectory(prefix='bb-startup-pilot-') as tmp:
        root=Path(tmp)
        pg=root/'pg'
        subprocess.run([pg_tool('initdb'),'-D',pg,'-A','trust','--no-locale','-E','UTF8'],check=True,stdout=subprocess.DEVNULL)
        subprocess.run([pg_tool('pg_ctl'),'-D',pg,'-l',root/'postgres.log','-o',f"-h '' -k {root}",'-w','start'],check=True,stdout=subprocess.DEVNULL)
        try:
            for pair in range(PAIRS+1):
                for name in (['go','rust'] if pair%2 else ['rust','go']):
                    db=f'{name}_{pair}'
                    data=root/db
                    data.mkdir()
                    subprocess.run([pg_tool('createdb'),'-h',root,db],check=True)
                    url=f'postgresql:///{db}?host={root}&sslmode=disable'
                    for phase in ('fresh','restart'):
                        runs.append(trial(data,url,binaries[name],name,pair,phase))
                    subprocess.run([pg_tool('dropdb'),'-h',root,db],check=True)
        finally:
            subprocess.run([pg_tool('pg_ctl'),'-D',pg,'-m','immediate','-w','stop'],check=True,stdout=subprocess.DEVNULL)
    assert len({r['schema_sha256'] for r in runs})==1
    metrics={p:summarize([r for r in runs if r['phase']==p and r['pair']>0]) for p in ('fresh','restart')}
    def capture(*cmd):
        return subprocess.check_output(cmd,cwd=repo,text=True).strip()
    files=capture('git','ls-files','--cached','--others','--exclude-standard','--','src','crates','resources',
                  'Cargo.lock','Cargo.toml','proto','benchmarks/measure_metadata_startup.py').splitlines()
    inputs='\n'.join(digest(repo/f)+' '+f for f in sorted(files) if (repo/f).is_file())
    result=dict(source=PIN,rust_base=capture('git','rev-parse','HEAD'),
        candidate_inputs_sha256=hashlib.sha256(inputs.encode()).hexdigest(),
        binaries={k:digest(v) for k,v in binaries.items()},kernel=platform.release(),arch=platform.machine(),
        os=platform.freedesktop_os_release()['PRETTY_NAME'],postgres=capture(pg_tool('postgres'),'--version'),
        rust=capture('rustc','-V'),go=capture('go','version'),cargo=capture('cargo','-V'),
        cpu=next(l.split(':',1)[1].strip() for l in Path('/proc/cpuinfo').read_text().splitlines() if l.startswith('model name')),
        memory=Path('/proc/meminfo').read_text().splitlines()[0],concurrency=1,clock_ticks=os.sysconf('SC_CLK_TCK'),
        scope='One backend with no children. Metadata PostgreSQL excluded. Shared cgroup readings for context only.',
        mode='Go --ha with PG_URL, Rust BYTEBASE_METADATA_URL. Both development defaults and local sockets.',
        build='Go -ldflags="-w -s", Rust cargo build --locked --release --bins --examples',
        workload='Empty metadata initialization and immediate restart. Warm filesystem caches. No browser or managed engines.',
        idle_seconds=IDLE,poll_seconds=POLL,warmup_pair=0,pairs=PAIRS,runs=runs,metrics=metrics,services_cleaned=True)
    Path('benchmarks/results/metadata-startup-pilot.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(metrics))


if __name__=='__main__':
    main()
