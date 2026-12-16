#!/usr/bin/env python3
"""Compare Redis standalone discovery and schema projections on isolated loopback targets."""
import argparse
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from run_go_baseline import free_port
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import SECRET, auth_descriptor
from verify_org_read import OWNER, USER
from verify_database_catalog import seed
from verify_project_create import snapshot
from verify_roles import rest_call


@contextmanager
def target(root, prefix):
    port = str(free_port())
    server = next(p for p in (prefix/'bin/redis-server',prefix/'bin/valkey-server') if p.is_file())
    cli = server.with_name(server.name.replace('server','cli'))
    env = dict(PATH=os.environ['PATH'], HOME=str(root), LD_LIBRARY_PATH=str(prefix/'lib/x86_64-linux-gnu'))
    config = root/'redis.conf'
    config.write_text(f'''bind 127.0.0.1
port {port}
databases 4
save ""
appendonly no
user default off
user preview on >synthetic-cache +ping +client|setname +info +config|get +select
user limited on >synthetic-cache +ping +client|setname +info +select
user unnamed on >synthetic-cache +ping +info +select
user seed on >synthetic-cache +ping +select +set ~fixture
''')
    with (root/'target.log').open('w') as log:
        proc = subprocess.Popen([server,config],cwd=root,env=env,stdout=log,stderr=log)
        try:
            def run(*args):
                return subprocess.run([cli,'-h','127.0.0.1','-p',port,'--user','seed',*args],
                    env=dict(env,REDISCLI_AUTH='synthetic-cache'),stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,timeout=3,text=True).stdout.strip()
            for _ in range(100):
                assert proc.poll() is None, 'disposable Redis failed to start'
                if run('PING')=='PONG':
                    break
                time.sleep(.05)
            else:
                raise TimeoutError('Redis startup')
            yield port,run
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise


def verify(root, source, urls, ports, number, run):
    seed(urls)
    records=[]
    local='projects/alpha/instances/local'
    shared='instances/shared'
    admin=dict(id='admin',type='ADMIN',host='127.0.0.1',port=number,username='preview')
    secret=base64.b64encode(bytes(b^SECRET.encode()[i%len(SECRET)] for i,b in enumerate(b'synthetic-cache'))).decode()
    stored=dict(engine='REDIS',dataSources=[dict(admin,authenticationType='PASSWORD',obfuscatedPassword=secret)])
    for url in urls:
        sql(url,"UPDATE instance SET metadata=$v$"+json.dumps(stored)+"$v$ WHERE resource_id IN ('local','shared')")
    def compare(label,name=local,actor=OWNER,inline=None,rest=False,method='InstanceService/ListInstanceDatabase',expect=None):
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            headers={'Authorization':'Bearer '+jwt(actor)} if actor else {}
            req=dict(name=name)
            if inline:
                req['instance']=dict(engine='REDIS',dataSources=[dict(admin,password='synthetic-cache',username=inline)])
            if rest:
                reply=rest_call(port,'POST','/v1/'+name+':databases',dict(instance=req['instance']),headers)
            else:
                reply=call(port,req,'','/bytebase.v1.'+method,headers)
            state=json.loads(sql(url,"""SELECT json_build_object(
                'version',(SELECT metadata->>'version' FROM instance WHERE resource_id='local'),
                'rows',(SELECT json_agg(json_build_array(name,deleted,project) ORDER BY name) FROM db WHERE instance='local'),
                'changes',(SELECT count(*) FROM changelog),
                'history',(SELECT count(*) FROM sync_history))"""))
            assert json.loads(sql(url,"SELECT metadata->'dataSources' FROM instance WHERE resource_id='local'"))==stored['dataSources']
            answers.append(dict(reply=reply,state=state,audit=snapshot(url)['audit']))
        assert 'synthetic-cache' not in json.dumps(answers) and secret not in json.dumps(answers)
        assert answers[0]==answers[1],(label,answers)
        result=answers[0]
        if expect is not None:
            assert result['reply']['status']==200 and result['reply']['body']['databases']==expect,result
        records.append(dict(label=label,**json.loads(json.dumps(result).replace('"'+number+'"','"<port>"'))))
        return result
    all_dbs=list('0123')
    assert compare('anonymous',actor=None)['reply']['status']==401
    assert compare('outside','instances/foreign')['reply']['status']!=200
    assert compare('denied',shared,USER,inline='preview')['reply']['status']==403
    assert compare('client name denied',inline='unnamed')['reply']['status']==500
    compare('stored',expect=all_dbs)
    compare('shared',shared,expect=all_dbs)
    compare('inline',inline='preview',expect=all_dbs)
    compare('REST',inline='preview',rest=True,expect=all_dbs)
    compare('empty keyspace',inline='limited',expect=['0'])
    for n in ['1','3']:
        assert run('-n',n,'SET','fixture','synthetic')=='OK'
    compare('keyspace',inline='limited',expect=['1','3'])
    desc=auth_descriptor(source,'go',root)
    web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/pg-preview.mjs',
        f'http://127.0.0.1:{ports[0]}',f'http://127.0.0.1:{ports[1]}',desc,'REDIS'],input=jwt(OWNER),text=True))
    for url in urls:
        sql(url,"""UPDATE instance SET metadata=metadata||'{"syncDatabases":{"databases":["1","3"]}}' WHERE resource_id='local'""")
    for label in ('discover','repeat'):
        result=compare(label,method='InstanceService/SyncInstance')
        assert result['reply']['status']==200 and result['state']['version'],result
        assert result['state']['rows']==[['1',False,'alpha'],['3',False,'alpha'],['demo',True,'alpha']],result
    for n in ['1','3']:
        result=compare('sync '+n,local+'/databases/'+n,method='DatabaseService/SyncDatabase')
        assert result['reply']['status']==200,result
        projected=[json.loads(sql(url,f"""SELECT json_build_array(metadata,raw_dump,synced_at IS NOT NULL)
                    FROM db_schema WHERE instance='local' AND db_name='{n}'""")) for url in urls]
        assert projected[0]==projected[1]==[dict(name=n),'',True],projected
        records[-1]['schema']=projected[0]
    return records,web


def main():
    parser=argparse.ArgumentParser()
    for flag in ('source','binary','go-binary','prefix'):
        parser.add_argument('--'+flag,type=Path,required=True)
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-redis-') as tmp:
        root=Path(tmp)
        with target(root,args.prefix.resolve()) as (number,run), servers(root,args.go_binary.resolve(),
                args.binary.resolve(),prefix='redis-discovery') as (urls,go,rust):
            cases,web=verify(root,source,urls,[go,rust],number,run)
    summary=dict(source=PIN,cases=len(cases),web_calls=len(web),status='passed',services_cleaned=True)
    Path('benchmarks/results/redis-discovery-cases.json').write_text(json.dumps(dict(summary=summary,cases=cases,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
