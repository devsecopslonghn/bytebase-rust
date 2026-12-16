#!/usr/bin/env python3
"""Read task sessions and both directions of a live PostgreSQL lock chain."""
import argparse
import base64
from contextlib import ExitStack
from datetime import datetime
import json
from pathlib import Path
import subprocess
import tempfile
import time
from verify_login import PIN,call,jwt,servers,sql,pg_tool
from verify_logout import auth_descriptor,SECRET
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_plan_read import seed_plans
from verify_pg_preview import target
from verify_task_run_read import NAME

METHOD='/bytebase.v1.RolloutService/GetTaskRunSession'


def locked_target(stack,root):
    root.mkdir()
    number=stack.enter_context(target(root))
    url=f'postgresql://preview@/postgres?host={root}&port={number}'
    pids={}
    for label,statement in [('upstream','SELECT pg_advisory_lock(101);'),
            ('bytebase-taskrun-2','SELECT pg_advisory_lock(102); SELECT pg_advisory_lock(101);'),
            ('downstream','SELECT pg_advisory_lock(102);')]:
        proc=stack.enter_context(subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
        stack.callback(proc.terminate)
        proc.stdin.write(f"SET application_name='{label}'; SELECT pg_backend_pid();\n")
        proc.stdin.flush()
        pid=proc.stdout.readline().strip()
        assert pid.isdigit()
        pids[pid]=label
        proc.stdin.write(statement+'\n')
        proc.stdin.flush()
        deadline=time.monotonic()+5
        while sql(url,f"SELECT count(*) FROM pg_locks WHERE pid={pid} AND locktype='advisory' AND granted={'true' if label=='upstream' else 'false'}")!='1':
            assert time.monotonic()<deadline,label
            time.sleep(.05)
    return number,pids,url


def normalize(data,pids,url):
    rows=[data['session'],*data['blockedSessions'],*data['blockingSessions']]
    assert [s['applicationName'] for s in rows]==['bytebase-taskrun-2','downstream','upstream']
    for row in rows:
        pid=row['pid']
        assert pids[pid]==row['applicationName']
        observed=json.loads(sql(url,f"""SELECT json_build_object('backendStart',backend_start,
            'xactStart',xact_start,'queryStart',query_start,'query',query) FROM pg_stat_activity WHERE pid={pid}"""))
        assert row['query']==observed['query']
        for key in ('backendStart','xactStart','queryStart'):
            if observed[key] is None:
                assert key not in row
            else:
                assert datetime.fromisoformat(row[key])==datetime.fromisoformat(observed[key])
                row[key]='<timestamp>'
        row['pid']=pids[pid]
        if 'blockedByPids' in row:
            row['blockedByPids']=[pids[k] for k in row['blockedByPids']]
    assert rows[0]['blockedByPids']==['upstream'] and rows[1]['blockedByPids']==['bytebase-taskrun-2']


def verify(urls,ports,targets):
    seed_plans(urls)
    records=[]
    def check(label,parent=NAME,subject=OWNER,rest=False):
        answers=[]
        for url,port,(_,pids,managed) in zip(urls,ports,targets):
            sql(url,'DELETE FROM audit_log')
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            reply=rest_call(port,'GET','/v1/'+parent+'/session',None,headers) if rest else call(port,dict(parent=parent),'',METHOD,headers)
            assert sql(url,'SELECT count(*) FROM audit_log')=='0'
            if reply['status']==200:
                assert reply['body']['name']==parent+'/session'
                data=reply['body']['postgres']
                if data:
                    normalize(data,pids,managed)
            answers.append(reply)
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,reply=answers[0]))
        return answers[0]
    assert check('anonymous',subject=None)['status']==401
    check('outside',NAME.replace('alpha','hidden'),subject=USER)
    check('missing plan',NAME.replace('plans/5','plans/99'))
    check('wrong plan',NAME.replace('plans/5','plans/1'))
    check('missing task',NAME.replace('tasks/1','tasks/101'))
    check('bad task',NAME.replace('tasks/1','tasks/abc'))
    check('bad run',NAME[:-1]+'bad')
    assert check('invalid stored task type')['status']==500
    for url in urls:
        sql(url,"UPDATE task SET type='DATABASE_MIGRATE' WHERE project='alpha' AND id=1")
    check('missing admin')
    for engine in ['REDIS','MYSQL','MARIADB']:
        config=dict(engine=engine,dataSources=[dict(type='ADMIN',id='admin',host='127.0.0.1',port='1')])
        def configure(value):
            for url in urls:
                sql(url,"UPDATE instance SET metadata=$v$"+json.dumps(value)+"$v$::jsonb WHERE resource_id='local'")
        if engine!='REDIS':
            config['dataSources'][0]['username']='preview'
            for field in ('username','host','port'):
                item=config['dataSources'][0].copy()
                del item[field]
                configure(dict(engine=engine,dataSources=[item]))
                failed=check(engine+' missing '+field)
                expected='user' if field=='username' else field
                assert failed['status']==500 and expected+' must be set' in failed['body']['message'],failed
        configure(config)
        for rest in (False,True):
            result=check(engine+' unsupported '+('REST' if rest else 'Connect'),rest=rest)
            assert result['status']==500 and 'only supported for PostgreSQL and CockroachDB' in result['body']['message'],result
    for url,(port,_,_) in zip(urls,targets):
        secret=base64.b64encode(bytes(b^SECRET.encode()[i%len(SECRET)] for i,b in enumerate(b'synthetic-pg-fixture'))).decode()
        admin=dict(id='admin',type='ADMIN',host='127.0.0.1',port=port,username='preview',obfuscatedPassword=secret)
        sql(url,"UPDATE instance SET metadata=$v$"+json.dumps(dict(engine='POSTGRES',dataSources=[admin]))+"$v$::jsonb WHERE resource_id='local'")
    assert check('lock chain')['body']['postgres']['session']['state']=='active'
    assert check('REST',rest=True)['status']==200
    assert check('stage ignored',NAME.replace('prod','test'),subject=USER)['status']==200
    assert check('absent session',NAME[:-1]+'888')['body']['postgres']=={}
    return records


def main():
    parser=argparse.ArgumentParser()
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key,required=True,type=Path)
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-session-') as tmp,ExitStack() as stack:
        root=Path(tmp)
        targets=[locked_target(stack,root/k) for k in ('a','b')]
        with servers(root,args.go_binary.resolve(),args.binary.resolve(),prefix='task-session') as (urls,port,rust):
            records=verify(urls,[port,rust],targets)
            desc=auth_descriptor(source,'go',root)
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/task-session.mjs',
                f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(OWNER),text=True))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/task-session-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
