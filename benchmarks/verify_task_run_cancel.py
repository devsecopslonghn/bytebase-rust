#!/usr/bin/env python3
"""Compare task run cancellation, audit, stale updates and replica signals."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_rollout_read import NAME as ROLLOUT,seed_rollouts
from verify_project_create import snapshot
from verify_sessions import pg_tool
from verify_refresh import blocked
from concurrent.futures import ThreadPoolExecutor
import os
import re

METHOD='/bytebase.v1.RolloutService/BatchCancelTaskRuns'
PARENT=ROLLOUT+'/stages/prod/tasks/-'


def run(i):
    return PARENT[:-1]+f'1/taskRuns/{i}'


def attempt(url,port,parent,names,subject,rest,race):
    headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}

    def cancel():
        if rest:
            return rest_call(port,'POST','/v1/'+parent+'/taskRuns:batchCancel',dict(taskRuns=names),headers)
        return call(port,dict(parent=parent,taskRuns=names),'',METHOD,headers)

    with ThreadPoolExecutor(1) as pool, subprocess.Popen(
        [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
        text=True,env=dict(os.environ,LC_ALL='C'),
    ) as listener:
        listener.stdin.write("LISTEN bytebase_signal;\n")
        if race:
            listener.stdin.write("BEGIN; UPDATE task_run SET status='DONE' WHERE project='alpha' AND id=2;\n")
        listener.stdin.write("SELECT pg_backend_pid();\n")
        listener.stdin.flush()
        pid=int(listener.stdout.readline())
        if race:
            future=pool.submit(cancel)
            blocked(url,pid)
            listener.stdin.write("COMMIT;\n")
            listener.stdin.flush()
            reply=future.result(timeout=10)
        else:
            reply=cancel()
        output,_=listener.communicate("SELECT 1;\n",timeout=5)
        assert listener.returncode==0,output
        signals=[json.loads(m) for m in re.findall(r'payload "({.*})"',output)]
    rows=json.loads(sql(url,"""SELECT json_agg(json_build_array(project,id,status,
        updated_at>'2025-02-01T00:00:00Z') ORDER BY project,id) FROM task_run"""))
    return dict(reply=reply,signals=signals,audit=snapshot(url)['audit'],rows=rows)


def verify(urls,ports):
    seed_rollouts(urls)
    for url in urls:
        # Keep queued attempts out of the executor's claim loop.
        sql(url,"""UPDATE instance SET deleted=true WHERE resource_id IN ('local','scoped');
            INSERT INTO task(project,id,plan_id,instance,environment,type,db_name)
            VALUES ('alpha',9,6,'local','prod','DATABASE_MIGRATE','demo');
            INSERT INTO task_run(project,id,task_id,attempt,status,created_at,updated_at)
            VALUES ('alpha',9,9,0,'DONE','2025-01-01','2025-01-02');
            UPDATE task_run SET run_at='2099-01-01T00:00:00Z'""")
    records=[]

    def check(label,*,parent=PARENT,names=None,subject=OWNER,status='PENDING',rest=False,race=False):
        if names is None:
            names=[run(2)]
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,f"""DELETE FROM audit_log;
              UPDATE task_run SET status=CASE id WHEN 2 THEN '{status}' WHEN 3 THEN 'AVAILABLE'
                 WHEN 4 THEN 'PENDING' WHEN 9 THEN 'PENDING' END,
                 updated_at='2025-01-01T00:00:00Z'
              WHERE project='alpha' AND id IN (2,3,4,9)""")
            answers.append(attempt(url,port,parent,names,subject,rest,race))
        assert answers[0]==answers[1],(label,answers)
        answer=answers[0]
        records.append(dict(name=label,**answer))
        success=answer['reply']['status']==200
        rows={(p,i):(s,changed) for p,i,s,changed in answer['rows']}
        assert rows['hidden',2]==('FAILED',False)
        assert rows['alpha',4]==rows['alpha',9]==('PENDING',False)
        assert rows['alpha',3]==(('CANCELED',True) if success and run(3) in names else ('AVAILABLE',False))
        canceled=success and not race and status!='RUNNING'
        assert rows['alpha',2]==(('CANCELED',True) if canceled else ('DONE' if race else status,False))
        signal=dict(type='CANCEL_TASK_RUN',project='alpha',uid='2')
        assert answer['signals']==([signal] if success and status=='RUNNING' else []),answer
        return answer['reply']['status']

    assert check('pending')==200
    assert check('running',status='RUNNING')==200
    assert check('available',status='AVAILABLE',rest=True)==200
    assert check('mixed',status='RUNNING',names=[run(3),run(2),run(2)])==200
    assert check('concurrent finish',race=True)==200
    for status in ['FAILED','DONE','CANCELED']:
        assert check(status,status=status,names=[run(3),run(2)])==400
    check('empty',names=[])
    check('missing plan',parent=PARENT.replace('/5/','/77/'))
    check('missing run',names=[run(2),run(77)],status='RUNNING')
    check('other project',parent=PARENT.replace('alpha','outside'))
    check('bad parent',parent=PARENT[:-1]+'bad')
    check('bad run',names=[run('x')])
    check('named stage',names=[run(4).replace('prod','test')])
    assert check('stored stage',names=[run(2),run(4)],status='RUNNING')==404
    assert check('stored plan',names=[run(2),run(9)],status='RUNNING')==404
    check('anonymous',subject=None)
    assert check('project grant',subject=USER)==200
    for url in urls:
        sql(url,"""UPDATE policy SET payload='{"bindings":[{"role":"roles/projectDeveloper","members":["users/b@example.com"]}]}'
            WHERE resource='projects/alpha' AND type='IAM'""")
    assert check('denied',subject=USER)==403
    for url in urls:
        sql(url,"""UPDATE policy SET payload='{"roles":["roles/projectDeveloper"]}'
            WHERE resource='environments/prod' AND type='ROLLOUT'""")
    assert check('environment grant',subject=USER)==200
    for url in urls:
        sql(url,"UPDATE task_run SET status='DONE' WHERE project='alpha' AND id IN (2,3,4,9)")
    return records

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go',default='go')
    parser.add_argument('--go-binary',type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/bytebase-rust'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-task-run-cancel-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='task-run-cancel') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/task-run-cancel.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/task-run-cancel-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
