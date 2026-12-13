#!/usr/bin/env python3
"""Compare task skips, authorization, contention and completion."""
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
import time

METHOD='/bytebase.v1.RolloutService/BatchSkipTasks'
PARENT=ROLLOUT+'/stages/-'


def task(i):
    env='test' if i in (3,4,6,8) else 'prod'
    return ROLLOUT+f'/stages/{env}/tasks/{i}'


def attempt(url,port,parent,tasks,subject,rest,race,reason,complete):
    headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}

    def skip():
        req=dict(tasks=tasks,reason=reason)
        if rest:
            return rest_call(port,'POST','/v1/'+parent+'/tasks:batchSkip',req,headers)
        return call(port,dict(parent=parent,**req),'',METHOD,headers)

    if race:
        with ThreadPoolExecutor(1) as pool,subprocess.Popen(
            [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,
        ) as lock:
            lock.stdin.write("""BEGIN;
                SELECT id FROM task WHERE project='alpha' AND id=7 FOR UPDATE;
                INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',90,7,0,'DONE');
                SELECT pg_backend_pid();\n""")
            lock.stdin.flush()
            assert lock.stdout.readline().strip()=='7'
            pid=int(lock.stdout.readline())
            pending=pool.submit(skip)
            blocked(url,pid)
            lock.communicate("COMMIT;\n",timeout=5)
            assert lock.returncode==0
            reply=pending.result(timeout=10)
    else:
        reply=skip()
    if complete and reply['status']==200:
        for _ in range(60):
            if sql(url,"SELECT status FROM issue WHERE project='alpha' AND id=106")=='DONE':
                break
            time.sleep(0.05)
    state=json.loads(sql(url,"""SELECT json_build_object(
        'tasks',(SELECT json_agg(json_build_array(project,id,payload-'skipTime',
            (payload->>'skipTime')::timestamptz>'2025-02-01') ORDER BY project,id) FROM task),
        'ledger',(SELECT json_agg(json_build_array(project,plan_id,event_type)
            ORDER BY project,plan_id) FROM plan_webhook_delivery),
        'issue',(SELECT status FROM issue WHERE project='alpha' AND id=106))"""))
    return dict(reply=reply,audit=snapshot(url)['audit'],**state)


def verify(urls,ports):
    seed_rollouts(urls)
    for url in urls:
        sql(url,"""UPDATE plan SET deleted=false,config='{"hasRollout":true,"specs":[{"id":"new","createDatabaseConfig":{"database":"app"}}]}'
            WHERE project='alpha' AND id=6;
            INSERT INTO issue(project,id,plan_id,creator,name,status,type,payload)
            VALUES ('alpha',106,6,'a@example.com','create','OPEN','DATABASE_CHANGE','{}');
            INSERT INTO task(project,id,plan_id,instance,environment,type)
            VALUES ('alpha',9,6,'local','prod','DATABASE_CREATE');
            INSERT INTO plan_webhook_delivery(project,plan_id,event_type)
            VALUES ('hidden',5,'PIPELINE_FAILED'),('alpha',6,'PIPELINE_FAILED')""")
    records=[]

    def check(label,*,parent=PARENT,tasks=None,subject=OWNER,rest=False,race=False,
              reason='manual',changed=(),complete=False):
        if tasks is None:
            tasks=[task(7)]
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,"""DELETE FROM audit_log;
              DELETE FROM task_run WHERE project='alpha' AND id=90;
              UPDATE task SET payload='{}' WHERE project='alpha' AND id IN (3,6,7);
              INSERT INTO plan_webhook_delivery(project,plan_id,event_type)
              VALUES ('alpha',5,'PIPELINE_FAILED') ON CONFLICT DO NOTHING""")
            answers.append(attempt(url,port,parent,tasks,subject,rest,race,reason,complete))
        assert answers[0]==answers[1],(label,answers)
        answer=answers[0]
        records.append(dict(name=label,**answer))
        rows={(p,i):(data,t) for p,i,data,t in answer['tasks']}
        assert rows['hidden',1]==({},None)
        for i in [3,6,7,9]:
            if i in changed:
                assert rows['alpha',i]==(dict(skipped=True,skippedReason=reason,
                    skipper='a@example.com' if subject==OWNER else 'b@example.com'),True),answer
            else:
                assert rows['alpha',i]==({},None)
        assert ['hidden',5,'PIPELINE_FAILED'] in answer['ledger']
        assert (['alpha',5,'PIPELINE_FAILED'] in answer['ledger'])==(not changed or complete)
        if complete:
            assert ['alpha',6,'PIPELINE_COMPLETED'] in answer['ledger'] and answer['issue']=='DONE'
        return answer['reply']['status']

    assert check('not started',changed=[7])==200
    assert check('failed and canceled',tasks=[task(6),task(3)],changed=[3,6],rest=True)==200
    assert check('duplicate and skipped',tasks=[task(7),task(7),task(4)],changed=[7])==200
    assert check('already skipped',tasks=[task(4)])==200
    check('done',tasks=[task(7),task(1)])
    check('empty',tasks=[])
    check('not found',tasks=[task(90)])
    check('other plan',tasks=[task(9)])
    check('bad task',tasks=[task('-')])
    check('bad parent',parent=ROLLOUT)
    check('missing plan',parent=PARENT.replace('/5/','/77/'))
    check('outside',parent=PARENT.replace('alpha','outside'))
    check('anonymous',subject=None)
    check('limit',reason='x'*1001)
    assert check('concurrent attempt',race=True)==400
    for url in urls:
        sql(url,"""DELETE FROM task_run WHERE project='alpha' AND id=90; UPDATE instance SET deleted=true WHERE resource_id='local';
            INSERT INTO task_run(project,id,task_id,attempt,status,run_at)
            VALUES ('alpha',91,7,0,'PENDING','2099-01-01')""")
    for status in ['PENDING','AVAILABLE','RUNNING']:
        for url in urls:
            sql(url,f"UPDATE task_run SET status='{status}' WHERE project='alpha' AND id=91")
        assert check(status,tasks=[task(6),task(7)])==400
    for url in urls:
        sql(url,"""UPDATE task_run SET status='DONE' WHERE project='alpha' AND id=91;
            INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',92,7,1,'FAILED')""")
    assert check('older blocking attempt')==400
    for url in urls:
        sql(url,"""DELETE FROM task_run WHERE project='alpha' AND id IN (91,92);
            CREATE FUNCTION fail_skip() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN IF NEW.id=7 AND NEW.payload->>'skipped'='true' THEN
                RAISE EXCEPTION 'synthetic fail'; END IF; RETURN NEW; END $$;
            CREATE TRIGGER fail_skip BEFORE UPDATE ON task FOR EACH ROW EXECUTE FUNCTION fail_skip()""")
    assert check('transaction rollback',tasks=[task(6),task(7)])==500
    for url in urls:
        sql(url,"DROP TRIGGER fail_skip ON task; DROP FUNCTION fail_skip()")
    assert check('project grant',subject=USER,changed=[7])==200
    for url in urls:
        sql(url,"""UPDATE policy SET payload='{"bindings":[{"role":"roles/projectDeveloper","members":["users/b@example.com"]}]}'
            WHERE resource='projects/alpha' AND type='IAM';
            UPDATE policy SET payload='{"roles":["roles/projectDeveloper"]}'
            WHERE resource='environments/prod' AND type='ROLLOUT'""")
    assert check('environment grant',subject=USER,changed=[7])==200
    assert check('stored environment',subject=USER,tasks=[task(7),task(6).replace('test','prod')])==403
    assert check('deferred completion',parent=PARENT.replace('/5/','/6/'),
        tasks=[task(9).replace('/5/','/6/')],changed=[9],complete=True)==200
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
    with tempfile.TemporaryDirectory(prefix='bb-task-skip-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='task-skip') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/task-skip.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/task-skip-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
