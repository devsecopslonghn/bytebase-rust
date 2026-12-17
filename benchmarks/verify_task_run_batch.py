#!/usr/bin/env python3
"""Compare task scheduling, retries, approval and contention."""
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

METHOD='/bytebase.v1.RolloutService/BatchRunTasks'
PARENT=ROLLOUT+'/stages/-'


def task(i,env='test'):
    return ROLLOUT+f'/stages/{env}/tasks/{i}'


def attempt(url,port,parent,tasks,subject,rest,race,options):
    headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}

    def run():
        req=dict(tasks=tasks,**options)
        if rest:
            return rest_call(port,'POST','/v1/'+parent+'/tasks:batchRun',req,headers)
        return call(port,dict(parent=parent,**req),'',METHOD,headers)

    if race:
        with ThreadPoolExecutor(1) as pool,subprocess.Popen(
            [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,
        ) as lock:
            lock.stdin.write("BEGIN; SELECT id FROM task WHERE project='alpha' AND id=10 FOR UPDATE; "
                +race+"; SELECT pg_backend_pid();\n")
            lock.stdin.flush()
            assert lock.stdout.readline().strip()=='10'
            pid=int(lock.stdout.readline())
            pending=pool.submit(run)
            blocked(url,pid)
            lock.communicate("COMMIT;\n",timeout=5)
            assert lock.returncode==0
            reply=pending.result(timeout=10)
    else:
        reply=run()
    # Go assigns row_number() without ORDER BY. Check dense project IDs
    # and the per-task attempts independently of PostgreSQL join order.
    state=json.loads(sql(url,"""SELECT json_build_object(
        'runs',(SELECT coalesce(json_agg(json_build_array(task_id,attempt,status,creator,run_at AT TIME ZONE 'UTC',payload)
            ORDER BY task_id),'[]') FROM task_run WHERE project='alpha' AND id>=101),
        'ids',(SELECT coalesce(json_agg(id ORDER BY id),'[]') FROM task_run WHERE project='alpha' AND id>=101),
        'ledger',(SELECT json_agg(json_build_array(project,plan_id,event_type)
            ORDER BY project,plan_id) FROM plan_webhook_delivery))"""))
    return dict(reply=reply,audit=snapshot(url)['audit'],**state)


def verify(urls,ports):
    def both(query):
        for url in urls:
            sql(url,query)
    seed_rollouts(urls)
    # Observe the queue boundary before the independent Go scheduler advances it.
    both("""CREATE FUNCTION hold_pending() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RETURN NULL; END $$;
        CREATE TRIGGER hold_pending BEFORE UPDATE ON task_run
            FOR EACH ROW WHEN (OLD.status='PENDING') EXECUTE FUNCTION hold_pending();
        INSERT INTO task(project,id,plan_id,instance,environment,type)
            SELECT 'alpha',i,5,'local','test','DATABASE_MIGRATE' FROM generate_series(10,13) i;
        INSERT INTO task_run(project,id,task_id,attempt,status)
            VALUES ('alpha',80,11,2,'FAILED'),('alpha',81,12,1,'CANCELED'),('alpha',82,13,0,'DONE');
        INSERT INTO plan_webhook_delivery(project,plan_id,event_type)
            VALUES ('hidden',5,'PIPELINE_FAILED'),('alpha',6,'PIPELINE_FAILED')""")
    records=[]

    def check(label,*,parent=PARENT,tasks=None,subject=OWNER,rest=False,race=None,
              created=(),expect=200,reset=None,**options):
        both("""DELETE FROM audit_log;
              DELETE FROM task_run WHERE project='alpha' AND id>=90;
              UPDATE task SET payload='{}',instance='local' WHERE project='alpha' AND id=10;
              INSERT INTO plan_webhook_delivery(project,plan_id,event_type)
              VALUES ('alpha',5,'PIPELINE_FAILED') ON CONFLICT DO NOTHING""")
        if tasks is None:
            tasks=[task(10)]
        answers=[attempt(url,port,parent,tasks,subject,rest,race,options) for url,port in zip(urls,ports)]
        assert answers[0]==answers[1],(label,answers)
        answer=answers[0]
        assert answer['reply']['status']==expect,(label,answer)
        assert [r[0] for r in answer['runs']]==list(created),(label,answer)
        assert answer['ids']==list(range(101,101+len(created)))
        for i,n,status,creator,_,payload in answer['runs']:
            assert n=={11:3,12:2}.get(i,0) and status=='PENDING'
            assert creator==('a@example.com' if subject==OWNER else 'b@example.com')
            assert payload==({'skipPriorBackup':True} if options.get('skipPriorBackup') else {})
        if reset is None:
            reset=expect==200
        assert len(answer['ledger'])==(2 if reset else 3),(label,answer)
        records.append(dict(name=label,**answer))
        return answer['runs']

    both("UPDATE task SET type='DATABASE_UPDATE' WHERE project='alpha' AND id=10")
    check('unknown task type',expect=500)
    both("UPDATE task SET type='DATABASE_MIGRATE' WHERE project='alpha' AND id=10")
    check('manual',created=[10])
    check('sorted retry',tasks=[task(i) for i in [12,13,10,11,12]],created=[10,11,12])
    scheduled=check('schedule',created=[10],runTime='2099-03-04T05:06:07.123456789Z',skipPriorBackup=True)
    assert scheduled[0][4].startswith('2099-03-04T05:06:07.123456')
    check('gateway',rest=True,created=[10],skipPriorBackup=True)
    check('other parent stage',parent=PARENT[:-1]+'prod',created=[10])
    check('missing task',tasks=[task(99)])
    check('wrong environment',tasks=[task(7)])
    check('foreign name',tasks=[task(10).replace('alpha','hidden')],created=[10])
    check('done',tasks=[task(13)])
    check('skipped',tasks=[task(4),task(10)],expect=400)
    check('mixed stages',tasks=[task(7,'prod'),task(10)],expect=400)
    check('missing stage',tasks=[task(10,'bad')],expect=400)
    check('empty',tasks=[],expect=400)
    check('invalid task',tasks=['bad'],expect=400)
    check('wildcard task',tasks=[task('-')],expect=400)
    check('invalid parent',parent='projects/alpha/plans/5',expect=400)
    check('absent plan',parent=PARENT.replace('/5/','/77/'),expect=404)
    check('deleted plan',parent=PARENT.replace('/5/','/6/'),expect=400)
    check('outside',parent=PARENT.replace('alpha','outside'),expect=404)
    check('anonymous',subject=None,expect=401)
    for status in ['PENDING','AVAILABLE','RUNNING','DONE']:
        check('concurrent '+status,race=f"""INSERT INTO task_run(project,id,task_id,attempt,status,run_at)
            VALUES ('alpha',90,10,0,'{status}','2099-01-01')""")
    check('concurrent skip',race="""UPDATE task SET payload='{"skipped":true}' WHERE project='alpha' AND id=10""")
    check('concurrent move',race="UPDATE task SET instance='scoped' WHERE project='alpha' AND id=10",expect=400,reset=True)
    both("UPDATE instance SET deleted=true WHERE resource_id='local'")
    check('archived',expect=400,reset=True)
    both("""UPDATE instance SET deleted=false WHERE resource_id='local';
        CREATE FUNCTION reject_run() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'synthetic failure'; END $$;
        CREATE TRIGGER reject_run BEFORE INSERT ON task_run FOR EACH ROW
        WHEN (NEW.task_id=11) EXECUTE FUNCTION reject_run()""")
    check('rollback',tasks=[task(10),task(11)],expect=500,reset=True)
    both("""DROP TRIGGER reject_run ON task_run;
        UPDATE project SET setting='{"requireIssueApproval":true}' WHERE resource_id='alpha'""")
    check('approved',created=[10])
    both("""UPDATE issue SET payload='{}' WHERE project='alpha' AND id=105""")
    check('unapproved',expect=400)
    both("""UPDATE issue SET payload='{"approval":{"approvalFindingDone":true,"approvalInputVersion":"2"}}'
        WHERE project='alpha' AND id=105""")
    check('stale approval',expect=400)
    both("UPDATE issue SET plan_id=NULL WHERE project='alpha' AND id=105")
    check('missing issue',expect=400)
    both("""UPDATE plan SET config='{"specs":[{"id":"s","changeDatabaseConfig":{"release":"projects/alpha/releases/r"}}]}'
        WHERE project='alpha' AND id=5""")
    check('release exception',created=[10])
    both("""UPDATE project SET setting='{}' WHERE resource_id='alpha'""")
    check('project permission',subject=USER,created=[10])
    both("""UPDATE policy SET payload='{"bindings":[{"role":"roles/projectDeveloper","members":["users/b@example.com"]}]}'
        WHERE resource='projects/alpha' AND type='IAM';
        UPDATE policy SET payload='{"roles":["roles/projectDeveloper"]}'
        WHERE resource='environments/prod' AND type='ROLLOUT'""")
    check('no grant',subject=USER,expect=403)
    check('environment permission',subject=USER,tasks=[task(7,'prod')],created=[7])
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
    with tempfile.TemporaryDirectory(prefix='bb-task-run-batch-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='task-run-batch') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/task-run-batch.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/task-run-batch-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
