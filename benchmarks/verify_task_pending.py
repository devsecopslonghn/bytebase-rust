#!/usr/bin/env python3
"""Compare pending schedulers before executors claim the available rows."""
import argparse
from datetime import datetime
from contextlib import ExitStack
import json
import subprocess
import tempfile
import time
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_org_read import OWNER
from verify_plan_read import seed_plans
from verify_sessions import pg_tool
from verify_task_run_batch import PARENT,METHOD,task

HOLD="""CREATE FUNCTION hold_available() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RETURN NULL; END $$;
        CREATE TRIGGER hold_available BEFORE UPDATE ON task_run
          FOR EACH ROW WHEN (NEW.status='RUNNING' AND OLD.status='AVAILABLE')
          EXECUTE FUNCTION hold_available()"""

SEED="""UPDATE task SET type='DATABASE_MIGRATE';
    UPDATE project SET setting='{"parallelTasksPerRollout":2}' WHERE resource_id='alpha';
    INSERT INTO instance(workspace,resource_id,deleted,metadata)
        VALUES ('ws-a','offline',true,'{"engine":"POSTGRES"}');
    INSERT INTO task(project,id,plan_id,environment,instance,db_name,type,payload)
        SELECT 'alpha',i,CASE WHEN i<14 THEN 5 ELSE 6 END,'test',
        CASE WHEN i=18 THEN 'offline' ELSE 'local' END,
        CASE WHEN i IN (11,12,14,15) THEN 'shared' ELSE 'db'||i END,
        'DATABASE_MIGRATE',CASE WHEN i IN (11,12,14) THEN
          '{"release":"projects/alpha/releases/r"}' ELSE '{}' END::jsonb
        FROM generate_series(10,18) i;
    INSERT INTO task_run(project,id,task_id,attempt,status,run_at,payload)
        SELECT 'alpha',i,i,0,CASE WHEN i=10 THEN 'RUNNING' ELSE 'PENDING' END,
        CASE WHEN i=17 THEN '2099-01-01'::timestamptz END,
        '{"skipPriorBackup":true}' FROM generate_series(10,18) i;
    INSERT INTO project(resource_id,workspace,name,deleted) VALUES ('closed','ws-a','closed',true);
    INSERT INTO plan(project,id,creator,name,description) VALUES ('closed',5,'a@example.com','closed','');
    INSERT INTO task(project,id,plan_id,environment,instance,db_name,type)
        VALUES ('closed',10,5,'test','local','closed','DATABASE_MIGRATE');
    INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('closed',10,10,0,'PENDING')"""


def state(url):
    return json.loads(sql(url,"""SELECT json_agg(json_build_array(project,id,status,payload)
        ORDER BY project,id) FROM task_run WHERE id>=10"""))


def verify(urls,ports):
    seed_plans(urls)
    records=[]
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    def both(stmt):
        for url in urls:
            sql(url,stmt)
    def wake():
        for port in ports:
            reply=call(port,dict(parent=PARENT,tasks=[task(99)]),'',METHOD,headers)
            assert reply['status']==200,reply
    def compare(label,available,waiting=(),limit=12):
        deadline=time.monotonic()+limit
        while True:
            snapshots=[state(url) for url in urls]
            if all([i for p,i,status,_ in rows if status=='AVAILABLE']==available and
                   [i for p,i,_,v in rows if 'schedulerInfo' in v]==list(waiting)
                   for rows in snapshots):
                break
            assert time.monotonic()<deadline,(label,snapshots)
            time.sleep(.08)
        for rows in snapshots:
            for _,_,_,payload in rows:
                if 'schedulerInfo' in payload:
                    stamp=payload['schedulerInfo'].pop('reportTime')
                    assert stamp.endswith('Z') and abs(time.time()-datetime.fromisoformat(stamp).timestamp())<30
        assert snapshots[0]==snapshots[1],(label,snapshots)
        for p,i,status,payload in snapshots[0]:
            if status=='AVAILABLE':
                assert payload=={}
            if 'schedulerInfo' in payload:
                assert payload==dict(schedulerInfo=dict(waitingCause=dict(parallelTasksLimit=True)))
            if p=='closed' or i in (17,18):
                assert status=='PENDING'
            records.append(dict(phase=label,project=p,id=i,status=status,payload=payload))

    both(HOLD)
    with ExitStack() as stack:
        locks=[]
        for url in urls:
            lock=stack.enter_context(subprocess.Popen(
                [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True))
            lock.stdin.write("BEGIN;SELECT pg_advisory_xact_lock(1001::bigint);\n")
            lock.stdin.flush()
            assert lock.stdout.readline()=='\n'
            locks.append(lock)
        both(SEED)
        wake()
        time.sleep(5.3)
        compare('other scheduler owns lock',[])
        for lock in locks:
            lock.communicate("COMMIT;\n",timeout=5)
            assert lock.returncode==0
    compare('poll after unlock',[11,15,16],[13])
    both("UPDATE task_run SET status='DONE' WHERE project='alpha' AND id=10")
    wake()
    compare('free rollout slot',[11,13,15,16])
    both("UPDATE task_run SET status='DONE' WHERE project='alpha' AND id=11")
    wake()
    compare('next release for same database',[12,13,15,16])
    both("UPDATE task_run SET status='DONE' WHERE project='alpha' AND id IN (12,15)")
    wake()
    compare('release in another plan',[13,14,16])
    # Four independent wakeups in ten seconds require local notifications.
    # Keep the deadline separate for each server.
    for backend,url,port in zip(('go','rust'),urls,ports,strict=True):
        deadline=time.monotonic()+10
        for _ in range(4):
            sql(url,"UPDATE task_run SET status='PENDING' WHERE project='alpha' AND id=13")
            reply=call(port,dict(parent=PARENT,tasks=[task(99)]),'',METHOD,headers)
            assert reply['status']==200,reply
            while time.monotonic()<deadline:
                if sql(url,"SELECT status FROM task_run WHERE project='alpha' AND id=13")=='AVAILABLE':
                    break
                time.sleep(.05)
            else:
                raise AssertionError((backend,'pending scheduler did not wake',state(url)))
    compare('four wakeups',[13,14,16])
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
    with tempfile.TemporaryDirectory(prefix='bb-task-pending-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='task-pending') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/task-pending.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/task-pending-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
