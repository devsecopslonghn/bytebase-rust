#!/usr/bin/env python3
"""Observe failure during baseline sync and migration input resolution."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time
from verify_login import PIN,servers,sql

SEED="""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','alpha','A'),('ws-a','beta','B');
    INSERT INTO instance(workspace,resource_id,environment,metadata)
        VALUES ('ws-a','local','prod','{"engine":"POSTGRES"}');
    INSERT INTO db(instance,project,name) VALUES ('local','alpha','fresh'),
        ('local','alpha','used'),('local','beta','other');
    INSERT INTO changelog(instance,db_name,status) VALUES ('local','used','DONE'),('local','other','DONE');
    INSERT INTO plan(project,id,creator,name,description)
        SELECT p,n,'a@example.com','plan','' FROM unnest(ARRAY['alpha','beta']) p CROSS JOIN generate_series(1,3) n;
    INSERT INTO plan_webhook_delivery(project,plan_id,event_type) VALUES ('alpha',2,'PIPELINE_COMPLETED');
    INSERT INTO release(project,creator,release_id,deleted) VALUES ('alpha','a@example.com','gone',true);
    INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
        SELECT 'alpha',n,least(n,3),'local','prod',CASE WHEN n=1 THEN 'fresh' ELSE 'used' END,
        'DATABASE_MIGRATE',CASE WHEN n=2 THEN jsonb_build_object('sheetSha256',repeat('F',64))
            WHEN n=3 THEN '{"release":"projects/alpha/releases/gone"}'::jsonb
            WHEN n=4 THEN '{"release":"projects/alpha/releases/unknown"}'::jsonb
            ELSE '{}'::jsonb END FROM generate_series(1,5) n;
    INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
        VALUES ('beta',1,1,'local','prod','other','DATABASE_MIGRATE','{"sheetSha256":"bad"}');
    INSERT INTO task(project,id,plan_id,instance,environment,db_name,type)
        VALUES ('beta',6,2,'local','prod','other','DATABASE_MIGRATE');
    CREATE FUNCTION cancel_started() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
        UPDATE task_run SET status='CANCELED',updated_at=now() WHERE project=NEW.project AND id=NEW.id;
        RETURN NULL;
    END $$;
    CREATE TRIGGER cancel_started AFTER UPDATE OF started_at ON task_run
        FOR EACH ROW WHEN (NEW.id=6 AND NEW.started_at IS NOT NULL) EXECUTE FUNCTION cancel_started();
    INSERT INTO task_run(project,id,task_id,attempt,status)
        SELECT project,id,id,0,CASE WHEN id=5 THEN 'CANCELED' ELSE 'AVAILABLE' END FROM task"""

def observe(url):
    return json.loads(sql(url,"""SELECT json_build_object(
        'runs',(SELECT json_agg(json_build_array(r.project,r.id,r.status,r.result,
            r.started_at BETWEEN r.created_at AND r.updated_at,
            EXISTS(SELECT FROM replica_heartbeat h WHERE h.replica_id=r.replica_id)) ORDER BY r.project,r.id)
            FROM task_run r),
        'logs',(SELECT json_agg(json_build_array(l.project,l.task_run_id,
            l.payload->>'replicaId'=r.replica_id,l.payload-'replicaId') ORDER BY l.created_at)
            FROM task_run_log l JOIN task_run r ON r.project=l.project AND r.id=l.task_run_id),
        'delivery',(SELECT json_agg(json_build_array(project,plan_id,event_type) ORDER BY project,plan_id)
            FROM plan_webhook_delivery),
        'history',(SELECT count(*) FROM changelog),
        'audit',(SELECT count(*) FROM audit_log))"""))

def verify(urls):
    for url in urls:
        sql(url,SEED)
    for url in urls:
        deadline=time.monotonic()+20
        while sql(url,"SELECT count(*) FROM task_run WHERE status IN ('FAILED','CANCELED')")!='7'  or sql(url,'SELECT count(*) FROM plan_webhook_delivery')!='4':
            assert time.monotonic()<deadline,observe(url)
            time.sleep(.15)
    go,rust=map(observe,urls)
    assert go==rust,(go,rust)
    assert go['history']==2 and go['audit']==0
    assert [v[3]['type'] for v in go['logs']]==['DATABASE_SYNC_START','DATABASE_SYNC_END']
    assert all(v[:3]==['alpha',1,True] for v in go['logs'])
    assert go['delivery']==[['alpha',1,'PIPELINE_FAILED'],['alpha',2,'PIPELINE_COMPLETED'],
                            ['alpha',3,'PIPELINE_FAILED'],['beta',1,'PIPELINE_FAILED']]
    for _,i,status,result,started,owner in go['runs']:
        if i==6:
            assert status=='CANCELED' and started and owner and result=={}
        elif i==5:
            assert status=='CANCELED' and not started and not owner
        else:
            assert status=='FAILED' and result['detail'] and started and owner
    # The sheet exists and the baseline is current. Missing driver setup
    # precedes the schema lookup for a requested prior backup.
    for url in urls:
        sql(url, """INSERT INTO sheet_blob(sha256,content)
              SELECT sha256(convert_to('UPDATE public.t SET a=1 WHERE id=1;', 'UTF8')), 'UPDATE public.t SET a=1 WHERE id=1;';
            INSERT INTO sheet_blob_ref(project,sha256)
              SELECT 'alpha',sha256 FROM sheet_blob WHERE content='UPDATE public.t SET a=1 WHERE id=1;';
            INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
              SELECT 'alpha',n,3,'local','prod','used','DATABASE_MIGRATE',
                jsonb_build_object('sheetSha256',encode(sha256,'hex'),'enablePriorBackup',n=8)
              FROM generate_series(7,8) n CROSS JOIN sheet_blob WHERE content='UPDATE public.t SET a=1 WHERE id=1;';
            INSERT INTO task_run(project,id,task_id,attempt,status)
              VALUES ('alpha',7,7,0,'AVAILABLE'),('alpha',8,8,0,'AVAILABLE')""")
    from verify_task_pg import wait_for
    for url in urls:
        wait_for(url,"SELECT count(*) FROM task_run WHERE id IN (7,8) AND status='FAILED'",'2')
    final,other=map(observe,urls)
    assert final==other,(final,other)
    assert final['history']==go['history'] and final['delivery']==go['delivery']
    assert [v[3]['type'] for v in final['logs'][2:]]==['PRIOR_BACKUP_START','PRIOR_BACKUP_END']
    assert all(v[:3]==['alpha',8,True] for v in final['logs'][2:])
    assert all('admin data source not found' in r[3]['detail'] for r in final['runs'] if r[1] in (7,8))
    return final

def main():
    parser=argparse.ArgumentParser()
    for name in ('source','binary','go-binary'):
        parser.add_argument('--'+name,required=True,type=Path)
    args=parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=args.source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-executor-') as tmp:
        with servers(Path(tmp),args.go_binary.resolve(),args.binary.resolve(),prefix='task-executor') as (urls,_,_):
            cases=verify(urls)
    summary=dict(source=PIN,cases=len(cases["runs"]),web_calls=0,status='passed',services_cleaned=True)
    Path('benchmarks/results/task-executor-cases.json').write_text(json.dumps(dict(summary=summary,state=cases),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
