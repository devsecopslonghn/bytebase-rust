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

def verify(urls, engine):
    for url in urls:
        sql(url,SEED.replace('POSTGRES', engine))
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
    # MySQL resolves its backup database before opening the driver.
    # PostgreSQL keeps backups in a schema in the source database.
    for url in urls:
        statement = 'UPDATE public.t SET a=1 WHERE id=1;' if engine=='POSTGRES' else 'UPDATE t SET a=1 WHERE id=1;'
        if engine=='REDIS':
            statement='SET fixture synthetic'
        # An instance can list sources without offering an admin connection.
        # A read-only endpoint must never be used to execute a migration.
        sql(url, """UPDATE instance SET metadata=metadata ||
                '{"dataSources":[{"id":"reader","type":"READ_ONLY","host":"127.0.0.1","port":"1"},
                                 {"id":"second","type":2,"host":"127.0.0.1","port":"2"}]}'::jsonb
              WHERE resource_id='local';
            INSERT INTO sheet_blob(sha256,content)
              SELECT sha256(convert_to('UPDATE public.t SET a=1 WHERE id=1;', 'UTF8')), 'UPDATE public.t SET a=1 WHERE id=1;';
            INSERT INTO sheet_blob_ref(project,sha256)
              SELECT 'alpha',sha256 FROM sheet_blob WHERE content='UPDATE public.t SET a=1 WHERE id=1;';
            INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
              SELECT 'alpha',n,3,'local','prod','used','DATABASE_MIGRATE',
                jsonb_build_object('sheetSha256',encode(sha256,'hex'),'enablePriorBackup',n=8)
              FROM generate_series(7,8) n CROSS JOIN sheet_blob WHERE content='UPDATE public.t SET a=1 WHERE id=1;';
            INSERT INTO task_run(project,id,task_id,attempt,status)
              VALUES ('alpha',7,7,0,'AVAILABLE'),('alpha',8,8,0,'AVAILABLE')""".replace("UPDATE public.t SET a=1 WHERE id=1;",statement))
    from verify_task_pg import wait_for
    for url in urls:
        wait_for(url,"SELECT count(*) FROM task_run WHERE id IN (7,8) AND status='FAILED'",'2')
    final,other=map(observe,urls)
    assert final==other,(final,other)
    assert final['history']==go['history'] and final['delivery']==go['delivery']
    expected=['PRIOR_BACKUP_START']
    if engine!='REDIS':
        expected.append('PRIOR_BACKUP_END')
    assert [v[3]['type'] for v in final['logs'][2:]]==expected
    assert all(v[:3]==['alpha',8,True] for v in final['logs'][2:])
    missing='backup database "instances/local/databases/bbdataarchive" not found'
    details={r[1]:r[3]['detail'] for r in final['runs'] if r[1] in (7,8)}
    assert 'admin data source not found' in details[7]
    if engine=='REDIS':
        assert details[8]==details[7]
    if engine in ('MYSQL','MARIADB'):
        assert details[8]==missing
        assert final['logs'][-1][3]['priorBackupEnd']['error']==missing
        for url in urls:
            sql(url, """INSERT INTO db(instance,project,name) VALUES ('local','alpha','bbdataarchive');
                INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
                SELECT project,n,plan_id,instance,environment,db_name,type,payload FROM task
                CROSS JOIN generate_series(9,10) n WHERE project='alpha' AND id=8;
                INSERT INTO task_run(project,id,task_id,attempt,status,payload) VALUES
                ('alpha',9,9,0,'AVAILABLE','{}'),
                ('alpha',10,10,0,'AVAILABLE','{"skipPriorBackup":true}')""")
        for url in urls:
            wait_for(url,"SELECT count(*) FROM task_run WHERE id IN (9,10) AND status='FAILED'",'2')
        final,other=map(observe,urls)
        assert final==other,(final,other)
        assert final['history']==go['history'] and final['delivery']==go['delivery']
        assert [v[3]['type'] for v in final['logs'][4:]]==['PRIOR_BACKUP_START','PRIOR_BACKUP_END']
        assert all(v[:3]==['alpha',9,True] for v in final['logs'][4:])
        errors={r[1]:r[3]['detail'] for r in final['runs'] if r[1] in (9,10)}
        assert errors[10]==details[7]
        assert 'admin data source not found' in errors[9] and errors[9]==final['logs'][-1][3]['priorBackupEnd']['error']
    else:
        assert 'admin data source not found' in details[8]
    if engine=='POSTGRES':
        return release_failures(urls,final)
    return final


def release_failures(urls,prior):
    from verify_task_pg import wait_for
    # Release validation precedes prior backup for tasks with a baseline.
    for url in urls:
        sql(url,"""INSERT INTO release(project,train,iteration,release_id,creator,payload)
            SELECT 'alpha','input',n,id,'a@example.com',payload
            FROM (VALUES
              (1,'empty','{"type":"DECLARATIVE"}'::jsonb),
              (2,'many','{"type":"DECLARATIVE","files":[{},{}]}'::jsonb),
              (3,'absent',jsonb_build_object('type','DECLARATIVE','files',
                   jsonb_build_array(jsonb_build_object('sheetSha256',repeat('a',64))))),
              (4,'invalid','{}'::jsonb),
              (5,'duplicate','{"type":"VERSIONED"}'::jsonb),
              (6,'duplicate','{"type":"DECLARATIVE"}'::jsonb),
              (7,'schema',jsonb_build_object('type','DECLARATIVE','files',
                 jsonb_build_array(jsonb_build_object('version','v7','path','artificial.sql',
                   'sheetSha256',(SELECT encode(sha256,'hex') FROM sheet_blob
                       WHERE content='UPDATE public.t SET a=1 WHERE id=1;')))))
            ) AS names(n,id,payload);
            INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
            SELECT 'alpha',n,3,'local','prod','used','DATABASE_MIGRATE',
                   jsonb_build_object('release',ref,'enablePriorBackup',true)
            FROM (VALUES (20,'short'), (21,'projects//releases/x'), (22,'projects/alpha/wrong/x'),
                (23,'projects/alpha/releases/empty'), (24,'projects/alpha/releases/many'),
                (25,'projects/alpha/releases/absent'), (26,'projects/alpha/releases/invalid'),
                (27,'projects/alpha/releases/duplicate'), (28,'projects/alpha/releases/schema')
            ) AS refs(n,ref);
            INSERT INTO task_run(project,id,task_id,attempt,status)
            SELECT project,id,id,0,'AVAILABLE' FROM task WHERE project='alpha' AND id BETWEEN 20 AND 28""")
    for url in urls:
        wait_for(url,"SELECT count(*) FROM task_run WHERE id BETWEEN 20 AND 28 AND status='FAILED'",'9')
    go,rust=map(observe,urls)
    assert go==rust,(go,rust)
    for key in ('history','delivery','audit'):
        assert go[key]==prior[key],go[key]
    events=go['logs'][len(prior['logs']):]
    assert len(events)==1 and events[0][:3]==['alpha',28,True],events
    assert events[0][3]==dict(type='RELEASE_FILE_EXECUTE',releaseFileExecute=dict(version='v7')),events
    for project,n,status,result,started,owned in go['runs']:
        if 20<=n<=28:
            assert project=='alpha' and status=='FAILED' and result['detail'] and started and owned
    return go


def restart(root,urls,binaries):
    from contextlib import ExitStack
    from verify_logout import app
    from verify_task_pg import wait_for
    for url in urls:
        sql(url,"""INSERT INTO replica_heartbeat VALUES ('expired-owner',now()-interval '2 minutes');
            INSERT INTO task_run(project,id,task_id,attempt,status,replica_id,started_at)
            VALUES ('alpha',11,2,1,'RUNNING','expired-owner',now());
            INSERT INTO task_run(project,id,task_id,attempt,status)
            VALUES ('alpha',12,3,1,'AVAILABLE')""")
    with ExitStack() as stack:
        for i,(url,binary) in enumerate(zip(urls,binaries)):
            stack.enter_context(app(binary,url,root,go=i==0,prefix='task-executor',
                                    logsuffix='-restart',go_args=['--ha'] if i==0 else []))
        for url in urls:
            wait_for(url,"SELECT count(*) FROM task_run WHERE id IN (11,12) AND status='FAILED'",'2')
        states=[observe(url) for url in urls]
        assert states[0]==states[1],states
        state=states[0]
        rows={r[1]:r for r in state['runs'] if r[1] in (11,12)}
        assert rows[11][3]=={'detail':'Task run abandoned: owning replica stopped responding'}
        assert rows[12][3]=={'detail':'release gone not found'} and rows[12][4:] == [True,True]
        assert state['history']==2 and state['audit']==0 and len(state['delivery'])==4
        assert len(state['logs'])==3 and state['logs'][-1][3]['type']=='PRIOR_BACKUP_START'
        return [rows[11],rows[12]]


def main():
    parser=argparse.ArgumentParser()
    for name in ('source','binary','go-binary'):
        parser.add_argument('--'+name,required=True,type=Path)
    args=parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=args.source,check=True)
    cases={}
    for engine in ('POSTGRES','MYSQL','MARIADB','REDIS'):
        with tempfile.TemporaryDirectory(prefix='bb-executor-') as tmp:
            binaries=(args.go_binary.resolve(),args.binary.resolve())
            recovered=[]
            def after_stop(urls):
                recovered.extend(restart(Path(tmp),urls,binaries))
            with servers(Path(tmp),*binaries,prefix='task-executor',
                         after_stop=after_stop if engine=='REDIS' else None) as (urls,_,_):
                cases[engine]=verify(urls,engine)
            if engine=='REDIS':
                assert len(recovered)==2
                cases[engine]['restart']=recovered
    summary=dict(source=PIN,cases=len(cases['REDIS']['restart'])+sum(len(c['runs']) for c in cases.values()),web_calls=0,status='passed',services_cleaned=True)
    Path('benchmarks/results/task-executor-cases.json').write_text(json.dumps(dict(summary=summary,state=cases),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
