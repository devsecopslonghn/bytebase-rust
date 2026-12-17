#!/usr/bin/env python3
"""Compare instance lifecycle, audits, quota and task guards on disposable metadata databases."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_database_catalog import seed

from verify_project_create import snapshot

def state(url):
    return json.loads(sql(url,"""SELECT json_build_object(
        'instance',(SELECT json_agg(json_build_array(resource_id,project,deleted,metadata) ORDER BY resource_id) FROM instance),
        'db',(SELECT json_agg(json_build_array(instance,name,project,deleted) ORDER BY instance,name) FROM db),
        'schema',(SELECT count(*) FROM db_schema),
        'tasks',(SELECT count(*) FROM task),
        'runs',(SELECT count(*) FROM task_run))"""))

def rollback(url,port):
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    path='/bytebase.v1.InstanceService/DeleteInstance'
    sql(url,"""CREATE FUNCTION stop_purge() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'fixture purge'; END $$;
        CREATE TRIGGER stop_purge BEFORE DELETE ON instance FOR EACH ROW EXECUTE FUNCTION stop_purge()""")
    try:
        before=state(url)
        answer=call(port,dict(name='instances/shared',purge=True),'',path,headers)
        assert answer['status']==500 and 'fixture purge' in answer['body']['message'],answer
        assert before==state(url)
    finally:
        sql(url,"DROP TRIGGER stop_purge ON instance; DROP FUNCTION stop_purge()")


def quota_race(url,port):
    count=int(sql(url,"SELECT count(*) FROM instance WHERE workspace='ws-a' AND NOT deleted"))
    assert count<9
    sql(url,f"""INSERT INTO instance(resource_id,workspace,metadata,deleted)
        SELECT 'race-'||n,'ws-a','{{}}',n>9-{count} FROM generate_series(1,11-{count}) n""")
    names=[f'instances/race-{n-count}' for n in (10,11)]
    attempts=[("UndeleteInstance",dict(name=name)) for name in names]
    return race_for_last_slot(url,port,attempts)

def race_for_last_slot(url,port,attempts):
    from concurrent.futures import ThreadPoolExecutor
    from verify_sessions import pg_tool
    import time
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    with ThreadPoolExecutor(2) as pool, subprocess.Popen(
        [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
    ) as lock:
        try:
            lock.stdin.write("BEGIN; SELECT pg_backend_pid() FROM pg_advisory_xact_lock(1009,hashtext('ws-a'));\n")
            lock.stdin.flush()
            pid=int(lock.stdout.readline())
            requests=[pool.submit(call,port,req,'','/bytebase.v1.InstanceService/'+method,headers) for method,req in attempts]
            deadline=time.monotonic()+8
            while time.monotonic()<deadline:
                waiting=sql(url,"SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND classid=1009 AND objid=hashtext('ws-a')::oid AND database=(SELECT oid FROM pg_database WHERE datname=current_database())")
                if waiting=='2':break
                time.sleep(.025)
            else:raise AssertionError(('quota writers did not block',pid,waiting))
            lock.stdin.write('COMMIT;\n')
            lock.stdin.flush()
            replies=[r.result(timeout=10) for r in requests]
            statuses=sorted(r['status'] for r in replies)
            assert statuses==[200,429],replies
            assert sql(url,"SELECT count(*) FROM instance WHERE workspace='ws-a' AND NOT deleted")=='10'
        finally:
            lock.stdin.close()
            lock.wait(timeout=5)
            sql(url,"DELETE FROM instance WHERE resource_id LIKE 'race-%'")
    return statuses


def verify(urls,ports):
    seed(urls)
    for url in urls:
        sql(url,"""INSERT INTO project(workspace,resource_id,name) VALUES('ws-a','default-ws-a','Default') ON CONFLICT DO NOTHING;
        UPDATE instance SET metadata=metadata || '{"activation":true}'::jsonb WHERE resource_id IN ('local','shared');
        INSERT INTO instance(resource_id,workspace,metadata) VALUES('blank','ws-a','{}');
        INSERT INTO plan(id,project,creator,name,description) VALUES(1,'alpha','a@example.com','Fixture','');
        INSERT INTO task(id,project,plan_id,instance,type) VALUES(1,'alpha',1,'local','DATABASE_SCHEMA_UPDATE');
        INSERT INTO task_run(id,project,task_id,attempt,status) VALUES(1,'alpha',1,1,'RUNNING')""")
    records=[]
    shared='instances/shared'
    local='projects/alpha/instances/local'
    blank='instances/blank'
    archive='projects/archived/instances/owned-archive'
    def check(label,name=shared,subject=OWNER,restore=False,rest=False,**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        answers=[]
        method='UndeleteInstance' if restore else 'DeleteInstance'
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                from urllib.parse import urlencode
                route='/v1/'+name+(':undelete' if restore else '?'+urlencode(fields))
                reply=rest_call(port,'POST' if restore else 'DELETE',route,{} if restore else None,headers)
            else:reply=call(port,dict(name=name,**fields),'','/bytebase.v1.InstanceService/'+method,headers)
            after=state(url)
            answers.append((reply,snapshot(url)['audit'],before!=after,after))
        a,audit,changed,_=answers[0]
        assert answers[0][0]==answers[1][0],(label,a,answers[1][0])
        assert answers[0][1]==answers[1][1],(label,audit,answers[1][1])
        assert answers[0][2:]==answers[1][2:],(label,answers[0][3],answers[1][3])
        if label=='expired sample':assert a['status']==400,label
        if label=='quota':assert a['status']==429,label
        if a['status']!=200:assert not changed,label
        if label=='force':assert all(d[2]=='default-ws-a' for d in after['db'] if d[0]=='shared')
        if label=='local purge':assert after['runs']==after['tasks']==0
        records.append(dict(name=label,reply=a,audit=audit,changed=changed))
    check('anonymous',subject='')
    check('bad','invalid')
    check('foreign','instances/foreign')
    check('missing','instances/none')
    check('denied',subject=USER)
    check('active',restore=True)
    check('purge active',purge=True)
    check('project force',local,force=True)
    check('running',local)
    for url in urls:sql(url,"UPDATE task_run SET status='DONE'")
    check('transfers')
    check('blank REST',blank,rest=True)
    check('blank again',blank)
    check('blank restore',blank,restore=True,rest=True)
    check('local member',local,USER)
    check('local',local)
    for url in urls:sql(url,"UPDATE task_run SET status='AVAILABLE'")
    check('local blocked',local,restore=True)
    check('already deleted running',local)
    for url in urls:sql(url,"UPDATE task_run SET status='DONE'")
    check('local restore',local,restore=True)
    check('archive',archive)
    check('archive restore',archive,restore=True)
    check('force',force=True)
    check('restore',restore=True)
    check('delete moved')
    for url,port in zip(urls,ports):rollback(url,port)
    check('purge',purge=True)
    check('purged')
    check('local REST',local,rest=True)
    check('local purge',local,purge=True)
    check('local purged',local,restore=True)
    for url in urls:
        sql(url,"""INSERT INTO sample_instance_setup(workspace,replica_id,activated_at,deleted_at,payload) VALUES(
        'ws-a','fixture',now(),now(),'{"instances":[{"instanceId":"retired","projectId":"alpha","roleName":"reader","title":"Example","databaseName":"demo"}]}')""")
    check('expired sample','instances/retired',restore=True)
    for url in urls:
        sql(url,"""DELETE FROM sample_instance_setup;
        INSERT INTO instance(resource_id,workspace,metadata) SELECT 'quota-'||id,'ws-a','{}' FROM generate_series(1,10) id""")
    check('quota','instances/retired',restore=True)
    for url in urls:sql(url,"DELETE FROM instance WHERE resource_id LIKE 'quota-%'")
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
    with tempfile.TemporaryDirectory(prefix='bb-instance-lifecycle-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='instance-lifecycle') as (urls,port,rust):
            records=verify(urls,[port,rust])
            races=[quota_race(url,server) for url,server in zip(urls,[port,rust])]
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/instance-lifecycle.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(quota_races=races,purge_rollbacks=2,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/instance-lifecycle-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
