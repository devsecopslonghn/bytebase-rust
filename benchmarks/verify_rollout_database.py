#!/usr/bin/env python3
"""Compare create-database rollout tasks and the exact persisted creation sheets."""
import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER
from verify_plan_read import seed_plans
from verify_project_create import snapshot
from verify_rollout_create import METHOD,PARENT

ENGINES='POSTGRES COCKROACHDB MYSQL TIDB MARIADB OCEANBASE MSSQL REDSHIFT MONGODB CLICKHOUSE SNOWFLAKE STARROCKS DORIS HIVE'.split()


def verify(urls,ports):
    seed_plans(urls)
    def both(query):
        for url in urls:
            sql(url,query)
    both("""CREATE FUNCTION hold_pending() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RETURN NULL; END $$;
            CREATE TRIGGER hold_pending BEFORE UPDATE ON task_run
            FOR EACH ROW WHEN (OLD.status='PENDING') EXECUTE FUNCTION hold_pending();
            INSERT INTO plan(project,id,creator,name,description,created_at,updated_at)
            SELECT 'alpha',i,'a@example.com','Example','','2025-01-01','2025-01-02'
            FROM generate_series(201,270) i""")
    for engine in ENGINES+['SPANNER','scoped','bare']:
        meta=dict(engine='POSTGRES' if engine in ('scoped','bare') else engine,
                  mysqlLowerCaseTableNames=1,
                  dataSources=[dict(type='ADMIN',id='main',username='operator',host='127.0.0.1',port='1')])
        if engine=='bare':
            meta.pop('dataSources')
        project="'alpha'" if engine=='scoped' else 'NULL'
        both(f"""INSERT INTO instance(workspace,project,resource_id,environment,metadata)
            VALUES ('ws-a',{project},'create-{engine.lower()}','test','{json.dumps(meta)}')""")
    records=[]
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    def check(label,engine='POSTGRES',*,stage=None,rest=False,expect=200,repeat=None,
              issue=False,**opts):
        i=repeat or 201+len(records)
        cfg=dict(target='instances/create-'+engine.lower(),database='App_'+engine,
                 characterSet='UTF8',collation='en_US',owner='db"owner')
        if engine in ('CLICKHOUSE','SNOWFLAKE'):
            cfg.update(characterSet='',collation='')
        if engine in ('MYSQL','MARIADB','OCEANBASE','TIDB','STARROCKS','CLICKHOUSE'):
            cfg.update(database='My`App_'+engine,cluster='cluster`one')
        if engine=='MONGODB':
            cfg.update(table='my"collection\\name\n')
        cfg.update(opts)
        config=dict(specs=[dict(id='new',createDatabaseConfig=cfg)])
        req=dict(parent=PARENT+str(i))
        if stage is not None:
            req['target']=stage
        if not repeat:
            both(f"""UPDATE plan SET config='{json.dumps(config)}' WHERE project='alpha' AND id={i}""")
        if issue:
            both(f"""INSERT INTO issue(project,id,plan_id,creator,name,type,status,payload)
                VALUES ('alpha',{i},{i},'a@example.com','linked','DATABASE_CHANGE','OPEN','{{}}')""")
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            reply=rest_call(port,'POST','/v1/'+req['parent']+'/rollout',req,headers) if rest else call(port,req,'',METHOD,headers)
            state=json.loads(sql(url,f"""SELECT json_build_object(
                'rollout',(SELECT config->'hasRollout' FROM plan WHERE project='alpha' AND id={i}),
                'tasks',(SELECT json_agg(json_build_array(id,instance,db_name,environment,type,payload) ORDER BY id)
                    FROM task WHERE project='alpha' AND plan_id={i}),
                'runs',(SELECT json_agg(json_build_array(r.task_id,r.creator,r.attempt,r.status,r.payload) ORDER BY r.task_id)
                    FROM task_run r JOIN task t ON r.task_id=t.id AND r.project=t.project WHERE r.project='alpha' AND t.plan_id={i}),
                'issue',(SELECT status FROM issue WHERE project='alpha' AND plan_id={i}),
                'sheets',(SELECT json_object_agg(encode(sha256,'hex'),content)
                    FROM sheet_blob JOIN sheet_blob_ref USING(sha256) WHERE project='alpha'),
                'blobs',(SELECT count(*) FROM sheet_blob))"""))
            audit=snapshot(url)['audit']
            if reply['status']==200:
                for entry in audit or []:
                    assert entry['response']==reply['body']
                for data in [reply['body']]+[entry['response'] for entry in audit or []]:
                    for group in data.get('stages',[]):
                        for task in group.get('tasks',[]):
                            if task.get('status')=='PENDING':
                                assert task['updateTime'].endswith('Z')
                                task['updateTime']='<pending>'
                    if 'updateTime' in data:
                        data['updateTime']='<updated>'
            answers.append(dict(reply=reply,state=state,audit=audit))
        assert answers[0]==answers[1],(label,answers)
        answer=answers[0]
        assert answer['reply']['status']==expect,(label,answer['reply'])
        state=answer['state']
        sheets=state.pop('sheets') or {}
        state['refs']=len(sheets)
        if expect==200:
            assert state['rollout'] and len(state['tasks'])==1
            task=state['tasks'][0]
            assert task[4]=='DATABASE_CREATE' and task[5]['specId']=='new'
            sha=task[5]['sheetSha256']
            state['statement']=sheets[sha]
            assert hashlib.sha256(sheets[sha].encode()).hexdigest()==sha
        else:
            assert not state['rollout'] and not state['tasks']
        records.append(dict(name=label,**answer))
        return state

    for engine in ENGINES:
        check(engine,engine)
    check('repeat',repeat=201)
    check('override environment',environment='environments/prod',stage='environments/test',issue=True)
    check('project scoped',target='projects/alpha/instances/create-scoped',rest=True)
    check('quoted name',database='App"DB',collation='')
    check('redshift connected owner','REDSHIFT',owner='operator')
    check('unsupported','SPANNER',expect=400)
    check('no admin',target='instances/create-bare',expect=400)
    check('invalid instance',target='bad',expect=400)
    check('missing instance',target='instances/missing',expect=400)
    check('wrong scope',target='instances/create-scoped',expect=400)
    check('missing name',database='',expect=400)
    check('missing owner',owner='',expect=400)
    check('missing charset','MYSQL',characterSet='',expect=400)
    check('missing collation','TIDB',collation='',expect=400)
    check('collection required','MONGODB',table='',expect=400)
    check('collation unsupported','CLICKHOUSE',collation='en_US',expect=400)
    check('charset unsupported','SNOWFLAKE',characterSet='abc',expect=400)
    both("""CREATE FUNCTION reject_write() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'synthetic failure'; END $$;
        CREATE TRIGGER reject_write BEFORE INSERT ON sheet_blob_ref
            FOR EACH ROW EXECUTE FUNCTION reject_write()""")
    before=records[-1]['state']['blobs']
    assert check('sheet rollback',database='FailRef',expect=400)['blobs']==before
    both("""DROP TRIGGER reject_write ON sheet_blob_ref;
        CREATE TRIGGER reject_write BEFORE INSERT ON task
            FOR EACH ROW EXECUTE FUNCTION reject_write()""")
    assert check('sheet survives task rollback',database='FailTask',expect=500)['blobs']==before+1
    both("DROP TRIGGER reject_write ON task")
    return records


def seed_worker(url,number,engine="POSTGRES"):
    from verify_task_pg import admin_metadata
    from verify_org_read import seed
    seed([url])
    metadata=json.loads(admin_metadata(number))
    metadata['engine']=engine
    sql(url,"""UPDATE setting SET value='{"environments":[{"id":"test"},{"id":"prod"}]}' WHERE name='ENVIRONMENT' AND workspace='ws-a'""")
    sql(url,f"""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','hidden','Hidden');
        INSERT INTO instance(resource_id,workspace,project,environment,metadata) VALUES
        ('managed','ws-a',NULL,'prod',$m${json.dumps(metadata)}$m$),
        ('project-db','ws-a','alpha','prod',$m${json.dumps(metadata)}$m$);
        INSERT INTO db(instance,project,name,deleted,metadata) VALUES
        ('managed','hidden','other',false,'{{}}'),('managed','hidden','reserved',true,'{{}}'),
        ('managed','alpha','waiting',false,'{{}}');
        CREATE FUNCTION reject_reservation() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'reservation rejected'; END $$;
        CREATE TRIGGER reject_reservation AFTER INSERT ON db FOR EACH ROW
        WHEN (NEW.name='rejected') EXECUTE FUNCTION reject_reservation()""")


def request_database(url,port,plan,name,owner='preview',scoped=False,environment=None,mysql=False):
    instance='project-db' if scoped else 'managed'
    target='projects/alpha/instances/project-db' if scoped else 'instances/managed'
    cfg=dict(target=target,owner=owner,database=name,characterSet='UTF8')
    if mysql:
        cfg.pop('owner')
        cfg.update(characterSet='utf8mb4',collation='utf8mb4_bin')
    if environment:
        cfg['environment']='environments/'+environment
    config=dict(specs=[dict(id='new',createDatabaseConfig=cfg)])
    sql(url,f"""DELETE FROM audit_log;
        INSERT INTO plan(project,id,creator,name,description,config)
        VALUES ('alpha',{plan},'a@example.com','Provision','','{json.dumps(config)}')""")
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    reply=call(port,dict(parent=PARENT+str(plan)), '',METHOD,headers)
    assert reply['status']==200,reply
    row=sql(url,f"""SELECT id,environment,db_name FROM task
        WHERE project='alpha' AND plan_id={plan} AND type='DATABASE_CREATE'""")
    task,stage,stored=row.split('|')
    assert stored==name and stage==(environment or 'prod'),row
    if not sql(url,f"SELECT id FROM task_run WHERE task_id={task} AND project='alpha'"):
        from verify_task_run_batch import METHOD as batch
        parent=PARENT+str(plan)+'/rollout/stages/'+stage
        reply=call(port,dict(parent=parent,tasks=[parent+'/tasks/'+task]),'',batch,headers)
        assert reply['status']==200,reply
    run=sql(url,f"SELECT id FROM task_run WHERE project='alpha' AND task_id={task}")
    assert run.isdigit(),run
    return instance,task,run


def observe_worker(url,managed,instance,name,plan,run):
    from verify_task_pg import wait_for
    wait_for(url,f"SELECT count(*) FROM task_run WHERE project='alpha' AND id={run} AND status IN ('DONE','FAILED','CANCELED')",'1')
    data=json.loads(sql(url,f"""SELECT json_build_object(
        'run',(SELECT json_build_array(status,result,started_at IS NOT NULL,replica_id IS NOT NULL)
              FROM task_run WHERE project='alpha' AND id={run}),
        'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at,ctid) FROM task_run_log
              WHERE project='alpha' AND task_run_id={run}),
        'db',(SELECT json_build_array(project,environment,deleted,metadata) FROM db
              WHERE instance='{instance}' AND name='{name}'),
        'schema',(SELECT json_build_array(metadata,raw_dump,synced_at IS NOT NULL) FROM db_schema
              WHERE instance='{instance}' AND db_name='{name}'),
        'history',(SELECT count(*) FROM sync_history WHERE instance='{instance}' AND db_name='{name}'),
        'changelog',(SELECT count(*) FROM changelog WHERE instance='{instance}' AND db_name='{name}'))"""))
    if data['db'] and 'lastSyncTime' in data['db'][3]:
        from datetime import datetime
        ts=data['db'][3]['lastSyncTime']
        assert ts.endswith('Z') and datetime.fromisoformat(ts.replace('Z','+00:00')).year>=2025
        data['db'][3]['lastSyncTime']='<timestamp>'
    data['owner']=managed(name) if callable(managed) else sql(managed,f"SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='{name}'")
    data['audit']=[(a['method'],a['user'],a.get('status')) for a in snapshot(url)['audit'] or []]
    return data


def create_flow(url,port,number,managed):
    seed_worker(url,number)
    # The maintenance database owner cannot create databases. The login can.
    sql(managed,'CREATE ROLE maintenance_owner NOCREATEDB; ALTER DATABASE postgres OWNER TO maintenance_owner')
    sql(url,"""UPDATE project SET setting='{"postgresDatabaseTenantMode":true}' WHERE resource_id='alpha'""")
    from verify_org_read import USER
    cfg=dict(target='instances/managed',database='denied',owner='preview',characterSet='UTF8')
    config=dict(specs=[dict(id='new',createDatabaseConfig=cfg)])
    sql(url,f"""DELETE FROM policy WHERE type='IAM' AND resource='projects/alpha';
        DELETE FROM audit_log;
        INSERT INTO plan(project,id,creator,name,description,config)
        VALUES ('alpha',300,'a@example.com','Provision','','{json.dumps(config)}')""")
    reply=call(port,dict(parent=PARENT+'300'),'',METHOD,{'Authorization':'Bearer '+jwt(USER)})
    assert reply['status']==403,reply
    assert not sql(url,"SELECT id FROM task WHERE plan_id=300")
    assert not sql(url,"SELECT name FROM db WHERE name='denied'")
    assert not sql(managed,"SELECT datname FROM pg_database WHERE datname='denied'")
    yield dict(name='no rollout grant',reply=reply,audit=snapshot(url)['audit'])
    for i,(name,opts,status) in enumerate([
            ('sales',{},'DONE'),
            ('SalesOps',dict(scoped=True,environment='test'),'DONE'),
            ('zulu',dict(owner='missing_role'),'DONE'),
            ('other',{},'FAILED'),
            ('rejected',{},'FAILED'),
            ('reserved',{},'FAILED'),
            ('partial',dict(owner='missing_role'),'FAILED'),
            ('partial',dict(owner='missing_role'),'DONE')],301):
        instance,task,run=request_database(url,port,i,name,**opts)
        state=observe_worker(url,managed,instance,name,i,run)
        yield dict(name=name,**state)
        assert state['run'][0]==status,state
        if status=='DONE':
            assert state['db'][:3]==['alpha',opts.get('environment'),False] and state['owner']=='preview'
            assert state['schema'] and state['schema'][-1],state
        elif name=='rejected':
            assert state['db'] is None and not state['owner'] and not state['schema']
        elif name=='partial':
            assert state['owner']=='preview' and not state['schema']
        else:
            assert state['db'][0]=='hidden' and not state['owner']



def cancel_waiting(url,port,managed):
    from verify_task_pg import wait_for
    from verify_task_run_cancel import METHOD as cancel
    from verify_sessions import pg_tool
    with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as lock:
        try:
            lock.stdin.write("BEGIN; SELECT pg_backend_pid() FROM db WHERE instance='managed' AND name='waiting' FOR UPDATE;\n")
            lock.stdin.flush()
            pid=int(lock.stdout.readline())
            instance,task,run=request_database(url,port,320,'waiting',mysql=callable(managed))
            wait_for(url,f"SELECT count(*) FROM pg_stat_activity WHERE {pid}=ANY(pg_blocking_pids(pid))",'1')
            assert sql(url,f"SELECT status FROM task_run WHERE id={run}")=='RUNNING'
            root=PARENT+'320/rollout/stages/prod/tasks/'
            reply=call(port,dict(parent=root+'-',taskRuns=[root+task+'/taskRuns/'+run]),'',cancel,
                       {'Authorization':'Bearer '+jwt(OWNER)})
            assert reply['status']==200,reply
            assert not (managed("waiting") if callable(managed) else sql(managed,"SELECT datname FROM pg_database WHERE datname='waiting'"))
        finally:
            lock.stdin.close()
            lock.wait(timeout=5)
    wait_for(url,f"SELECT status FROM task_run WHERE id={run}",'CANCELED')
    state=observe_worker(url,managed,instance,'waiting',320,run)
    assert not state['owner'] and not state['schema']
    return dict(name='cancel during ownership lock',**state)


def restart_creation(root,urls,managed,binaries):
    from contextlib import ExitStack
    from verify_logout import app
    from verify_task_pg import wait_for
    from verify_sessions import pg_tool
    runs=[]
    with ExitStack() as stack:
        for i,(url,(_,db),binary) in enumerate(zip(urls,managed,binaries)):
            sql(url,"""CREATE FUNCTION pause_create() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN PERFORM pg_advisory_xact_lock(717171); RETURN NEW; END $$;
                CREATE TRIGGER pause_create BEFORE INSERT ON db_schema FOR EACH ROW
                WHEN (NEW.db_name='durable') EXECUTE FUNCTION pause_create()""")
            lock=stack.enter_context(subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            lock.stdin.write("BEGIN; SELECT 1 FROM pg_advisory_xact_lock(717171);\n")
            lock.stdin.flush()
            assert lock.stdout.readline().strip()=='1'
            port,process=stack.enter_context(app(binary,url,root,go=i==0,go_args=['--ha'],
                prefix='create-recovery',logsuffix='-active',with_process=True))
            _,_,run=request_database(url,port,321,'durable',mysql=callable(db))
            runs.append(run)
            wait_for(url,"""SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=717171
                AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND NOT granted""",'1')
            assert sql(url,f"SELECT status FROM task_run WHERE id={run}")=='RUNNING'
            if callable(db):
                assert db('durable')=='utf8mb4_bin'
            else:
                assert sql(db,"SELECT datname FROM pg_database WHERE datname='durable'")=='durable'
            process.kill()
            process.wait(timeout=10)
            lock.communicate('ROLLBACK;\n',timeout=5)
    states=[]
    for i,(url,(_,db),binary,run) in enumerate(zip(urls,managed,binaries,runs)):
        sql(url,"""DROP TRIGGER pause_create ON db_schema; DROP FUNCTION pause_create();
            UPDATE replica_heartbeat SET last_heartbeat=now()-interval '2 minutes'""")
        with app(binary,url,root,go=i==0,go_args=['--ha'],prefix='create-recovery',logsuffix='-restart'):
            wait_for(url,f"SELECT status FROM task_run WHERE id={run}",'FAILED')
            state=observe_worker(url,db,'managed','durable',321,run)
            assert state['owner']==('utf8mb4_bin' if callable(db) else 'preview') and state['run'][1]['detail']=='Task run abandoned: owning replica stopped responding'
            states.append(state)
    assert states[0]==states[1],states
    return dict(name='creation interrupted during sync',**states[0])


def guard_sheets(url,managed):
    # Inject invalid stored inputs on the Rust side only. A subsequent
    # successful request demonstrates that the dispatcher scanned past them.
    guards=[]
    for i,name in enumerate(['wronghash','modified','wrongtarget','sentinel'],330):
        cfg=dict(database=name,owner='preview',characterSet='UTF8',
                 target='instances/'+('project-db' if name=='wrongtarget' else 'managed'))
        config=dict(specs=[dict(id='new',createDatabaseConfig=cfg)])
        script=f'CREATE DATABASE "{name}" ENCODING "UTF8";\nALTER DATABASE "{name}" OWNER TO "preview";'
        if name=='modified':
            script+=' SELECT 1;'
        digest=hashlib.sha256((script+(' ' if name=='wronghash' else '')).encode()).hexdigest()
        sql(url,f"""BEGIN;
            INSERT INTO plan(project,id,creator,name,description,config)
              VALUES ('alpha',{i},'a@example.com','Invalid','','{json.dumps(config)}');
            INSERT INTO sheet_blob(sha256,content) VALUES (decode('{digest}','hex'),$s${script}$s$);
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{digest}','hex'));
            INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
              VALUES ('alpha',{i},{i},'managed','prod','{name}','DATABASE_CREATE',
                      jsonb_build_object('sheetSha256','{digest}'::text,'specId','new'));
            INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',{i},{i},0,'AVAILABLE');
            COMMIT;""")
        if name!='sentinel':
            guards.append(name)
    state=observe_worker(url,managed,'managed','sentinel',333,333)
    assert state['run'][0]=='DONE',state
    assert sql(url,"SELECT count(*) FROM task_run WHERE id BETWEEN 330 AND 332 AND status='AVAILABLE' AND started_at IS NULL")=='3'
    names="('wronghash','modified','wrongtarget')"
    assert not sql(url,"SELECT name FROM db WHERE name IN "+names)
    assert not sql(managed,"SELECT datname FROM pg_database WHERE datname IN "+names)
    return guards


def verify_creation(root,go,rust):
    from contextlib import ExitStack
    from verify_pg_preview import target
    with ExitStack() as stack:
        managed=[]
        for side in ('go-worker','rust-worker'):
            data=root/side
            data.mkdir()
            number=stack.enter_context(target(data))
            managed.append((number,f'postgresql://preview@/alpha?host={data}&port={number}'))
        data=root/'create-worker'
        data.mkdir()
        cases=[]
        def after_stop(urls):
            cases.append(restart_creation(root,urls,managed,[go,rust]))
        urls,g,r=stack.enter_context(servers(data,go,rust,prefix='create-worker',after_stop=after_stop))
        for left,right in zip(create_flow(urls[0],g,*managed[0]),create_flow(urls[1],r,*managed[1]),strict=True):
            assert left==right,(left,right)
            cases.append(left)
        canceled=[cancel_waiting(url,port,db) for url,port,(_,db) in zip(urls,[g,r],managed)]
        assert canceled[0]==canceled[1],canceled
        cases.append(canceled[0])
        return cases,guard_sheets(urls[1],managed[1][1])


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
    with tempfile.TemporaryDirectory(prefix='bb-rollout-database-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='rollout-database') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/rollout-database.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


        workers,guards=verify_creation(root,go,args.binary.resolve())
        records.extend(workers)
    summary=dict(web_calls=len(web),rust_guards=len(guards),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/rollout-database-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web,guards=guards),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
