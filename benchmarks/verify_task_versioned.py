#!/usr/bin/env python3
"""Execute release files, fail after a durable revision, resume and skip applied versions."""
import argparse
from contextlib import ExitStack
from datetime import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, pg_tool, servers, sql
from verify_logout import app
from verify_org_read import OWNER, USER
from verify_project_create import snapshot as project_state
from verify_task_run_batch import METHOD
from verify_task_run_cancel import METHOD as CANCEL
from verify_pg_preview import target
from verify_task_pg import seed, seed_org, wait_for


RELEASE = 'projects/alpha/releases/train'


def prepare(url, port, managed):
    seed(url, port)
    sql(managed, """CREATE TABLE accounts(id integer PRIMARY KEY, amount integer);
        INSERT INTO accounts VALUES(2,99)""")
    files = []
    for number, query in enumerate(['INSERT INTO public.accounts(id,amount) VALUES(1,10);',
                                    'INSERT INTO public.accounts(id,amount) VALUES(2,20);',
                                    'UPDATE public.accounts SET amount=21 WHERE id=2; '
                                    'INSERT INTO public.accounts VALUES (1,30),(2,20) '
                                    'ON CONFLICT (id) DO UPDATE SET amount=excluded.amount;'], 1):
        sha = hashlib.sha256(query.encode()).hexdigest()
        files.append(dict(version=f'00{number}', path=f'v{number}.sql', sheetSha256=sha))
        sql(url, f"""INSERT INTO sheet_blob(sha256,content) VALUES (decode('{sha}','hex'),$s${query}$s$);
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{sha}','hex'))""")
    release = json.dumps(dict(type='VERSIONED', files=files))
    sql(url, f"""DELETE FROM policy WHERE type='IAM' AND resource='projects/alpha';
        INSERT INTO release(project,train,iteration,release_id,creator,payload)
            VALUES ('alpha','train',1,'train','a@example.com','{release}');
        INSERT INTO revision(instance,db_name,version,deleted_at,deleter,payload) VALUES
            ('local','alpha','001',now(),'a@example.com','{{"type":"VERSIONED"}}');
        INSERT INTO plan(project,id,creator,name,description)
            SELECT 'alpha',n,'a@example.com','Release','' FROM generate_series(1,7) n;
        INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
            SELECT 'alpha',n,n,'local','prod','alpha','DATABASE_MIGRATE','{{"release":"{RELEASE}"}}'
            FROM generate_series(1,7) n""")


def snapshot(url, managed, i, plan):
    data = json.loads(sql(url, f"""SELECT json_build_object(
        'run',(SELECT json_build_array(status,result) FROM task_run WHERE id={i}),
        'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at) FROM task_run_log WHERE task_run_id={i}),
        'delivery',(SELECT json_agg(event_type) FROM plan_webhook_delivery WHERE plan_id={plan}),
        'versions',(SELECT json_agg(json_build_array(version,payload) ORDER BY version) FROM revision
                    WHERE instance='local' AND db_name='alpha' AND deleted_at IS NULL),
        'db',(SELECT metadata-'lastSyncTime' FROM db WHERE instance='local' AND name='alpha'),
        'history',(SELECT json_agg(json_build_array(c.status,c.payload,s.metadata,s.raw_dump) ORDER BY c.created_at)
                  FROM changelog c LEFT JOIN sync_history s ON c.sync_history=s.resource_id
                  WHERE c.payload ? 'taskRun'))"""))
    data['audit'] = project_state(url)['audit']
    data['rows'] = sql(managed, 'SELECT * FROM accounts ORDER BY id')
    return data


def schedule(port, plan, subject):
    stage = f'projects/alpha/plans/{plan}/rollout/stages/prod'
    return call(port, dict(parent=stage, tasks=[f'{stage}/tasks/{plan}']), '', METHOD,
                {'Authorization': 'Bearer ' + jwt(subject)})


def log_view(url, port, plan, run):
    name = f'projects/alpha/plans/{plan}/rollout/stages/prod/tasks/{plan}/taskRuns/{run}'
    reply = call(port, dict(parent=name), '', '/bytebase.v1.RolloutService/GetTaskRunLog',
                 {'Authorization': 'Bearer ' + jwt(OWNER)})
    assert reply['status'] == 200, reply
    entries = reply['body']['entries']
    replica = sql(url, f"SELECT replica_id FROM task_run WHERE id={run}")
    times = sql(url, f"""SELECT to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US')
                        FROM task_run_log WHERE task_run_id={run} ORDER BY created_at""").splitlines()
    assert replica and entries and times
    for entry in entries:
        assert entry.pop('replicaId') == replica

    def normalize(obj):
        if isinstance(obj, dict):
            for key, value in obj.items():
                if key in ('logTime', 'startTime', 'endTime'):
                    assert value.endswith('Z')
                    stamp = datetime.fromisoformat(value[:-1]).isoformat(timespec='microseconds')
                    assert stamp in times
                    obj[key] = 'recorded'
                else:
                    normalize(value)
    for entry in entries:
        normalize(entry)
    return reply['body']


def exercise(urls, ports, targets):
    seed_org(urls)
    for url, (port, managed) in zip(urls, targets):
        prepare(url, port, managed)
        # Only the database owner can write through this non-inheriting login.
        sql(managed, """CREATE ROLE release_owner;
            ALTER DATABASE alpha OWNER TO release_owner;
            ALTER TABLE accounts OWNER TO release_owner;
            CREATE ROLE release_login NOINHERIT LOGIN PASSWORD 'synthetic-pg-fixture';
            GRANT release_owner TO release_login""")
        sql(url, """UPDATE project SET setting='{"postgresDatabaseTenantMode":true}' WHERE resource_id='alpha';
            UPDATE instance SET metadata=jsonb_set(metadata,'{dataSources,0,username}','"release_login"') WHERE resource_id='local'""")
    denied = []
    for url, port in zip(urls, ports):
        reply = schedule(port, 1, USER)
        assert reply['status'] == 403, reply
        assert sql(url, 'SELECT count(*) FROM task_run') == '0'
        denied.append(dict(reply=reply, audit=project_state(url)['audit']))
    assert denied[0] == denied[1], denied
    cases = [denied[0]]
    for i, plan in enumerate([1, 1, 3], 1):
        for url, port, (_, managed) in zip(urls, ports, targets):
            sql(url, 'DELETE FROM audit_log')
            if i == 2:
                sql(managed, 'DELETE FROM accounts WHERE id=2')
                # The first revision committed before the duplicate. Retiring
                # its reference must not stall retry or the all-applied run.
                assert sql(url, """DELETE FROM sheet_blob_ref WHERE project='alpha'
                    AND sha256=(SELECT decode(payload->>'sheetSha256','hex') FROM revision
                    WHERE version='001' AND deleted_at IS NULL AND db_name='alpha')
                    RETURNING 1""")=='1'
            reply = schedule(port, plan, OWNER)
            assert reply['status'] == 200 and reply['body'] == {}, reply
        states = []
        for url, port, (_, managed) in zip(urls, ports, targets):
            wait_for(url, f"SELECT count(*) FROM task_run WHERE id={100+i} AND status IN ('FAILED','DONE')", '1')
            wait_for(url, f'SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={plan}', '1')
            view = log_view(url, port, plan, 100+i)
            state = snapshot(url, managed, 100+i, plan)
            state["view"] = view
            assert len(state['audit']) == 1
            states.append(state)
        go, rust = states
        assert go == rust, (go, rust)
        assert go['run'][0] == ('FAILED' if i == 1 else 'DONE')
        assert [v[0] for v in go['versions']] == (['001'] if i == 1 else ['001', '002', '003'])
        assert go['rows'] == ('1|10\n2|99' if i == 1 else '1|30\n2|20')
        assert go['db'].get('release') == (None if i == 1 else RELEASE)
        assert len(go['history']) == i and go['history'][-1][0] == go['run'][0]
        assert go['history'][-1][2] and go['history'][-1][3]
        logged = [e['releaseFileExecute']['version'] for e in go['logs'] if e['type'] == 'RELEASE_FILE_EXECUTE']
        assert logged == [['001', '002'], ['002', '003'], []][i-1]
        cases.append(go)
    for url in urls:
        sql(url, """UPDATE project SET setting='{}' WHERE resource_id='alpha';
            UPDATE instance SET metadata=jsonb_set(metadata,'{dataSources,0,username}','"preview"') WHERE resource_id='local'""")
        assert sql(url,"""INSERT INTO sheet_blob_ref(project,sha256)
            SELECT 'alpha',decode(payload->>'sheetSha256','hex') FROM revision
            WHERE version='001' AND deleted_at IS NULL AND db_name='alpha' RETURNING 1""")=='1'
    return cases


def failures(urls, ports, targets):
    cases = []
    for plan, table in [(5, 'revision'), (6, 'sync_history')]:
        for url, port, (_, managed) in zip(urls, ports, targets):
            if plan == 5:
                sql(url, """UPDATE revision SET deleted_at=now() WHERE version='003' AND deleted_at IS NULL;
                    UPDATE db SET metadata=metadata-'release' WHERE instance='local' AND name='alpha'""")
                sql(managed, 'UPDATE accounts SET amount=35 WHERE id=1')
            else:
                sql(url, """CREATE TABLE refreshes(stamp timestamptz);
                    CREATE FUNCTION count_refresh() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN INSERT INTO refreshes VALUES (NEW.synced_at); RETURN NEW; END $$;
                    CREATE TRIGGER count_refresh AFTER INSERT OR UPDATE ON db_schema
                    FOR EACH ROW WHEN (NEW.instance='local' AND NEW.db_name='alpha')
                    EXECUTE FUNCTION count_refresh()""")
            sql(url, f"""DELETE FROM audit_log;
                CREATE OR REPLACE FUNCTION reject_write() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'synthetic write rejected'; END $$;
                CREATE TRIGGER reject_write BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION reject_write()""")
            reply = schedule(port, plan, OWNER)
            assert reply['status'] == 200 and reply['body'] == {}, reply
        states = []
        for url, (_, managed) in zip(urls, targets):
            wait_for(url, f'SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={plan}', '1')
            sql(url, f'DROP TRIGGER reject_write ON {table}')
            data = snapshot(url, managed, 99+plan, plan)
            assert data['rows'] == '1|30\n2|20'
            assert [v[0] for v in data['versions']] == ['001', '002', '003'][:plan-3]
            if plan == 5:
                assert data['run'][0] == 'FAILED' and 'synthetic write rejected' in data['run'][1]['detail']
                assert 'release' not in data['db'] and data['history'][-1][0] == 'FAILED'
            else:
                assert data['run'][0] == 'DONE' and data['db']['release'] == RELEASE
                assert data['history'][-1][2:] == [None, None]
                assert 'synthetic write rejected' in data['logs'][-1]['databaseSyncEnd']['error']
                # The failed history write follows a committed projection.
                # A second projection must arrive without re-running the task.
                wait_for(url, 'SELECT count(DISTINCT stamp) FROM refreshes', '2')
                assert snapshot(url, managed, 99+plan, plan) == data
                data['schema_refreshes'] = 2
            states.append(data)
        assert states[0] == states[1], states
        cases.append(dict(rejected=table, state=states[0]))
    return cases


def cancel_blocked(urls, ports, targets):
    # The first two versions are live. Block the third after its transaction
    # starts so cancellation must interrupt PostgreSQL and release the lock.
    with ExitStack() as stack:
        for url, port, (_, managed) in zip(urls, ports, targets):
            sql(url, """DELETE FROM audit_log;
                UPDATE revision SET deleted_at=now() WHERE version='003' AND deleted_at IS NULL;
                UPDATE db SET metadata=metadata-'release' WHERE instance='local' AND name='alpha'""")
            sql(managed, 'UPDATE accounts SET amount=37 WHERE id=1')
            lock = stack.enter_context(subprocess.Popen(
                [pg_tool('psql'), '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', managed],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            lock.stdin.write('BEGIN; SELECT id FROM accounts WHERE id=1 FOR UPDATE;\n')
            lock.stdin.flush()
            assert lock.stdout.readline().strip() == '1'
            assert schedule(port, 7, OWNER)['status'] == 200
        for _, managed in targets:
            wait_for(managed, """SELECT count(*) FROM pg_stat_activity
                WHERE application_name='bytebase-taskrun-106' AND wait_event_type='Lock'""", '1')
        parent = 'projects/alpha/plans/7/rollout/stages/prod/tasks/-'
        request = dict(parent=parent, taskRuns=[parent[:-1] + '7/taskRuns/106'])
        replies = [call(port, request, '', CANCEL, {'Authorization': 'Bearer ' + jwt(OWNER)}) for port in ports]
        assert replies[0] == replies[1] and replies[0]['status'] == 200, replies
        for url in urls:
            wait_for(url, "SELECT status FROM task_run WHERE id=106", 'CANCELED')
            wait_for(url, """SELECT count(*) FROM changelog WHERE status='FAILED'
                AND payload->>'taskRun' LIKE '%/taskRuns/106'""", '1')
    states = [snapshot(url, managed, 106, 7) for url, (_, managed) in zip(urls, targets)]
    assert states[0] == states[1], states
    data = states[0]
    assert len(data['audit']) == 2 and data['delivery'] is None
    assert data['rows'] == '1|37\n2|20' and 'release' not in data['db']
    assert [v[0] for v in data['versions']] == ['001', '002']
    return dict(canceled='blocked command', state=data)


def interrupted(root, urls, targets, binaries):
    def start(stack, suffix):
        return [stack.enter_context(app(binary, url, root, go=i == 0, go_args=['--ha'],
                prefix='version-recovery', logsuffix=suffix, with_process=True))[1]
                for i, (binary, url) in enumerate(zip(binaries, urls))]

    with ExitStack() as stack:
        locks = []
        for url, (_, managed) in zip(urls, targets):
            sql(managed, 'TRUNCATE accounts')
            sql(url, """UPDATE revision SET deleted_at=now() WHERE deleted_at IS NULL;
                UPDATE db SET metadata=metadata-'release' WHERE instance='local' AND name='alpha';
                CREATE FUNCTION hold_revision() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN PERFORM pg_advisory_xact_lock(707074); RAISE EXCEPTION 'interrupted revision'; END $$;
                CREATE TRIGGER hold_revision BEFORE INSERT ON revision FOR EACH ROW WHEN (NEW.version='002')
                  EXECUTE FUNCTION hold_revision()""")
            lock = stack.enter_context(subprocess.Popen(
                [pg_tool('psql'), '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', url],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            lock.stdin.write('BEGIN; SELECT 1 FROM pg_advisory_xact_lock(707074);\n')
            lock.stdin.flush()
            assert lock.stdout.readline().strip() == '1'
            locks.append(lock)
        processes = start(stack, '-active')
        for url in urls:
            sql(url, "INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',4,4,0,'AVAILABLE')")
        for url in urls:
            wait_for(url, """SELECT count(*) FROM pg_locks WHERE locktype='advisory'
                AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                AND objid=707074 AND NOT granted""", '1')
            assert sql(url, "SELECT status FROM task_run WHERE id=4") == 'RUNNING'
        for process in processes:
            assert process.poll() is None
            process.kill()
            process.wait(timeout=10)
        for lock in locks:
            lock.communicate('ROLLBACK;\n', timeout=5)
            assert lock.returncode == 0
    for url in urls:
        sql(url, """DROP TRIGGER hold_revision ON revision;
            DROP FUNCTION hold_revision();
            UPDATE replica_heartbeat SET last_heartbeat=now()-interval '2 minutes'""")
    with ExitStack() as stack:
        start(stack, '-restart')
        states = []
        for url, (_, managed) in zip(urls, targets):
            wait_for(url, "SELECT status FROM task_run WHERE id=4", 'FAILED')
            data = snapshot(url, managed, 4, 4)
            assert data['run'][1] == dict(detail='Task run abandoned: owning replica stopped responding')
            assert data['rows'] == '1|10\n2|20'
            assert [v[0] for v in data['versions']] == ['001']
            assert 'release' not in data['db']
            assert data['history'][-1][0] == 'PENDING'
            states.append(data)
        assert states[0] == states[1], states
        crashed=dict(interrupted='second revision', state=states[0])
        # Another owner reconciles the committed second file exactly as the
        # new attempt is claimed. Replaying it would hit a duplicate key.
        for url in urls:
            sql(url,"""CREATE FUNCTION reconcile_revision() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    INSERT INTO revision(instance,db_name,version,payload)
                    VALUES ('local','alpha','002','{"type":"VERSIONED"}');
                    RETURN NEW;
                END $$;
                CREATE TRIGGER reconcile_revision AFTER UPDATE OF status ON task_run
                    FOR EACH ROW WHEN (NEW.id=2 AND NEW.status='RUNNING' AND OLD.status='AVAILABLE')
                    EXECUTE FUNCTION reconcile_revision();
                INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',2,2,0,'AVAILABLE')""")
        resumed=[]
        for url,(_,managed) in zip(urls,targets):
            wait_for(url,"SELECT status FROM task_run WHERE id=2",'DONE')
            wait_for(url,"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=2",'1')
            data=snapshot(url,managed,2,2)
            assert data['rows']=='1|30\n2|20' and data['db']['release']==RELEASE,data
            assert [v[0] for v in data['versions']]==['001','002','003'],data
            assert [e['releaseFileExecute']['version'] for e in data['logs']
                    if e['type']=='RELEASE_FILE_EXECUTE']==['003'],data
            assert [h[0] for h in data['history'][-2:]]==['PENDING','DONE'],data
            resumed.append(data)
        assert resumed[0]==resumed[1],resumed
        # Retiring the last revision at claim must reactivate its sheet.
        for url,(_,managed) in zip(urls,targets):
            sql(managed,'UPDATE accounts SET amount=35 WHERE id=1')
            sql(url,"""CREATE FUNCTION retire_revision() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    UPDATE revision SET deleted_at=now(),deleter='a@example.com'
                    WHERE instance='local' AND db_name='alpha' AND version='003' AND deleted_at IS NULL;
                    RETURN NEW;
                END $$;
                CREATE TRIGGER retire_revision AFTER UPDATE OF status ON task_run
                    FOR EACH ROW WHEN (NEW.id=8 AND NEW.status='RUNNING' AND OLD.status='AVAILABLE')
                    EXECUTE FUNCTION retire_revision();
                INSERT INTO plan(project,id,creator,name,description)
                    VALUES ('alpha',8,'a@example.com','Release','');
                INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
                    SELECT project,8,8,instance,environment,db_name,type,payload FROM task WHERE id=2 AND project='alpha';
                INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',8,8,0,'AVAILABLE')""")
        retired=[]
        for url,(_,managed) in zip(urls,targets):
            wait_for(url,"SELECT status FROM task_run WHERE id=8",'DONE')
            wait_for(url,"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=8",'1')
            data=snapshot(url,managed,8,8)
            assert data['rows']=='1|30\n2|20' and data['db']['release']==RELEASE,data
            assert [v[0] for v in data['versions']]==['001','002','003'],data
            assert data['versions'][-1][1]['taskRun'].endswith('/8/taskRuns/8'),data
            assert [e['releaseFileExecute']['version'] for e in data['logs']
                    if e['type']=='RELEASE_FILE_EXECUTE']==['003'],data
            retired.append(data)
        assert retired[0]==retired[1],retired
        return [crashed,dict(reconciled='second revision at claim',state=resumed[0]),
                dict(retired='last revision at claim',state=retired[0])]


def declarative(urls,ports,targets,fresh):
    from verify_task_pg import task_sql
    seed_org(urls)
    for url,(number,managed) in zip(urls,targets):
        seed(url,number)
        if fresh:
            sql(url,"""DELETE FROM changelog WHERE instance='local' AND db_name='alpha';
                       DELETE FROM policy WHERE type='IAM' AND resource='projects/alpha'""")
            continue
        sql(managed,"""COMMENT ON SCHEMA public IS NULL;
            CREATE ROLE schema_owner; ALTER DATABASE alpha OWNER TO schema_owner;
            GRANT CREATE ON SCHEMA public TO schema_owner;
            CREATE ROLE restricted_login LOGIN PASSWORD 'synthetic-pg-fixture'""")
        sql(url,"""UPDATE project SET setting='{"postgresDatabaseTenantMode":true}' WHERE resource_id='alpha'""")
        sql(url,"""DELETE FROM policy WHERE type='IAM' AND resource='projects/alpha';
                   INSERT INTO db_schema(instance,db_name,metadata) VALUES
                       ('local','alpha','{"name":"alpha","schemas":[{"name":"public"}]}')""")
    def prepare(url,plan,i,stmt):
        sha=hashlib.sha256(stmt.encode()).hexdigest()
        payload=json.dumps(dict(type='DECLARATIVE',files=[dict(version=f'v{i}',sheetSha256=sha,path='schema.sql')]))
        sql(url,task_sql(plan,stmt)+f"""INSERT INTO release(project,train,iteration,release_id,creator,payload)
                    VALUES ('alpha','schema',{i},'schema-{i}','a@example.com','{payload}');
                UPDATE task SET payload=jsonb_build_object('release','projects/alpha/releases/schema-{i}'::text)
                    WHERE project='alpha' AND id={plan};
                DELETE FROM audit_log""")

    records=[]
    base='CREATE TABLE public.accounts (id bigint NOT NULL, note text);'
    # On the fresh target, a failing second ALTER must roll back the first
    # one too. The corrected release must be able to add both columns.
    extra='tag varchar(24), num integer' if fresh else 'num integer'
    corrected=base.replace('note text',f'note text, {extra}')
    for i,stmt in enumerate([base,base+'\n',corrected.replace('integer','integer NOT NULL'),corrected],1):
        plan=300+i
        preview=None
        if i>1 or not fresh:
            previews=[call(port,dict(name='instances/local/databases/alpha',schema=stmt),'',
                           '/bytebase.v1.DatabaseService/DiffSchema',{'Authorization':'Bearer '+jwt(OWNER)})
                      for port in ports]
            assert previews[0]==previews[1] and previews[0]['status']==200,previews
            preview=previews[0]['body'].get('diff','')
        for url,port,(_,managed) in zip(urls,ports,targets):
            if i==3:
                sql(managed,"INSERT INTO public.accounts(id,note) VALUES (1,'kept')")
            prepare(url,plan,i,stmt)
            if i==1:
                denied=schedule(port,plan,USER)
                assert denied['status']==403 and sql(url,'SELECT count(*) FROM task_run')=='0'
                records.append(dict(denied=denied,audit=project_state(url)['audit']))
                sql(url,'DELETE FROM audit_log')
            reply=schedule(port,plan,OWNER)
            assert reply['status']==200 and reply['body']=={},reply
        if i==1:
            assert records[0]==records.pop()
        states=[]
        for url,port,(_,managed) in zip(urls,ports,targets):
            wait_for(url,f"SELECT count(*) FROM task_run WHERE id={100+i} AND status IN ('FAILED','DONE')",'1')
            wait_for(url,f'SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={plan}','1')
            view=log_view(url,port,plan,100+i)
            state=snapshot(url,managed,100+i,plan)
            if fresh:
                state['baseline']=json.loads(sql(url,"""SELECT json_agg(json_build_array(
                    c.status,c.payload,s.metadata,s.raw_dump))
                    FROM changelog c LEFT JOIN sync_history s ON c.sync_history=s.resource_id
                    WHERE c.instance='local' AND c.db_name='alpha' AND NOT c.payload ? 'taskRun'"""))
                state['comment']=sql(managed,"""SELECT obj_description(oid,'pg_namespace') IS NULL
                    FROM pg_namespace WHERE nspname='public'""")
            if not fresh:
                state['owner']=sql(managed,"SELECT tableowner FROM pg_tables WHERE schemaname='public' AND tablename='accounts'")
                assert state['owner']=='schema_owner',state
            state['view']=view
            states.append(state)
        go,rust=states
        assert go==rust,[(key,go[key],rust[key]) for key in go if go[key]!=rust[key]]
        assert go['run'][0]==('FAILED' if i==3 else 'DONE') and go['versions'] is None
        assert go['db']['release']==f"projects/alpha/releases/schema-{2 if i==3 else i}"
        assert go['rows']==['','','1|kept','1|kept||' if fresh else '1|kept|'][i-1]
        assert len(go['audit'])==1 and len(go['history'])==i and go['history'][-1][0]==go['run'][0]
        logs=go['logs']
        if fresh:
            baseline,=go['baseline']
            assert baseline[:2]==['DONE',{'gitCommit':'unknown'}]
            assert baseline[2]['schemas'][0]['comment']=='standard public schema'
            assert 'CREATE TABLE' not in baseline[3] and go['comment']=='t'
            if i==1:
                assert [e['type'] for e in logs[:2]]==['DATABASE_SYNC_START','DATABASE_SYNC_END']
                logs=logs[2:]
        assert logs[0]['releaseFileExecute']==dict(version=f'v{i}')
        assert [e['type'] for e in logs[1:3]]==['COMPUTE_DIFF_START','COMPUTE_DIFF_END']
        commands=[e['commandExecute'] for e in go['logs'] if e['type']=='COMMAND_EXECUTE']
        assert len(commands)==(0 if i==2 else 2 if fresh else 1) and all(set(c)=={'statement'} for c in commands)
        if preview is not None:
            assert preview==''.join(c['statement'] for c in commands),(preview,commands)
            go['preview']=preview
        if fresh and i==1:
            assert commands[-1]['statement']=='\nCOMMENT ON SCHEMA "public" IS NULL'
        if i==3:
            assert '23502' in go['run'][1]['detail']
            assert any(e.get('transactionControl',{}).get('type')=='ROLLBACK' for e in go['logs'])
        records.append(go)
    if fresh:
        with ExitStack() as stack:
            for url,port,(_,managed) in zip(urls,ports,targets):
                prepare(url,305,5,corrected.replace('num integer','num integer, flag boolean'))
                lock=stack.enter_context(subprocess.Popen(
                    [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',managed],
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
                lock.stdin.write('BEGIN; SELECT id FROM accounts WHERE id=1;\n')
                lock.stdin.flush()
                assert lock.stdout.readline().strip()=='1'
                assert schedule(port,305,OWNER)['status']==200
            for _,managed in targets:
                wait_for(managed,"""SELECT count(*) FROM pg_stat_activity
                    WHERE application_name='bytebase-taskrun-105' AND wait_event_type='Lock'
                    AND query LIKE '%ALTER TABLE%'""",'1')
            parent='projects/alpha/plans/305/rollout/stages/prod/tasks/-'
            request=dict(parent=parent,taskRuns=[parent[:-1]+'305/taskRuns/105'])
            replies=[call(port,request,'',CANCEL,{'Authorization':'Bearer '+jwt(OWNER)}) for port in ports]
            assert replies[0]==replies[1] and replies[0]['status']==200,replies
            for url in urls:
                wait_for(url,"SELECT status FROM task_run WHERE id=105",'CANCELED')
                wait_for(url,"""SELECT count(*) FROM changelog WHERE status='FAILED'
                    AND payload->>'taskRun' LIKE '%/taskRuns/105'""",'1')
        go,rust=[snapshot(url,managed,105,305) for url,(_,managed) in zip(urls,targets)]
        assert go==rust,[(key,go[key],rust[key]) for key in go if go[key]!=rust[key]]
        assert go['rows']=='1|kept||' and go['db']['release']=='projects/alpha/releases/schema-4'
        assert go['versions'] is None and len(go['audit'])==2 and go['delivery'] is None
        records.append(go)
    else:
        # Role denial must leave the last release and schema untouched.
        denied=[]
        for url,port,(_,managed) in zip(urls,ports,targets):
            sql(url,"""UPDATE instance SET metadata=jsonb_set(metadata,'{dataSources,0,username}','"restricted_login"')
                WHERE resource_id='local'""")
            prepare(url,305,5,corrected.replace('num integer','num integer, flag boolean'))
            assert schedule(port,305,OWNER)['status']==200
        for url,(_,managed) in zip(urls,targets):
            wait_for(url,"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=305",'1')
            state=snapshot(url,managed,105,305)
            assert state['run'][0]=='FAILED' and '42501' in state['run'][1]['detail'],state
            assert [event['type'] for event in state['logs']]==['RELEASE_FILE_EXECUTE'],state
            assert state['history']==records[-1]['history'] and state['rows']==records[-1]['rows'],state
            assert state['db']['release']=='projects/alpha/releases/schema-4',state
            denied.append(state)
        assert denied[0]==denied[1],denied
        records.append(denied[0])
    return records


def main():
    parser = argparse.ArgumentParser()
    for key in ('source', 'go-binary', 'binary'):
        parser.add_argument('--' + key, required=True, type=Path)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--declarative-only',action='store_true')
    mode.add_argument('--versioned-only',action='store_true')
    args = parser.parse_args()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=args.source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=args.source, check=True)
    cases=[]
    binaries=[args.go_binary.resolve(),args.binary.resolve()]
    for fresh in (() if args.versioned_only else (False,True)):
        with tempfile.TemporaryDirectory(prefix='bb-sdl-') as tmp, ExitStack() as stack:
            root=Path(tmp)
            targets=[]
            for side in ('a','b'):
                (root/side).mkdir()
                port=stack.enter_context(target(root/side))
                targets.append((port,f'postgresql://preview@/alpha?host={root}/{side}&port={port}'))
            with servers(root,*binaries,prefix='task-sdl-new' if fresh else 'task-sdl') as (urls,go,rust):
                cases.extend(declarative(urls,[go,rust],targets,fresh))
    if not args.declarative_only:
        with tempfile.TemporaryDirectory(prefix='bb-version-') as tmp, ExitStack() as stack:
            root = Path(tmp)
            targets = []
            for side in ('a', 'b'):
                (root / side).mkdir()
                port = stack.enter_context(target(root / side))
                targets.append((port, f'postgresql://preview@/alpha?host={root}/{side}&port={port}'))

            def after_stop(urls):
                cases.extend(interrupted(root, urls, targets, binaries))

            with servers(root, *binaries, prefix='task-versioned', after_stop=after_stop) as (urls, go, rust):
                cases.extend(exercise(urls, [go, rust], targets))
                cases.extend(failures(urls, [go, rust], targets))
                cases.append(cancel_blocked(urls, [go, rust], targets))
    summary = dict(source=PIN, cases=len(cases), status='passed', web_calls=0, services_cleaned=True)
    Path('benchmarks/results/task-versioned-cases.json').write_text(
        json.dumps(dict(summary=summary, cases=cases), indent=2) + '\n')
    print(summary)


if __name__ == '__main__':
    main()
