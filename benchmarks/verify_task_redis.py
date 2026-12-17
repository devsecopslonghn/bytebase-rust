#!/usr/bin/env python3
"""Compare Redis tasks with separate loopback servers and synthetic keys."""
import argparse
import base64
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN, servers, sql
from verify_logout import SECRET, app
from verify_org_read import seed
from verify_redis_discovery import target
from verify_task_pg import task_sql, wait_for


def enqueue(url, i, statement, status='AVAILABLE'):
    definition = task_sql(i, statement).replace("'prod','alpha'", "'prod','1'")
    if i in (8, 9):
        definition += f"""UPDATE task SET payload=payload || '{{"enablePriorBackup":true}}'
            WHERE project='alpha' AND id={i};"""
    payload = json.dumps(dict(skipPriorBackup=True) if i == 9 else {})
    sql(url, definition + f"""INSERT INTO task_run(project,id,task_id,attempt,status,payload)
        VALUES ('alpha',{i},{i},0,'{status}','{payload}')""")


def observe(url, run, i):
    data = json.loads(sql(url, f"""SELECT json_build_object(
        'run',(SELECT json_build_array(status,result,started_at IS NOT NULL) FROM task_run WHERE id={i}),
        'history',(SELECT json_agg(json_build_array(status,payload,sync_history IS NULL) ORDER BY created_at) FROM changelog),
        'logs',(SELECT json_agg(json_build_array(l.payload->>'replicaId'=r.replica_id,
                 l.payload-'replicaId') ORDER BY l.created_at)
            FROM task_run_log l JOIN task_run r ON r.id=l.task_run_id AND r.project=l.project WHERE r.id={i}),
        'schema',(SELECT metadata FROM db_schema WHERE instance='local' AND db_name='1'))"""))
    data['values'] = [run('-n', n, 'GET', 'fixture') for n in ('0','1','2')]
    return data


def cancel_before_dispatch(url, port, run, *, late=False, expected='CANCELED'):
    """Hold a command log while the real cancellation API runs."""
    from verify_login import call, jwt, pg_tool
    from verify_org_read import OWNER
    from verify_task_run_cancel import METHOD
    task=16 if late else 14
    sql(url, """CREATE OR REPLACE FUNCTION wait_redis_command() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF ((NEW.task_run_id=14 AND NEW.payload#>>'{commandExecute,range,start}' IS NULL)
                OR (NEW.task_run_id=16 AND NEW.payload#>>'{commandExecute,range,start}' IS NOT NULL))
                AND NEW.payload->>'type'='COMMAND_EXECUTE' THEN
                PERFORM pg_advisory_xact_lock(81414);
            END IF;
            RETURN NEW;
        END $$;
        DROP TRIGGER IF EXISTS command_barrier ON task_run_log;
        CREATE TRIGGER command_barrier BEFORE INSERT ON task_run_log
          FOR EACH ROW EXECUTE FUNCTION wait_redis_command();
        DELETE FROM audit_log""")
    with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as guard:
        try:
            guard.stdin.write("SELECT pg_advisory_lock(81414); SELECT 'ready';\n")
            guard.stdin.flush()
            assert guard.stdout.readline()=='\n' and guard.stdout.readline().strip()=='ready'
            enqueue(url,task,'SET fixture retained\nSET fixture canceled\nDEL fixture' if late
                    else 'SET fixture canceled\nDEL fixture')
            wait_for(url,"""SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted
                AND objid=81414 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())""",'1')
            assert run('-n','1','GET','fixture')==('retained' if late else 'finished')
            parent=f'projects/alpha/plans/{task}/rollout/stages/prod/tasks/-'
            req=dict(parent=parent,taskRuns=[parent[:-1]+f'{task}/taskRuns/{task}'])
            reply=call(port,req,'',METHOD,{'Authorization':'Bearer '+jwt(OWNER)})
            assert reply['status']==200,reply
        finally:
            guard.stdin.close()
            guard.wait(timeout=5)
    wait_for(url,f'SELECT status FROM task_run WHERE id={task}',expected)
    audit=int(sql(url,'SELECT count(*) FROM audit_log'))
    assert audit==1,audit
    return dict(reply=reply,audit=audit,state=observe(url,run,task))


def revoke_before_dispatch(url, run):
    """A command log insert can block while a task loses ownership."""
    sql(url, """CREATE FUNCTION revoke_redis_owner() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            UPDATE task_run SET status='CANCELED',updated_at=now()
                WHERE project=NEW.project AND id=NEW.task_run_id;
            RETURN NEW;
        END $$;
        CREATE TRIGGER revoke_redis_owner AFTER INSERT ON task_run_log FOR EACH ROW
            WHEN (NEW.payload->>'type'='COMMAND_EXECUTE' AND
                  ((NEW.task_run_id=15 AND NEW.payload#>>'{commandExecute,range,start}' IS NOT NULL)
                   OR (NEW.task_run_id=21 AND NEW.payload#>>'{commandExecute,range,start}'='18')))
            EXECUTE FUNCTION revoke_redis_owner()""")
    enqueue(url,15,'SET fixture preserved\nDEL fixture')
    wait_for(url,"""SELECT count(*) FROM changelog WHERE status='FAILED'
        AND payload->>'taskRun' LIKE '%/tasks/15/taskRuns/15'""",'1')
    state=observe(url,run,15)
    assert state['run'][0]=='CANCELED' and state['values']==['','preserved','separate'],state
    assert sum(e['type']=='COMMAND_RESPONSE' for _,e in state['logs'])==1,state
    # Revoke just before EXEC. Closing the connection must discard the queue.
    enqueue(url,21,'MULTI\nDEL fixture\nEXEC')
    wait_for(url,"""SELECT count(*) FROM changelog WHERE status='FAILED'
        AND payload->>'taskRun' LIKE '%/tasks/21/taskRuns/21'""",'1')
    state=observe(url,run,21)
    assert state['run'][0]=='CANCELED' and state['values']==['','preserved','separate'],state
    assert sum(e['type']=='COMMAND_RESPONSE' for _,e in state['logs'])==2,state



def versioned(urls,targets,check):
    """Reconcile revisions independently of already committed Redis writes."""
    import hashlib
    statements=['SET fixture nonnumeric\nSELECT 2\nGET fixture','INCR fixture',
                'MULTI\nINCR fixture\nGET fixture\nEXEC']
    files=[]
    for ordinal,statement in enumerate(statements,1):
        digest=hashlib.sha256(statement.encode()).hexdigest()
        files.append(dict(version=f'00{ordinal}',path=f'{ordinal}.redis',sheetSha256=digest))
        for url in urls:
            sql(url,f"""INSERT INTO sheet_blob(sha256,content) VALUES (decode('{digest}','hex'),$sheet${statement}$sheet$);
                INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{digest}','hex'))""")
    release=json.dumps(dict(type='VERSIONED',files=files))
    for url in urls:
        sql(url,f"""INSERT INTO release(project,train,iteration,release_id,creator,payload)
                VALUES ('alpha','cache',1,'cache','a@example.com','{release}');
            INSERT INTO plan(project,id,creator,name,description)
                VALUES ('alpha',22,'a@example.com','Redis release','');
            INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
                VALUES ('alpha',22,22,'local','prod','1','DATABASE_MIGRATE',
                    '{{"release":"projects/alpha/releases/cache","enablePriorBackup":true}}')""")
    for attempt,status,value,versions in [
        (0,'FAILED','nonnumeric',['001']),
        (1,'DONE','14',['001','002','003']),
        (2,'DONE','14',['001','002','003']),
    ]:
        for url,(_,run) in zip(urls,targets):
            if attempt==1:
                assert run('-n','1','SET','fixture','12')=='OK'
            sql(url,f"""INSERT INTO task_run(project,id,task_id,attempt,status)
                VALUES ('alpha',{22+attempt},22,{attempt},'AVAILABLE')""")
        state=check(urls,22+attempt,status,[value,'separate'])
        assert [v for v,_ in state['versions']]==versions,state
        assert state['release']==('projects/alpha/releases/cache' if attempt else None),state
        events=[e for _,e in state['logs']]
        assert not any(e['type']=='PRIOR_BACKUP_START' for e in events),events
        assert [e['releaseFileExecute']['version'] for e in events
                if e['type']=='RELEASE_FILE_EXECUTE']==[['001','002'],['002','003'],[]][attempt],events


def verify(root, prefix, binaries, versioned_only=False):
    records = []
    differences = []
    with ExitStack() as stack:
        targets = []
        for side in ('oracle', 'candidate'):
            directory = root/side
            directory.mkdir()
            targets.append(stack.enter_context(target(directory, prefix)))

        def check(urls, i, status, expected):
            answers = []
            for side,(url,(_,run)) in enumerate(zip(urls,targets)):
                wait_for(url, f'SELECT status FROM task_run WHERE id={i}', status)
                state=observe(url,run,i)
                if i>=22:
                    from verify_task_versioned import log_view
                    state['publicLog']=log_view(url,(go,rust)[side],22,i)
                    state.update(json.loads(sql(url,"""SELECT json_build_object(
                        'versions',(SELECT json_agg(json_build_array(version,payload) ORDER BY version)
                            FROM revision WHERE instance='local' AND db_name='1' AND deleted_at IS NULL),
                        'release',(SELECT metadata->>'release' FROM db WHERE instance='local' AND name='1'))""")))
                answers.append(state)
            assert answers[0] == answers[1], (i, answers)
            assert answers[0]['values'] == ['', *expected], answers[0]
            records.append(answers[0])
            return answers[0]

        def restart(urls):
            for url in urls:
                enqueue(url, 5, 'SET fixture restarted')
                enqueue(url, 6, 'SET fixture stale', 'RUNNING')
                sql(url, """INSERT INTO replica_heartbeat VALUES ('expired-owner',now()-interval '2 minutes');
                    UPDATE task_run SET started_at=now(),replica_id='expired-owner' WHERE id=6""")
            with ExitStack() as running:
                restarted=[]
                for j, (binary, url) in enumerate(zip(binaries, urls)):
                    restarted.append(running.enter_context(app(binary,url,root,go=j==0,prefix='task-redis',
                        logsuffix='-restart',go_args=['--ha'] if j==0 else [])))
                check(urls, 5, 'DONE', ['restarted','separate'])
                check(urls, 6, 'FAILED', ['restarted','separate'])
                # The pinned Go sticky connection keeps executing after
                # cancellation. Report the difference outside paired counts.
                late=[cancel_before_dispatch(url,port,run,late=True,expected=status)
                      for url,port,(_,run),status in zip(urls,restarted,targets,['DONE','CANCELED'])]
                assert late[0]['state']['values']==['','','separate'],late
                assert late[0]['state']['history'][-1][0]=='DONE',late
                assert late[1]['state']['values']==['','retained','separate'],late
                assert late[1]['state']['history'][-1][0]=='FAILED',late
                differences.append(dict(name='cancel after first command',go=late[0],rust=late[1]))
                revoke_before_dispatch(urls[1],targets[1][1])

        with servers(root, *binaries, prefix='task-redis', after_stop=None if versioned_only else restart) as (urls, go, rust):
            seed(urls)
            for url, (number, _) in zip(urls, targets):
                secret = base64.b64encode(bytes(b^SECRET.encode()[i%len(SECRET)]
                    for i,b in enumerate(b'synthetic-cache'))).decode()
                source = dict(id='admin',type='ADMIN',host='127.0.0.1',port=number,username='migration',
                              authenticationType='PASSWORD',obfuscatedPassword=secret)
                meta = json.dumps(dict(engine='REDIS',dataSources=[source]))
                sql(url, f"""INSERT INTO instance(workspace,resource_id,environment,metadata)
                    VALUES ('ws-a','local','prod','{meta}');
                    INSERT INTO db(instance,project,name) VALUES ('local','alpha','1')""")
            if versioned_only:
                for _,run in targets:
                    assert run('-n','2','SET','fixture','separate')=='OK'
                versioned(urls,targets,check)
                return records,differences
            for i, statement, status, expected in [
                (1, 'SET fixture first', 'DONE', ['first','']),
                (2, 'SET fixture second\nGET absent\nSELECT 2\nSET fixture separate', 'DONE', ['second','separate']),
                (3, 'SET fixture partial\nHGET fixture name\nSET fixture after', 'FAILED', ['partial','separate']),
                (4, 'GET fixture\nSET fixture finished', 'DONE', ['finished','separate']),
                (8, '\n  seT\tfixture "Việt\\x20Nam"\'!\'\r\n\nGET fixture', 'DONE', ['Việt Nam!','separate']),
                (9, 'SET fixture 40\nINCR fixture\nINCR fixture\nEXISTS fixture absent', 'DONE', ['42','separate']),
                (10, 'HSET hash name "two words" empty ""\nHGET hash name\nRPUSH queue a b\nSADD members a b a', 'DONE', ['42','separate']),
                (11, 'DECR fixture\nHSET fixture field value\nDEL fixture', 'FAILED', ['41','separate']),
                (12, 'DEL fixture absent\nSET fixture a\\ b', 'DONE', ['a b','separate']),
                (17, 'MULTI\nSET fixture 10\nINCR fixture\nGET fixture\nGET absent\nEXEC', 'DONE', ['11','separate']),
                (18, 'MULTI\nSET fixture 90\nDEL fixture\nDISCARD\nGET fixture', 'DONE', ['11','separate']),
                (19, 'MULTI\nSET fixture partial\nHGET fixture field\nSET fixture last\nEXEC\nINCR fixture',
                 'FAILED', ['last','separate']),
                (20, 'MULTI\nSET fixture partial\nHGET fixture field\nSET fixture last\nEXEC',
                 'DONE', ['last','separate']),
                (13, 'SET fixture "\\x00\\xff"\nGET fixture\nSET fixture finished', 'DONE', ['finished','separate']),
            ]:
                for url in urls:
                    enqueue(url, i, statement)
                check(urls, i, status, expected)
                if i in (8,9):
                    events = [entry['type'] for _,entry in records[-1]['logs']]
                    assert events.count('PRIOR_BACKUP_START') == int(i==8) and 'PRIOR_BACKUP_END' not in events
                if i == 10:
                    for _,run in targets:
                        assert run('-n','1','HGET','hash','name')=='two words'
                        assert run('-n','1','LLEN','queue')=='2'
                        assert run('-n','1','SCARD','members')=='2'
            for url in urls:
                enqueue(url, 7, 'SET fixture canceled', 'CANCELED')
            check(urls, 7, 'CANCELED', ['finished','separate'])
            cancellations=[cancel_before_dispatch(url,port,run)
                           for url,port,(_,run) in zip(urls,[go,rust],targets)]
            assert cancellations[0]==cancellations[1],cancellations
            assert cancellations[0]['state']['values']==['','finished','separate'],cancellations
            records.append(cancellations[0])
            versioned(urls,targets,check)
    return records,differences


def main():
    parser = argparse.ArgumentParser()
    for arg in ('prefix','binary','go-binary','source'):
        parser.add_argument('--'+arg, required=True, type=Path)
    parser.add_argument('--versioned-only', action='store_true')
    args = parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip() == PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=args.source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-task-redis-') as tmp:
        cases,differences = verify(Path(tmp), args.prefix.resolve(), [args.go_binary.resolve(),args.binary.resolve()],args.versioned_only)
    summary = dict(source=PIN,rust_guards=0 if args.versioned_only else 2,known_differences=len(differences),cases=len(cases),status='passed',services_cleaned=True)
    if args.versioned_only:
        summary['scope']='versioned-only'
    filename='task-redis-versioned-cases.json' if args.versioned_only else 'task-redis-cases.json'
    (Path('benchmarks/results')/filename).write_text(json.dumps(dict(summary=summary,cases=cases,differences=differences),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
