#!/usr/bin/env python3
"""Deferred constraint checks at PostgreSQL commit with independent target sessions."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile
import time

from verify_login import PIN, pg_tool, servers, sql
from verify_org_read import seed as seed_org
from verify_pg_preview import target
from verify_task_pg import add, seed, state, task_sql, wait_for
from verify_task_pg_retry import hold


def verify(urls, targets):
    seed_org(urls)
    for url, (port, managed) in zip(urls, targets):
        seed(url, port)
        sql(url, """UPDATE project SET setting='{"executionRetryPolicy":{"maximumRetries":1}}'
            WHERE resource_id='alpha'""")
        sql(managed, """CREATE TABLE accounts(id integer PRIMARY KEY, balance integer);
            INSERT INTO accounts VALUES (1,42);
            CREATE SEQUENCE writes;
            CREATE TABLE transfers(
              id integer PRIMARY KEY,
              account integer REFERENCES accounts(id) DEFERRABLE INITIALLY DEFERRED,
              level text DEFAULT current_setting('transaction_isolation'),
              seq bigint DEFAULT nextval('writes')
            )""")
        sql(managed, "ALTER DATABASE alpha SET lock_timeout='250ms'")

    scripts = [
        "UPDATE public.accounts SET balance=5 WHERE id=1; INSERT INTO public.transfers(id,account) VALUES (1,2);",
        "-- txn-isolation=serializable\n-- txn-isolation=read  uncommitted\r\n"
        "INSERT INTO public.transfers(id,account) VALUES (2,2); INSERT INTO public.accounts(id,balance) VALUES(2,15);",
        "INSERT INTO public.transfers(id,account) VALUES (3,1);",
        "INSERT INTO public.transfers(id,account) VALUES (4,1);",
    ]
    phases = []
    for i, script in enumerate(scripts, 1):
        with ExitStack() as stack:
            locks = [hold(stack, managed) for _, managed in targets] if i >= 3 else []
            for url in urls:
                add(url, i, script)
            if i == 4:
                waiting = set(range(len(urls)))
                deadline = time.monotonic() + 30
                while waiting:
                    for index in list(waiting):
                        if sql(urls[index], """SELECT count(*) FROM task_run_log WHERE task_run_id=4
                            AND payload#>>'{transactionControl,type}'='ROLLBACK'""") == '0':
                            continue
                        locks[index].communicate('ROLLBACK;\n', timeout=5)
                        assert locks[index].returncode == 0
                        waiting.remove(index)
                    assert time.monotonic() < deadline, waiting
                    time.sleep(.01)
            for url in urls:
                wait_for(url, f"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={i}", '1')
        snapshots = []
        for _, managed in targets:
            snapshots.append(json.loads(sql(managed, """SELECT json_build_object(
              'accounts',(SELECT json_agg(json_build_array(id,balance) ORDER BY id) FROM accounts),
              'transfers',(SELECT json_agg(json_build_array(id,account,level,seq) ORDER BY id) FROM transfers),
              'attempts',(SELECT last_value FROM writes))""")))
        assert snapshots[0] == snapshots[1], snapshots
        data = snapshots[0]
        assert data['accounts'] == ([[1, 42]] if i == 1 else [[1, 42], [2, 15]]), data
        expected = [[2, 2, 'read uncommitted', 2]]
        if i == 4:
            expected.append([4, 1, 'read committed', 6])
        assert data['transfers'] == (None if i == 1 else expected), data
        assert data['attempts'] == [1, 2, 4, 6][i - 1], data
        phases.append(data)
    go, rust = [state(url, managed) for url, (_, managed) in zip(urls, targets)]
    for key in go:
        assert go[key] == rust[key], (key, go[key], rust[key])
    statuses = ['FAILED', 'DONE', 'FAILED', 'DONE']
    assert [run[1] for run in go['runs']] == statuses
    assert [item[0] for item in go['history']] == ['DONE'] + statuses
    assert [i for i, log in go['logs'] if log['type'] == 'RETRY_INFO'] == [3, 4]
    assert [i for i, log in go['logs'] if log.get('transactionControl', {}).get('type') == 'COMMIT'
            and 'error' in log['transactionControl']] == [1, 3, 3, 4]
    assert all(sql(url, 'SELECT count(*) FROM audit_log') == '0' for url in urls)
    return phases, go


def inserts(urls, targets, standalone):
    if standalone:
        seed_org(urls)
    for url, (port, managed) in zip(urls, targets):
        if standalone:
            seed(url, port)
            sql(managed, 'CREATE TABLE accounts(id integer PRIMARY KEY, balance integer); INSERT INTO accounts VALUES(1,42)')
        else:
            sql(managed, 'ALTER DATABASE alpha RESET lock_timeout')
        sql(url, "INSERT INTO db_schema(instance,db_name) VALUES ('local','alpha') ON CONFLICT DO NOTHING")
        sql(managed, """CREATE TABLE tickets(id integer DEFAULT 1 PRIMARY KEY,
                         note text DEFAULT 'initial', active boolean DEFAULT true)""")
    rows = [[1, 'initial', True]]
    second = rows + [[2, 'initial', False], [3, 'a;b', True]]
    steps = [
        ("INSERT INTO public.tickets DEFAULT VALUES;", 'DONE', rows),
        ("INSERT INTO public.tickets VALUES (1,'unchanged',false),(2,DEFAULT,false),(3,'a;b',DEFAULT) ON CONFLICT (id) DO NOTHING;", 'DONE', second),
        ("INSERT INTO public.tickets(id,note) VALUES (3,'unchanged') ON CONFLICT DO NOTHING;", 'DONE', second),
        ("INSERT INTO public.tickets VALUES (4,DEFAULT,DEFAULT); INSERT INTO public.tickets DEFAULT VALUES;", 'FAILED', second),
        ("INSERT INTO public.tickets(id) VALUES (1),(5) ON CONFLICT ON CONSTRAINT tickets_pkey DO NOTHING;", 'DONE', second+[[5,'initial',True]]),
    ]
    phases=[]
    for i,(statement,status,expected) in enumerate(steps,10):
        for url in urls:
            sql(url,task_sql(i,statement)+f"""
                UPDATE task SET payload=payload || '{{"enablePriorBackup":true}}'::jsonb WHERE project='alpha' AND id={i};
                INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',{i},{i},0,'AVAILABLE')""")
        for url,(_,managed) in zip(urls,targets):
            wait_for(url,f"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={i}",'1')
            assert sql(url,f'SELECT status FROM task_run WHERE id={i}')==status,state(url,managed)
            observed=json.loads(sql(managed,'SELECT json_agg(json_build_array(id,note,active) ORDER BY id) FROM tickets'))
            assert observed==expected,(i,observed)
        phases.append(dict(task=i,status=status,rows=expected))
    # The inserting transaction wins the unique-key race. The executor
    # must wait, then skip the committed row without overwriting it.
    with ExitStack() as stack:
        locks=[]
        for _,managed in targets:
            lock=stack.enter_context(subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',managed],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            lock.stdin.write("BEGIN; INSERT INTO tickets VALUES (6,'winner',false); SELECT pg_backend_pid();\n")
            lock.stdin.flush()
            locks.append((lock,int(lock.stdout.readline().strip())))
        for url in urls:
            add(url,15,"INSERT INTO public.tickets(id) VALUES (6),(7) ON CONFLICT(id) DO NOTHING;")
        for (_,managed),(lock,pid) in zip(targets,locks):
            wait_for(managed,f"SELECT count(*) FROM pg_stat_activity WHERE {pid}=ANY(pg_blocking_pids(pid))",'1')
            lock.communicate('COMMIT;\n',timeout=5)
    results=[]
    for url,(_,managed) in zip(urls,targets):
        wait_for(url,"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=15",'1')
        assert sql(url,"SELECT status FROM task_run WHERE id=15")=='DONE'
        observed=json.loads(sql(managed,'SELECT json_agg(json_build_array(id,note,active) ORDER BY id) FROM tickets'))
        assert observed==steps[-1][2]+[[6,'winner',False],[7,'initial',True]],observed
        data=state(url,managed)
        assert len([entry for i,entry in data['logs'] if 10<=i<15 and entry['type'].startswith('PRIOR_BACKUP')])==10
        assert sql(url,'SELECT count(*) FROM audit_log')=='0'
        results.append(data)
    assert results[0]==results[1],results
    phases.append(dict(task=15,status='DONE',rows=observed))
    # A sheet with an updating conflict must never select the rowless
    # backup plan. Leave it pending while independent tasks complete.
    guarded = ("INSERT INTO public.tickets(id) VALUES (90); "
               "INSERT INTO public.tickets(id) VALUES (1) ON CONFLICT(id) DO UPDATE SET note='lost';")
    sql(urls[1],task_sql(16,guarded)+"""
        UPDATE task SET payload=payload || '{"enablePriorBackup":true}'::jsonb WHERE id=16;
        INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',16,16,0,'AVAILABLE')""")

    def compare(i, status, expected):
        states=[]
        for url,(_,managed) in zip(urls,targets):
            wait_for(url,f"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={i}",'1')
            data=state(url,managed)
            if url==urls[1]:
                data['runs'].remove([16,'AVAILABLE',{},False])
            assert data['runs'][-1][0:2]==[i,status],data
            assert sql(url,'SELECT count(*) FROM audit_log')=='0'
            rows=json.loads(sql(managed,'SELECT json_agg(json_build_array(id,note,active) ORDER BY id) FROM tickets'))
            assert rows==expected,(i,rows)
            states.append(data)
        assert states[0]==states[1],states
        phases.append(dict(task=i,status=status,rows=expected))
        return states[0]

    update=("INSERT INTO public.tickets VALUES (1,'edited; ok',false),(8,'created',true) "
            "ON CONFLICT (id) DO UPDATE SET note=EXCLUDED.note, active=excluded.active;")
    changed=[[1,'edited; ok',False]]+observed[1:]+[[8,'created',True]]
    for url in urls:
        add(url,17,update)
    compare(17,'DONE',changed)
    rollback=("INSERT INTO public.tickets VALUES (1,'temporary',true) ON CONFLICT (id) DO UPDATE SET note=excluded.note; "
              "INSERT INTO public.tickets(id) VALUES (9); INSERT INTO public.tickets(id) VALUES (8);")
    for url in urls:
        add(url,18,rollback)
    compare(18,'FAILED',changed)
    reset=("INSERT INTO public.tickets(id) VALUES (1) ON CONFLICT ON CONSTRAINT tickets_pkey "
           "DO UPDATE SET note=DEFAULT, active=true;")
    for url in urls:
        sql(url,task_sql(19,reset)+"""
            UPDATE task SET payload=payload || '{"enablePriorBackup":true}'::jsonb WHERE id=19;
            INSERT INTO task_run(project,id,task_id,attempt,status,payload)
            VALUES ('alpha',19,19,0,'AVAILABLE','{"skipPriorBackup":true}')""")
    changed=[[1,'initial',True]]+changed[1:]
    compare(19,'DONE',changed)
    with ExitStack() as stack:
        locks=[]
        for _,managed in targets:
            lock=stack.enter_context(subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',managed],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            lock.stdin.write("BEGIN; INSERT INTO tickets VALUES (10,'winner',true); SELECT pg_backend_pid();\n")
            lock.stdin.flush()
            locks.append((lock,int(lock.stdout.readline().strip())))
        for url in urls:
            add(url,20,"INSERT INTO public.tickets VALUES (10,'new',false) ON CONFLICT(id) DO UPDATE SET note=excluded.note;")
        for (_,managed),(lock,pid) in zip(targets,locks):
            wait_for(managed,f"SELECT count(*) FROM pg_stat_activity WHERE {pid}=ANY(pg_blocking_pids(pid))",'1')
            lock.communicate('COMMIT;\n',timeout=5)
    result=compare(20,'DONE',changed+[[10,'new',True]])
    return phases,result



def tenant_tasks(urls, targets):
    # The login itself can write. A failed role switch must never fall back
    # to those privileges. Use a quoted owner to exercise identifier handling.
    for url, (_, managed) in zip(urls, targets):
        sql(managed, """CREATE ROLE "tenant ""owner";
            ALTER DATABASE alpha OWNER TO "tenant ""owner";
            CREATE ROLE task_login LOGIN NOINHERIT PASSWORD 'synthetic-pg-fixture';
            CREATE TABLE tenant_log(id INT PRIMARY KEY, actor text DEFAULT current_user);
            GRANT ALL ON tenant_log TO task_login, "tenant ""owner";""")
        sql(url, """UPDATE project SET setting='{"postgresDatabaseTenantMode":true}' WHERE resource_id='alpha';
            UPDATE instance SET metadata=jsonb_set(metadata,'{dataSources,0,username}','"task_login"') WHERE resource_id='local'""")
    phases=[]
    for i, statement, status, expected in [
            (21, 'INSERT INTO public.tenant_log(id) VALUES (1);', 'FAILED', ''),
            (22, 'INSERT INTO public.tenant_log(id) VALUES (6);', 'FAILED', ''),
            (23, 'INSERT INTO public.tenant_log(id) VALUES (2);', 'DONE', '2|tenant "owner'),
            (24, 'INSERT INTO public.tenant_log(id) VALUES (3); INSERT INTO public.tenant_log(id) VALUES (2);', 'FAILED', '2|tenant "owner'),
            (25, '-- txn-mode=off\nINSERT INTO public.tenant_log(id) VALUES (4);', 'DONE', '2|tenant "owner\n4|tenant "owner'),
            (26, 'INSERT INTO public.tenant_log(id) VALUES (5);', 'DONE', '2|tenant "owner\n4|tenant "owner\n5|task_login')]:
        for url, (_, managed) in zip(urls,targets):
            if i==23:
                sql(managed, 'GRANT "tenant ""owner" TO task_login')
                sql(url, """UPDATE project SET setting='{"postgres_database_tenant_mode":true}' WHERE resource_id='alpha'""")
            if i==26:
                sql(url, "UPDATE project SET setting='{}' WHERE resource_id='alpha'")
            if i==22:
                sql(url,task_sql(i,statement)+"""
                    UPDATE task SET payload=payload||'{"enablePriorBackup":true}' WHERE id=22;
                    INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',22,22,0,'AVAILABLE')""")
            else:
                add(url,i,statement)
        results=[]
        for url, (_, managed) in zip(urls,targets):
            wait_for(url,f"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={i}",'1')
            data=state(url,managed)
            if url==urls[1]:
                data['runs'].remove([16,'AVAILABLE',{},False])
            assert data['runs'][-1][:2]==[i,status],data['runs'][-1]
            if i==22:
                logs=[entry for task,entry in data['logs'] if task==i]
                assert [entry['type'] for entry in logs]==['PRIOR_BACKUP_START','PRIOR_BACKUP_END'],logs
                detail=data['runs'][-1][2]['detail']
                assert detail.startswith('failed to get database driver:') and '42501' in detail,detail
                assert logs[-1]['priorBackupEnd']['error']==detail
            if i==21:
                assert '42501' in data['runs'][-1][2]['detail'],data
                assert not any(row[0]==i for row in data['logs']),data
            assert sql(managed,'SELECT id,actor FROM tenant_log ORDER BY id')==expected,(i,sql(managed,"SELECT id,actor FROM tenant_log ORDER BY id"))
            assert sql(url,'SELECT count(*) FROM audit_log')=='0'
            results.append(data)
        assert results[0]==results[1],(i,[d['runs'][-1] for d in results])
        phases.append(dict(task=i,status=status,actors=expected))
    # Exercise the same login without tenant role switching. A failed
    # second command must roll back the first assignment in that task.
    for _,managed in targets:
        sql(managed,"GRANT SELECT, UPDATE ON tickets TO task_login")
    for i,statement,status,note in [
        (27,"UPDATE public.tickets SET note=NULLIF(note,'initial') WHERE id=1;",'DONE',None),
        (28,"UPDATE public.tickets SET note=COALESCE(note,'a,b;c') WHERE id=1;",'DONE','a,b;c'),
        (29,"UPDATE public.tickets SET note=DEFAULT WHERE id=1; UPDATE public.tickets SET id=2 WHERE id=1;",'FAILED','a,b;c'),
        (30,"UPDATE public.tickets SET note=DEFAULT WHERE id=1;",'DONE','initial'),
    ]:
        for url in urls:
            add(url,i,statement)
        results=[]
        for url,(_,managed) in zip(urls,targets):
            wait_for(url,f"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={i}",'1')
            data=state(url,managed)
            if url==urls[1]:
                data['runs'].remove([16,'AVAILABLE',{},False])
            assert data['runs'][-1][:2]==[i,status],data['runs'][-1]
            rows=json.loads(sql(managed,'SELECT json_agg(json_build_array(id,note,active) ORDER BY id) FROM tickets'))
            assert rows[0]==[1,note,True],rows
            assert sql(url,'SELECT count(*) FROM audit_log')=='0'
            results.append((data,rows))
        assert results[0]==results[1],(i,results)
        phases.append(dict(task=i,status=status,rows=results[0][1]))
    return phases,results[0][0]


def main():
    parser = argparse.ArgumentParser()
    for key in ('source', 'go-binary', 'binary'):
        parser.add_argument('--' + key, required=True, type=Path)
    parser.add_argument('--inserts-only',action='store_true')
    args = parser.parse_args()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=args.source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=args.source, check=True)
    with tempfile.TemporaryDirectory(prefix='bb-commit-') as tmp, ExitStack() as stack:
        root = Path(tmp)
        targets = []
        for key in ('a', 'b'):
            (root / key).mkdir()
            number = stack.enter_context(target(root / key))
            targets.append((number, f'postgresql://preview@/alpha?host={root}/{key}&port={number}'))
        urls, _, _ = stack.enter_context(servers(root, args.go_binary.resolve(), args.binary.resolve(),
                                               prefix='task-pg-commit'))
        phases = [] if args.inserts_only else verify(urls, targets)[0]
        additional, result = inserts(urls, targets, args.inserts_only)
        phases.extend(additional)
        tenants, result = tenant_tasks(urls, targets)
        phases.extend(tenants)
    summary = dict(source=PIN, cases=len(phases), rust_guards=1, web_calls=0, status='passed', services_cleaned=True)
    Path('benchmarks/results/task-pg-commit-cases.json').write_text(
        json.dumps(dict(summary=summary, phases=phases, state=result), indent=2) + '\n')
    print(summary)


if __name__ == '__main__':
    main()
