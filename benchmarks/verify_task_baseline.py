#!/usr/bin/env python3
"""Compare first migration schema projection, history and freshness on real targets."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, pg_tool, servers, sql
from verify_logout import app
from verify_pg_preview import target
from verify_task_pg import add, seed, seed_org, wait_for


def snapshot(url, managed, run):
    data = json.loads(sql(url, f"""SELECT json_build_object(
        'run',(SELECT json_build_array(status,result) FROM task_run WHERE id={run}),
        'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at) FROM task_run_log WHERE task_run_id={run}),
        'db',(SELECT metadata FROM db WHERE instance='local' AND name='alpha'),
        'schema',(SELECT json_build_array(metadata,raw_dump,config,synced_at IS NOT NULL)
                   FROM db_schema WHERE instance='local' AND db_name='alpha'),
        'history',(SELECT json_agg(json_build_array(status,payload,sync_history IS NULL) ORDER BY created_at)
                     FROM changelog),
        'sync',(SELECT json_agg(json_build_array(s.metadata,s.raw_dump,c.status))
                 FROM sync_history s JOIN changelog c ON c.sync_history=s.resource_id),
        'events',(SELECT json_agg(event_type) FROM plan_webhook_delivery WHERE plan_id={run}))"""))
    if run > 1:
        data['rows'] = sql(managed, 'SELECT * FROM accounts ORDER BY id')
    if run != 4:
        stamp = data['db'].pop('lastSyncTime')
        elapsed = datetime.now(timezone.utc) - datetime.fromisoformat(stamp[:19] + '+00:00')
        assert stamp.endswith('Z') and abs(elapsed.total_seconds()) < 90
        assert data['db']['syncStatus'] == 'SYNC_STATUS_OK'
        assert data['schema'][:2] == data['sync'][0][:2], data
    else:
        assert data['schema'][:2] == [{'name': 'newer'}, 'newer'], data
        assert data['db'] == {'syncStatus': 'SYNC_STATUS_OK'}, data
        assert data['sync'][0][0]['name'] == 'alpha', data
    assert data['schema'][2:] == [{'name': 'preserve'}, True]
    assert data['logs'][:2] == [dict(type='DATABASE_SYNC_START', databaseSyncStart={}),
                                dict(type='DATABASE_SYNC_END', databaseSyncEnd={})]
    assert data['history'][0] == ['DONE', {'gitCommit': 'unknown'}, False]
    assert len(data['sync']) == 1 and data['sync'][0][2] == 'DONE'
    assert data['run'][0] == ('FAILED' if run == 1 else 'DONE')
    return data


def verify(urls, targets):
    seed_org(urls)
    for url, (port, _) in zip(urls, targets):
        seed(url, port)
    cases = []
    scripts = [
        ('', 'INSERT INTO public.t(id) VALUES(1);'),
        ('CREATE TABLE accounts(id integer,amount integer,note text);', 'INSERT INTO public.accounts(id,amount) VALUES(1,42);'),
        ('ALTER TABLE accounts ADD PRIMARY KEY(id); CREATE TABLE entries(code integer NOT NULL, label text CONSTRAINT label_required NOT NULL);', 'UPDATE public.accounts SET amount=52 WHERE id=1;'),
        ('', 'UPDATE public.accounts SET amount=60 WHERE id=1;'),
    ]
    for i, (ddl, statement) in enumerate(scripts, 1):
        with ExitStack() as stack:
            locks = []
            for url, (_, managed) in zip(urls, targets):
                if ddl:
                    sql(managed, ddl)
                sql(url, """DELETE FROM changelog; DELETE FROM sync_history; DELETE FROM db_schema;
                    UPDATE db SET metadata='{"syncStatus":"SYNC_STATUS_OK"}' WHERE instance='local' AND name='alpha';
                    INSERT INTO db_schema(instance,db_name,config) VALUES ('local','alpha','{"name":"preserve"}')""")
                if i == 4:
                    lock = stack.enter_context(subprocess.Popen(
                        [pg_tool('psql'), '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', url],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
                    lock.stdin.write("""BEGIN; UPDATE db_schema SET metadata='{"name":"newer"}',raw_dump='newer',
                        synced_at=now()+interval '1 hour' WHERE instance='local' AND db_name='alpha' RETURNING 1;\n""")
                    lock.stdin.flush()
                    assert lock.stdout.readline().strip() == '1'
                    locks.append(lock)
                add(url, i, statement)
            if locks:
                for url in urls:
                    wait_for(url, """SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()
                        AND wait_event_type='Lock' AND query LIKE '%db_schema%'""", '1')
                    assert sql(url, 'SELECT count(*) FROM changelog') == '0'
                for lock in locks:
                    lock.communicate('COMMIT;\n', timeout=5)
                    assert lock.returncode == 0
            for url in urls:
                wait_for(url, f'SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={i}', '1')
            go, rust = [snapshot(url, managed, i) for url, (_, managed) in zip(urls, targets)]
            assert go == rust, (i, go, rust)
            cases.append(dict(ddl=ddl, statement=statement, state=go))
    return cases


def failures(urls, targets):
    cases = []
    for run, table in [(5, 'sync_history'), (6, 'changelog')]:
        for url in urls:
            sql(url, f"""DELETE FROM changelog; DELETE FROM sync_history; DELETE FROM db_schema;
                CREATE OR REPLACE FUNCTION reject_write() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'synthetic write rejected'; END $$;
                CREATE TRIGGER reject_write BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION reject_write()""")
            add(url, run, f'UPDATE public.accounts SET amount={run} WHERE id=1;')
        states = []
        for url, (_, managed) in zip(urls, targets):
            wait_for(url, f"SELECT status FROM task_run WHERE id={run}", 'FAILED')
            sql(url, f'DROP TRIGGER reject_write ON {table}')
            record = json.loads(sql(url, f"""SELECT json_build_object(
                'result',(SELECT result FROM task_run WHERE id={run}),
                'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at)
                    FROM task_run_log WHERE task_run_id={run}),
                'projection',(SELECT count(*) FROM db_schema WHERE synced_at IS NOT NULL),
                'sync',(SELECT count(*) FROM sync_history),
                'history',(SELECT count(*) FROM changelog))"""))
            assert record['projection'] == 1 and record['sync'] == run - 5 and record['history'] == 0, record
            assert sql(managed, 'SELECT amount FROM accounts') == '60'
            assert 'synthetic write rejected' in record['logs'][1]['databaseSyncEnd']['error']
            states.append(record)
        assert states[0] == states[1], states
        cases.append(dict(rejected=table, state=states[0]))
    return cases


def interrupted(root, urls, targets, binaries):
    def start(stack, suffix):
        return [stack.enter_context(app(binary, url, root, go=i == 0, go_args=['--ha'],
                prefix='baseline-recovery', logsuffix=suffix, with_process=True))[1]
                for i, (binary, url) in enumerate(zip(binaries, urls))]

    with ExitStack() as stack:
        locks = []
        for url in urls:
            sql(url, """DELETE FROM changelog; DELETE FROM sync_history; DELETE FROM db_schema;
                CREATE FUNCTION hold_baseline() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN PERFORM pg_advisory_xact_lock(707073); RAISE EXCEPTION 'interrupted baseline'; END $$;
                CREATE TRIGGER hold_baseline BEFORE INSERT ON changelog FOR EACH ROW
                  EXECUTE FUNCTION hold_baseline()""")
            lock = stack.enter_context(subprocess.Popen(
                [pg_tool('psql'), '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', url],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            lock.stdin.write('BEGIN; SELECT 1 FROM pg_advisory_xact_lock(707073);\n')
            lock.stdin.flush()
            assert lock.stdout.readline().strip() == '1'
            locks.append(lock)
        processes = start(stack, '-active')
        for url in urls:
            add(url, 7, 'UPDATE public.accounts SET amount=70 WHERE id=1;')
        for url in urls:
            wait_for(url, """SELECT count(*) FROM pg_locks WHERE locktype='advisory'
                AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                AND objid=707073 AND NOT granted""", '1')
            assert sql(url, "SELECT status FROM task_run WHERE id=7") == 'RUNNING'
        for process in processes:
            assert process.poll() is None
            process.kill()
            process.wait(timeout=10)
        for lock in locks:
            lock.communicate('ROLLBACK;\n', timeout=5)
            assert lock.returncode == 0
    for url in urls:
        sql(url, """DROP TRIGGER hold_baseline ON changelog;
            DROP FUNCTION hold_baseline();
            UPDATE replica_heartbeat SET last_heartbeat=now()-interval '2 minutes'""")
    with ExitStack() as stack:
        start(stack, '-restart')
        states = []
        for url, (_, managed) in zip(urls, targets):
            wait_for(url, "SELECT status FROM task_run WHERE id=7", 'FAILED')
            data = json.loads(sql(url, """SELECT json_build_object(
                'result',(SELECT result FROM task_run WHERE id=7),
                'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at)
                    FROM task_run_log WHERE task_run_id=7),
                'projection',(SELECT count(*) FROM db_schema WHERE synced_at IS NOT NULL),
                'sync',(SELECT count(*) FROM sync_history),
                'history',(SELECT count(*) FROM changelog))"""))
            assert data['projection'] == data['sync'] == 1 and data['history'] == 0, data
            assert data['logs'] == [dict(type='DATABASE_SYNC_START', databaseSyncStart={})]
            assert data['result'] == dict(detail='Task run abandoned: owning replica stopped responding')
            assert sql(managed, 'SELECT amount FROM accounts') == '60'
            states.append(data)
        assert states[0] == states[1]
        return dict(interrupted='changelog', state=states[0])


def main():
    parser = argparse.ArgumentParser()
    for key in ('source', 'go-binary', 'binary'):
        parser.add_argument('--' + key, required=True, type=Path)
    args = parser.parse_args()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=args.source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=args.source, check=True)
    with tempfile.TemporaryDirectory(prefix='bb-sync-') as tmp, ExitStack() as stack:
        root = Path(tmp)
        targets = []
        for side in ('a', 'b'):
            (root / side).mkdir()
            port = stack.enter_context(target(root / side))
            targets.append((port, f'postgresql://preview@/alpha?host={root}/{side}&port={port}'))
        binaries = [args.go_binary.resolve(), args.binary.resolve()]
        cases = []

        def after_stop(urls):
            cases.append(interrupted(root, urls, targets, binaries))

        with servers(root, *binaries, prefix='task-baseline', after_stop=after_stop) as (urls, _, _):
            cases.extend(verify(urls, targets))
            cases.extend(failures(urls, targets))
    summary = dict(source=PIN, cases=len(cases), web_calls=0, status='passed', services_cleaned=True)
    Path('benchmarks/results/task-baseline-cases.json').write_text(
        json.dumps(dict(summary=summary, cases=cases), indent=2) + '\n')
    print(summary)


if __name__ == '__main__':
    main()
