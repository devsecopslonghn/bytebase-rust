#!/usr/bin/env python3
"""Two independent PostgreSQL attempts, one cancellation and a freed slot."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, pg_tool, servers, sql
from verify_org_read import OWNER, USER, seed as seed_org
from verify_pg_preview import target
from verify_project_create import snapshot
from verify_task_pg import add, seed, state, wait_for
from verify_task_run_cancel import METHOD


def cancel(port, subject):
    parent = 'projects/alpha/plans/1/rollout/stages/prod/tasks/-'
    name = parent[:-1] + '1/taskRuns/1'
    return call(port, dict(parent=parent, taskRuns=[name]), '', METHOD,
                {'Authorization': 'Bearer ' + jwt(subject)})


def verify(urls, ports, targets):
    seed_org(urls)
    blocked = """SELECT count(*) FROM pg_stat_activity
        WHERE application_name IN ('bytebase-taskrun-1','bytebase-taskrun-2')
        AND wait_event_type='Lock'"""
    listener = """FROM pg_stat_activity WHERE datname=current_database()
        AND state='idle' AND lower(trim(query))='listen bytebase_signal'"""
    with ExitStack() as stack:
        locks = []
        for url, (number, managed) in zip(urls, targets):
            seed(url, number)
            sql(url, """UPDATE policy SET payload='{"bindings":[{"role":"roles/projectDeveloper","members":["users/b@example.com"]}]}'
                WHERE resource='projects/alpha' AND type='IAM'""")
            sql(managed, """CREATE TABLE accounts(id integer PRIMARY KEY,balance integer);
                CREATE TABLE aux(id integer);
                INSERT INTO accounts VALUES (1,42),(2,43),(3,44)""")
            lock = stack.enter_context(subprocess.Popen(
                [pg_tool('psql'), '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', managed],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            lock.stdin.write('BEGIN; SELECT id FROM accounts WHERE id<3 ORDER BY id FOR UPDATE;\n')
            lock.stdin.flush()
            assert [lock.stdout.readline().strip() for _ in range(2)] == ['1', '2']
            locks.append(lock)
            for i in (1, 2):
                prefix = 'CREATE INDEX ix_transient ON public.aux(id); ' if i == 1 else ''
                add(url, i, prefix + f'UPDATE public.accounts SET balance={10+i} WHERE id={i};')
        for url, (_, managed) in zip(urls, targets):
            wait_for(managed, blocked, '2')
            # Prove CREATE INDEX ran before the blocked UPDATE.
            assert sql(managed, """SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a USING(pid)
                WHERE a.application_name='bytebase-taskrun-1' AND a.wait_event_type='Lock'
                AND l.relation='public.aux'::regclass AND l.granted AND l.mode='ShareLock'""") == '1'
            assert sql(url, "SELECT count(*) FROM task_run WHERE status='RUNNING' AND started_at IS NOT NULL") == '2'
            sql(url, """SELECT pg_notify('bytebase_signal','{"type":"CANCEL_TASK_RUN","project":"outside","uid":"2"}')""")
        # Terminate only the isolated metadata listener. Neither managed
        # transaction may be affected by the connection loss.
        previous = []
        for url in urls:
            pid = sql(url, 'SELECT pid ' + listener)
            assert pid.isdigit(), pid
            assert sql(url, 'SELECT pg_terminate_backend(pid) ' + listener + ' AND pid=' + pid) == 't'
            previous.append(pid)
        for url, pid in zip(urls, previous):
            wait_for(url, 'SELECT count(*) ' + listener + ' AND pid<>' + pid, '1')
            assert sql(url, 'SELECT count(*) ' + listener) == '1'
            sql(url, """SELECT pg_notify('bytebase_signal','not json');
                SELECT pg_notify('bytebase_signal','{"type":1,"project":"alpha","uid":2}');
                SELECT pg_notify('bytebase_signal','{"type":"CANCEL_TASK_RUN","project":"alpha","uid":"2","approvalInputVersion":"invalid"}')""")
        denied = [cancel(port, USER) for port in ports]
        assert denied[0] == denied[1] and denied[0]['status'] == 403, denied
        for _, managed in targets:
            assert sql(managed, blocked) == '2'
        accepted = [cancel(port, OWNER) for port in ports]
        assert accepted[0] == accepted[1] and accepted[0]['status'] == 200, accepted
        for url in urls:
            wait_for(url, "SELECT status FROM task_run WHERE id=1", 'CANCELED')
            add(url, 3, 'UPDATE public.accounts SET balance=13 WHERE id=3;')
        for url, (_, managed) in zip(urls, targets):
            wait_for(url, "SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=3", '1')
            assert sql(managed, blocked) == '1'
            assert sql(url, "SELECT status FROM task_run WHERE id=2") == 'RUNNING'
            assert sql(managed, "SELECT balance FROM accounts WHERE id=3") == '13'
        # A fresh registration sees a numeric proto enum and int64 UID.
        for url in urls:
            add(url, 4, 'UPDATE public.accounts SET balance=14 WHERE id=1;')
        for url, (_, managed) in zip(urls, targets):
            wait_for(managed, """SELECT count(*) FROM pg_stat_activity
                WHERE application_name='bytebase-taskrun-4' AND wait_event_type='Lock'""", '1')
            sql(url, """SELECT pg_notify('bytebase_signal','{"type":2,"project":"alpha","uid":4}')""")
            wait_for(url, "SELECT status FROM task_run WHERE id=4", 'CANCELED')
            assert sql(managed, blocked) == '1'
        for lock in locks:
            lock.communicate('ROLLBACK;\n', timeout=5)
            assert lock.returncode == 0
    paired = []
    for url, (_, managed) in zip(urls, targets):
        wait_for(url, "SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=2", '1')
        wait_for(managed, "SELECT count(*) FROM pg_stat_activity WHERE application_name LIKE 'bytebase-taskrun-%'", '0')
        result = state(url, managed)
        assert sql(managed, "SELECT to_regclass('public.ix_transient') IS NULL") == 't'
        assert sql(url, "SELECT count(*) FROM db_schema WHERE raw_dump LIKE '%ix_transient%'") == '0'
        result['index_rolled_back'] = True
        # Cross-task order is scheduler dependent. Preserve every event
        # within each attempt and the corresponding changelog entry.
        result['logs'].sort(key=lambda entry: entry[0])
        result['history'].sort(key=lambda entry: entry[1].get('taskRun', ''))
        result['rows'] = json.loads(sql(managed, "SELECT json_agg(balance ORDER BY id) FROM accounts"))
        result['audit'] = snapshot(url)['audit']
        assert result['rows'] == [42, 12, 13], result
        assert [run[1] for run in result['runs']] == ['CANCELED', 'DONE', 'DONE', 'CANCELED'], result
        assert [row[0] for row in result['history']] == ['DONE', 'FAILED', 'DONE', 'DONE', 'FAILED']
        assert result['delivery'] == [[2, 'PIPELINE_COMPLETED'], [3, 'PIPELINE_COMPLETED']]
        assert len(result['audit']) == 2, result['audit']
        paired.append(result)
    assert paired[0] == paired[1], paired
    return dict(reconnected=True, denied=denied[0], accepted=accepted[0], state=paired[0])


def main():
    parser = argparse.ArgumentParser()
    for key in ('source', 'go-binary', 'binary'):
        parser.add_argument('--' + key, required=True, type=Path)
    args = parser.parse_args()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=args.source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=args.source, check=True)
    with tempfile.TemporaryDirectory(prefix='bb-parallel-') as tmp, ExitStack() as stack:
        root = Path(tmp)
        targets = []
        for key in ('a', 'b'):
            (root / key).mkdir()
            number = stack.enter_context(target(root / key))
            targets.append((number, f'postgresql://preview@/alpha?host={root}/{key}&port={number}'))
        urls, go, rust = stack.enter_context(servers(root, args.go_binary.resolve(), args.binary.resolve(),
                                                     prefix='task-pg-concurrent'))
        result = verify(urls, [go, rust], targets)
    summary = dict(source=PIN, cases=1, web_calls=0, status='passed', services_cleaned=True)
    Path('benchmarks/results/task-pg-concurrent-cases.json').write_text(
        json.dumps(dict(summary=summary, **result), indent=2) + '\n')
    print(summary)


if __name__ == '__main__':
    main()
