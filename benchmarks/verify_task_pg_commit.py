#!/usr/bin/env python3
"""Deferred constraint checks at PostgreSQL commit with independent target sessions."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile
import time

from verify_login import PIN, servers, sql
from verify_org_read import seed as seed_org
from verify_pg_preview import target
from verify_task_pg import add, seed, state, wait_for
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


def main():
    parser = argparse.ArgumentParser()
    for key in ('source', 'go-binary', 'binary'):
        parser.add_argument('--' + key, required=True, type=Path)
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
        phases, result = verify(urls, targets)
    summary = dict(source=PIN, cases=len(phases), web_calls=0, status='passed', services_cleaned=True)
    Path('benchmarks/results/task-pg-commit-cases.json').write_text(
        json.dumps(dict(summary=summary, phases=phases, state=result), indent=2) + '\n')
    print(summary)


if __name__ == '__main__':
    main()
