#!/usr/bin/env python3
"""Crash after the archive is durable but before backup completion is logged."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import re
import subprocess
import tempfile

from verify_login import PIN, pg_tool, servers, sql
from verify_logout import app
from verify_org_read import seed as seed_org
from verify_pg_preview import target
from verify_task_pg import seed, state, wait_for
from verify_task_pg_backup import prepare


def archive(managed):
    name = sql(managed, """SELECT relname FROM pg_class
        WHERE relnamespace='bbdataarchive'::regnamespace AND relkind='r'""")
    assert re.fullmatch(r'_[0-9]{14}_accounts_public', name), name
    assert sql(managed, f'SELECT * FROM bbdataarchive."{name}"') == '1|42'
    assert sql(managed, f"SELECT obj_description('bbdataarchive.{name}'::regclass)") == 'task 1, source table (public, accounts)'
    assert sql(managed, 'SELECT balance FROM accounts WHERE id=1') == '42'
    return name


def exercise(root, urls, targets, binaries):
    def start(stack, suffix):
        return [stack.enter_context(app(binary, url, root, go=i == 0, go_args=['--ha'],
                prefix='backup-restart', logsuffix=suffix, with_process=True))[1]
                for i, (binary, url) in enumerate(zip(binaries, urls))]

    seed_org(urls)
    with ExitStack() as stack:
        locks = []
        for url, (number, managed) in zip(urls, targets):
            seed(url, number)
            sql(managed, """CREATE SCHEMA bbdataarchive;
                CREATE TABLE accounts(id integer PRIMARY KEY, balance integer);
                INSERT INTO accounts VALUES (1,42),(2,43)""")
            sql(url, """INSERT INTO db_schema(instance,db_name) VALUES ('local','alpha');
                CREATE FUNCTION hold_archive() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                  PERFORM pg_advisory_xact_lock(707072);
                  RAISE EXCEPTION 'interrupted backup log';
                END $$;
                CREATE TRIGGER hold_archive BEFORE INSERT ON task_run_log FOR EACH ROW
                  WHEN (NEW.payload->>'type'='PRIOR_BACKUP_END') EXECUTE FUNCTION hold_archive()""")
            lock = stack.enter_context(subprocess.Popen(
                [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            lock.stdin.write('BEGIN; SELECT 1 FROM pg_advisory_xact_lock(707072);\n')
            lock.stdin.flush()
            assert lock.stdout.readline().strip() == '1'
            locks.append(lock)
        processes = start(stack, '-active')
        for url in urls:
            sql(url, prepare(1, 'UPDATE public.accounts SET balance=0 WHERE id=1;') + """
                INSERT INTO task_run(project,id,task_id,attempt,status)
                VALUES ('alpha',1,1,0,'AVAILABLE')""")
        names = []
        for url, (_, managed) in zip(urls, targets):
            wait_for(url, """SELECT count(*) FROM pg_locks WHERE locktype='advisory'
                AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                AND objid=707072 AND NOT granted""", '1')
            names.append(archive(managed))
            assert sql(url, "SELECT status FROM task_run WHERE id=1") == 'RUNNING'
        for process in processes:
            assert process.poll() is None
            process.kill()
            process.wait(timeout=10)
        for lock in locks:
            lock.communicate('ROLLBACK;\n', timeout=5)
            assert lock.returncode == 0
    for url in urls:
        sql(url, """DROP TRIGGER hold_archive ON task_run_log;
            DROP FUNCTION hold_archive();
            UPDATE replica_heartbeat SET last_heartbeat=now()-interval '2 minutes'""")
    with ExitStack() as stack:
        start(stack, '-restart')
        states = []
        for url, (_, managed), name in zip(urls, targets, names):
            wait_for(url, "SELECT status FROM task_run WHERE id=1", 'FAILED')
            assert archive(managed) == name
            data = state(url, managed)
            assert data['runs'] == [[1,'FAILED',dict(detail='Task run abandoned: owning replica stopped responding'),True]],data
            assert data['history'] == [['DONE',{},True]] and data['delivery'] is None,data
            assert data['logs'] == [[1,dict(type='PRIOR_BACKUP_START',priorBackupStart={})]],data
            states.append(data)
        assert states[0] == states[1]
        return states[0]


def main():
    parser = argparse.ArgumentParser()
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key, required=True, type=Path)
    args = parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'], cwd=args.source, text=True).strip() == PIN
    subprocess.run(['git','diff','--exit-code',PIN], cwd=args.source, check=True)
    binaries = [args.go_binary.resolve(), args.binary.resolve()]
    records = []
    with tempfile.TemporaryDirectory(prefix='bb-archive-restart-') as tmp, ExitStack() as stack:
        root = Path(tmp)
        targets = []
        for key in ('a','b'):
            (root/key).mkdir()
            number = stack.enter_context(target(root/key))
            targets.append((number, f'postgresql://preview@/alpha?host={root}/{key}&port={number}'))
        def after_stop(urls):
            records.append(exercise(root, urls, targets, binaries))
        with servers(root, *binaries, prefix='archive-init', after_stop=after_stop):
            pass
    assert len(records) == 1
    summary = dict(source=PIN, cases=1, web_calls=0, status='passed', services_cleaned=True)
    Path('benchmarks/results/task-backup-restart-cases.json').write_text(json.dumps(dict(summary=summary,cases=records),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
