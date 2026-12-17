#!/usr/bin/env python3
"""Compare PostgreSQL prior-backup logs, queue payloads and managed writes."""
import argparse
from contextlib import ExitStack
import json
import re
from datetime import datetime
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, servers, sql
from verify_org_read import OWNER, USER, seed as seed_org
from verify_pg_preview import target
from verify_project_create import snapshot
from verify_task_pg import seed, state, task_sql, wait_for
from verify_task_run_batch import METHOD


def prepare(i, statement):
    return task_sql(i, statement) + f"""
        UPDATE task SET payload=payload || '{{"enablePriorBackup":true}}'::jsonb
        WHERE project='alpha' AND id={i};"""


def exercise(urls, ports, targets):
    seed_org(urls)
    for url, (port, managed) in zip(urls, targets):
        seed(url, port)
        # The common seed grants USER projectOwner. Exercise denial first.
        sql(url, """UPDATE policy SET payload='{"bindings":[]}'
            WHERE workspace='ws-a' AND resource='projects/alpha' AND type='IAM'""")
        sql(managed, """CREATE TABLE accounts(id integer PRIMARY KEY,balance integer,note text);
            INSERT INTO accounts VALUES (1,42)""")
    cases = [
        ("INSERT INTO public.accounts(id,balance) VALUES (2,22);", 'FAILED', [[1,42]]),
        ("INSERT INTO public.accounts(id,note) VALUES (2,'a;b'); INSERT INTO public.accounts(id,balance) VALUES (3,33);",
         'DONE', [[1,42],[2,None],[3,33]]),
        ("INSERT INTO public.accounts(id) VALUES (4); INSERT INTO public.accounts(id) VALUES (1);",
         'FAILED', [[1,42],[2,None],[3,33]]),
    ]
    records = []
    for i, (statement, status, rows) in enumerate(cases, 1):
        parent = f'projects/alpha/plans/{i}/rollout/stages/prod'
        req = dict(parent=parent, tasks=[parent+f'/tasks/{i}'], skipPriorBackup=i == 1)
        for url in urls:
            if i == 2:
                sql(url, "INSERT INTO db_schema(instance,db_name) VALUES ('local','alpha')")
            sql(url, prepare(i, statement))
        for subject in ([USER, OWNER] if i == 1 else [OWNER]):
            replies = [call(port, req, '', METHOD, {'Authorization':'Bearer '+jwt(subject)}) for port in ports]
            assert replies[0] == replies[1] and replies[0]['status'] == (200 if subject == OWNER else 403), replies
            if subject == USER:
                for url in urls:
                    assert sql(url, 'SELECT count(*) FROM task_run') == '0'
        for url, (_, managed) in zip(urls, targets):
            wait_for(url, f"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={i}", '1')
            assert sql(url, f"SELECT status FROM task_run WHERE task_id={i}") == status, state(url, managed)
            assert sql(url, f"SELECT payload FROM task_run WHERE task_id={i}") == '{}'
            actual = json.loads(sql(managed, "SELECT json_agg(json_build_array(id,balance) ORDER BY id) FROM accounts"))
            assert actual == rows, actual
        records.append(dict(task=i, status=status, rows=rows))

    # A persisted skip survives only if already present on an AVAILABLE run.
    # A mixed sheet without a skip must remain untouched on Rust.
    mixed = "INSERT INTO public.accounts(id) VALUES (5); UPDATE public.accounts SET balance=0 WHERE id=1;"
    sql(urls[1], prepare(4, mixed) + """
        INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',104,4,0,'AVAILABLE')""")
    for url in urls:
        sql(url, prepare(5, "UPDATE public.accounts SET balance=43 WHERE id=1;") + """
            INSERT INTO task_run(project,id,task_id,attempt,status,payload)
            VALUES ('alpha',105,5,0,'AVAILABLE','{"skipPriorBackup":true}')""")
    sides = []
    for url, (_, managed) in zip(urls, targets):
        wait_for(url, "SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=5", '1')
        record = state(url, managed)
        if url == urls[1]:
            assert record['runs'].pop(3) == [104, 'AVAILABLE', {}, False]
        assert record['balance'] == '43' and sql(managed, 'SELECT count(*) FROM accounts') == '3'
        assert [h[0] for h in record['history']] == ['DONE','DONE','FAILED','DONE'], record
        assert [i for i,e in record['logs'] if e['type'].startswith('PRIOR_BACKUP')] == [101,101,102,102,103,103]
        record['audit'] = snapshot(url)['audit']
        assert len(record['audit']) == 4
        sides.append(record)
    assert sides[0] == sides[1], sides
    archives = archive_and_restore(urls, ports, targets)
    projections = [backup_projection(url) for url in urls]
    assert projections[0] == projections[1], projections
    return dict(cases=records, state=sides[0], archives=archives, projection=projections[0])


def backup_projection(url):
    wait_for(url, """SELECT count(*) FROM db d JOIN db_schema s
        ON (s.instance,s.db_name)=(d.instance,d.name)
        WHERE d.instance='local' AND d.name='alpha' AND d.metadata->>'backupAvailable'='true'
        AND d.metadata->>'syncStatus'='SYNC_STATUS_OK'
        AND s.metadata::text LIKE '%_nullified_public%'""", '1')
    result = json.loads(sql(url, """SELECT json_build_object('metadata',metadata,'dump',raw_dump)
        FROM db_schema WHERE instance='local' AND db_name='alpha'"""))
    assert 'bbdataarchive' not in result['dump'] and 'CREATE TABLE "public"."saved"' in result['dump']
    archive, public = result['metadata']['schemas']
    assert archive['name'] == 'bbdataarchive' and public['name'] == 'public'
    assert len(archive['tables']) == 3
    for table in archive['tables']:
        match = re.fullmatch(r'_([0-9]{14})_(saved|removed|nullified)_public',table['name'])
        assert match and abs((datetime.now()-datetime.strptime(match[1],'%Y%m%d%H%M%S')).total_seconds())<120
        assert table['comment'].endswith(f'source table (public, {match[2]})')
        table['name'] = '_TIME_'+match[2]+'_public'
    # Tables are ordered by physical name, including the wall-clock second.
    archive['tables'].sort(key=lambda table:table['name'])
    return result


def archive_and_restore(urls, ports, targets):
    from verify_task_rollback import METHOD as preview
    tables = ['absent', 'saved', 'removed', 'nullified']
    metadata = dict(schemas=[dict(name='public', tables=[
        dict(name=name, columns=[dict(name='id'),dict(name='balance')],
             indexes=[dict(name=name+'_pkey',primary=True,unique=True,expressions=['id'])])
        for name in tables])])
    for url, (_, managed) in zip(urls, targets):
        sql(url, f"""UPDATE db_schema SET metadata='{json.dumps(metadata)}' WHERE instance='local'""")
        for table in tables:
            sql(managed, f"""CREATE TABLE {table}(id integer PRIMARY KEY,balance integer);
                INSERT INTO {table} VALUES (1,42),(2,44)""")
    archives = []
    for i, table in enumerate(tables, 6):
        statement = f'UPDATE public.{table} SET balance=29 WHERE id=1;' if i != 8 else 'DELETE FROM public.removed WHERE id=1;'
        if i==7:
            statement='UPDATE public.saved SET balance=29 WHERE NOT (id=2 OR NOT balance BETWEEN 40 AND 43);'
        if i==9:
            statement='UPDATE public.nullified SET balance=NULLIF(balance,42) WHERE id=1;'
        parent = f'projects/alpha/plans/{i}/rollout/stages/prod'
        task = parent+f'/tasks/{i}'
        headers = {'Authorization':'Bearer '+jwt(OWNER)}
        for url, port, (_, managed) in zip(urls, ports, targets):
            if i == 7:
                sql(managed, """CREATE ROLE archive_owner; ALTER DATABASE alpha OWNER TO archive_owner;
                    CREATE SCHEMA bbdataarchive AUTHORIZATION archive_owner;
                    GRANT SELECT, UPDATE, DELETE ON saved, removed, nullified TO archive_owner""")
                sql(url, """UPDATE project SET setting='{"postgresDatabaseTenantMode":true}' WHERE resource_id='alpha'""")
            sql(url, prepare(i, statement))
            reply = call(port, dict(parent=parent,tasks=[task]), '', METHOD, headers)
            assert reply['status'] == 200, reply
        sides = []
        for url, port, (_, managed) in zip(urls, ports, targets):
            wait_for(url, f"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={i}", '1')
            data = state(url, managed)
            run = data['runs'][-1]
            assert run[0] == 100+i, run
            logs = [e for uid,e in data['logs'] if uid == run[0]]
            assert [e['type'] for e in logs[:2]] == ['PRIOR_BACKUP_START','PRIOR_BACKUP_END'], logs
            observed = dict(run=run, logs=logs, history=data['history'], delivery=data['delivery'])
            assert len(data['history']) == 4+max(0,i-6), data['history']
            select = f"SELECT json_agg(json_build_array(id,balance) ORDER BY id) FROM {table}"
            rows = json.loads(sql(managed,select))
            if i == 6:
                assert run[1]=='FAILED' and '3F000' in run[2]['detail'] and rows==[[1,42],[2,44]], run
                assert logs[1]['priorBackupEnd']['error'] == run[2]['detail']
                match = re.search(r'_([0-9]{14})_absent_public',run[2]['detail'])
                assert match, run
                archive = match[0]
            else:
                assert run[1:3]==['DONE',{'hasPriorBackup':True}],run
                assert rows == {7:[[1,29],[2,44]],8:[[2,44]],9:[[1,None],[2,44]]}[i]
                item, = logs[1]['priorBackupEnd']['priorBackupDetail']['items']
                archive = item['targetTable']['table']
                assert re.fullmatch(f'_[0-9]{{14}}_{table}_public',archive)
                assert item['startPosition']=={'line':1} and item['endPosition']=={'line':1,'column':len(statement)},item
                assert sql(managed, f'SELECT * FROM bbdataarchive."{archive}"')=='1|42'
                observed['owner']=sql(managed,f"SELECT tableowner FROM pg_tables WHERE schemaname='bbdataarchive' AND tablename='{archive}'")
                assert observed['owner']=='archive_owner',observed
                comment = sql(managed,f"SELECT obj_description('bbdataarchive.{archive}'::regclass)")
                assert comment == f'task {i}, source table (public, {table})',comment
                reply = call(port,dict(name=task+f'/taskRuns/{run[0]}'),'',preview,headers)
                assert reply['status']==200 and archive in reply['body']['statement'],reply
                assert json.loads(sql(managed,select)) == rows
                observed.update(preview=reply, rows=rows, comment=comment)
                sql(managed,reply['body']['statement'])
                assert json.loads(sql(managed,select))==[[1,42],[2,44]]
            stamp = datetime.strptime(archive[1:15],'%Y%m%d%H%M%S')
            assert abs((datetime.now()-stamp).total_seconds()) < 90,stamp
            sides.append(json.loads(json.dumps(observed).replace(archive, f'_TIME_{table}_public')))
        assert sides[0]==sides[1],sides
        archives.append(sides[0])
    audits = [snapshot(url)['audit'] for url in urls]
    assert audits[0]==audits[1] and len(audits[0])==8
    return archives


def main():
    parser = argparse.ArgumentParser()
    for key in ('source', 'go-binary', 'binary'):
        parser.add_argument('--'+key, required=True, type=Path)
    args = parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'], cwd=args.source, text=True).strip() == PIN
    subprocess.run(['git','diff','--exit-code',PIN], cwd=args.source, check=True)
    with tempfile.TemporaryDirectory(prefix='bb-backup-') as tmp, ExitStack() as stack:
        root = Path(tmp)
        targets = []
        for key in ('a','b'):
            (root/key).mkdir()
            port = stack.enter_context(target(root/key))
            targets.append((port, f'postgresql://preview@/alpha?host={root}/{key}&port={port}'))
        urls, go, rust = stack.enter_context(servers(root, args.go_binary.resolve(), args.binary.resolve(), prefix='backup'))
        result = exercise(urls, [go,rust], targets)
    summary = dict(source=PIN, cases=9, rust_guards=1, web_calls=0, status='passed', services_cleaned=True)
    Path('benchmarks/results/task-pg-backup-cases.json').write_text(json.dumps(dict(summary=summary, **result), indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
