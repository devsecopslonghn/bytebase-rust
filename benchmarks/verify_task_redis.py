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


def verify(root, prefix, binaries):
    records = []
    with ExitStack() as stack:
        targets = []
        for side in ('oracle', 'candidate'):
            directory = root/side
            directory.mkdir()
            targets.append(stack.enter_context(target(directory, prefix)))

        def check(urls, i, status, expected):
            answers = []
            for url, (_, run) in zip(urls, targets):
                wait_for(url, f'SELECT status FROM task_run WHERE id={i}', status)
                answers.append(observe(url, run, i))
            assert answers[0] == answers[1], (i, answers)
            assert answers[0]['values'] == ['', *expected], answers[0]
            records.append(answers[0])

        def restart(urls):
            for url in urls:
                enqueue(url, 5, 'SET fixture restarted')
                enqueue(url, 6, 'SET fixture stale', 'RUNNING')
                sql(url, """INSERT INTO replica_heartbeat VALUES ('expired-owner',now()-interval '2 minutes');
                    UPDATE task_run SET started_at=now(),replica_id='expired-owner' WHERE id=6""")
            with ExitStack() as running:
                for j, (binary, url) in enumerate(zip(binaries, urls)):
                    running.enter_context(app(binary,url,root,go=j==0,prefix='task-redis',
                        logsuffix='-restart',go_args=['--ha'] if j==0 else []))
                check(urls, 5, 'DONE', ['restarted','separate'])
                check(urls, 6, 'FAILED', ['restarted','separate'])

        with servers(root, *binaries, prefix='task-redis', after_stop=restart) as (urls, _, _):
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
    return records


def main():
    parser = argparse.ArgumentParser()
    for arg in ('prefix','binary','go-binary','source'):
        parser.add_argument('--'+arg, required=True, type=Path)
    args = parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip() == PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=args.source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-task-redis-') as tmp:
        cases = verify(Path(tmp), args.prefix.resolve(), [args.go_binary.resolve(),args.binary.resolve()])
    summary = dict(source=PIN,cases=len(cases),status='passed',services_cleaned=True)
    Path('benchmarks/results/task-redis-cases.json').write_text(json.dumps(dict(summary=summary,cases=cases),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
