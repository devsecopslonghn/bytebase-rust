#!/usr/bin/env python3
"""Grouped prior backup, conflicting writes and cancellation under a table lock."""
import argparse
from contextlib import ExitStack
from datetime import datetime
import json
from pathlib import Path
import re
import subprocess
import tempfile

from verify_login import PIN, call, jwt, pg_tool, servers, sql
from verify_org_read import OWNER, seed as seed_org
from verify_pg_preview import target
from verify_project_create import snapshot
from verify_task_pg import seed, state, wait_for
from verify_task_pg_backup import prepare
from verify_task_run_batch import METHOD
from verify_task_run_cancel import METHOD as CANCEL
from verify_task_rollback import METHOD as PREVIEW

HEADERS = {'Authorization': 'Bearer '+jwt(OWNER)}


def submit(urls, ports, i, statement):
    stage=f'projects/alpha/plans/{i}/rollout/stages/prod'
    results=[]
    for url, port in zip(urls,ports):
        sql(url,prepare(i,statement))
        results.append(call(port,dict(parent=stage,tasks=[stage+f'/tasks/{i}']),'',METHOD,HEADERS))
    assert results[0]==results[1] and results[0]['status']==200,results
    return stage


def exercise(urls, ports, targets):
    seed_org(urls)
    tables=['accounts','items','waiting','pattern_items']
    meta=dict(schemas=[dict(name='public',tables=[
        dict(name=t,columns=[dict(name='id'),dict(name='balance'),dict(name='note')],
             indexes=[dict(name=t+'_pkey',unique=True,primary=True,expressions=['id'])])
        for t in tables])])
    for url,(number,managed) in zip(urls,targets):
        seed(url,number)
        sql(url,f"""INSERT INTO db_schema(instance,db_name,metadata) VALUES ('local','alpha','{json.dumps(meta)}')""")
        sql(managed, 'CREATE SCHEMA bbdataarchive')
        for table in tables:
            sql(managed,f"""CREATE TABLE {table}(id integer PRIMARY KEY,balance integer,note text);
                INSERT INTO {table} VALUES (1,42,'a'),(2,44,'b')""")
    first="UPDATE public.accounts SET note='táo;梨' WHERE (id=1 OR id=2) AND balance BETWEEN 40 AND 43;"
    second="delete FROM public.\"items\" WHERE id NOT BETWEEN 0 AND 1 OR note IS NOT DISTINCT FROM 'trống; OR';"
    last="UPDATE \"public\".accounts\nSET \"balance\"=balance - 12 WHERE id IN (1,2) AND note IS DISTINCT FROM NULL;"
    stage=submit(urls,ports,1,first+'\r\n  '+second+'\n'+last)
    previews=[]
    stamps=[]
    for url,port,(_,managed) in zip(urls,ports,targets):
        wait_for(url,"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=1",'1')
        data=state(url,managed)
        assert data['runs']==[[101,'DONE',{'hasPriorBackup':True},True]],data
        items=data['logs'][1][1]['priorBackupEnd']['priorBackupDetail']['items']
        assert [i['sourceTable']['table'] for i in items]==['accounts','items']
        assert items[0]['startPosition']=={'line':1} and items[0]['endPosition']=={'line':4,'column':len(last.splitlines()[-1])}
        assert items[1]['startPosition']=={'line':2,'column':2} and items[1]['endPosition']=={'line':2,'column':2+len(second)}
        stamp=items[0]['targetTable']['table'][1:15]
        assert abs((datetime.now()-datetime.strptime(stamp,'%Y%m%d%H%M%S')).total_seconds())<90
        stamps.append(stamp)
        for table, item, expected in zip(tables,items,["1|42|a\n2|44|b","2|44|b"]):
            archive=item['targetTable']['table']
            assert archive==f'_{stamp}_{table}_public'
            assert sql(managed,f'SELECT * FROM bbdataarchive."{archive}" ORDER BY id')==expected
        assert sql(managed,'SELECT * FROM accounts ORDER BY id')=="1|30|táo;梨\n2|32|b"
        assert sql(managed,'SELECT * FROM items')=='1|42|a'
        reply=call(port,dict(name=stage+'/tasks/1/taskRuns/101'),'',PREVIEW,HEADERS)
        assert reply['status']==200,reply
        statement=reply['body']['statement']
        previews.append(statement.replace(stamp,'TIMESTAMP'))
        sql(managed,statement)
        for table in tables:
            assert sql(managed,f'SELECT * FROM {table} ORDER BY id')=="1|42|a\n2|44|b"
    assert previews[0]==previews[1],previews
    submit(urls,ports,2,first+' DELETE FROM public.accounts WHERE id=2;')
    for url in urls:
        wait_for(url,"SELECT status FROM task_run WHERE id=102",'FAILED')
        wait_for(url,"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=2",'1')
        assert 'same table "public.accounts"' in sql(url,"SELECT result->>'detail' FROM task_run WHERE id=102")
    with ExitStack() as stack:
        locks=[]
        for _,managed in targets:
            lock=stack.enter_context(subprocess.Popen(
                [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',managed],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            lock.stdin.write('BEGIN; LOCK TABLE waiting IN ACCESS EXCLUSIVE MODE; SELECT 1;\n')
            lock.stdin.flush()
            assert lock.stdout.readline().strip()=='1'
            locks.append(lock)
        stage=submit(urls,ports,3,"DELETE FROM public.waiting WHERE id=1;")
        for _,managed in targets:
            wait_for(managed,"SELECT count(*) FROM pg_stat_activity WHERE query LIKE 'CREATE TABLE %bbdataarchive%' AND wait_event_type='Lock'",'1')
        replies=[call(port,dict(parent=stage+'/tasks/-',taskRuns=[stage+'/tasks/3/taskRuns/103']),'',CANCEL,HEADERS) for port in ports]
        assert replies[0]==replies[1] and replies[0]['status']==200,replies
        for url in urls:
            wait_for(url,"SELECT count(*) FROM task_run WHERE id=103 AND status='CANCELED'",'1')
        for lock in locks:
            lock.communicate('ROLLBACK;\n',timeout=5)
    results=[]
    for url,stamp,(_,managed) in zip(urls,stamps,targets):
        data=state(url,managed)
        data['audit']=snapshot(url)['audit']
        assert len(data['audit'])==4 and len(data['history'])==2,data
        assert sql(managed,"SELECT count(*) FROM pg_class WHERE relnamespace='bbdataarchive'::regnamespace AND relkind='r'")=='2'
        for table in tables:
            assert sql(managed,f'SELECT * FROM {table} ORDER BY id')=="1|42|a\n2|44|b"
        error=data['logs'][-1][1]['priorBackupEnd']['error']
        match=re.search(r'_([0-9]{14})_waiting_public',error)
        assert match and error.endswith(': context canceled'),error
        assert abs((datetime.now()-datetime.strptime(match[1],'%Y%m%d%H%M%S')).total_seconds())<90
        text=json.dumps(data).replace(match[0],'_CANCEL_waiting_public')
        results.append(json.loads(text.replace(stamp,'TIMESTAMP')))
    assert results[0]==results[1],[(r['runs'][-1],r['logs'][-2:]) for r in results]
    assert results[0]['runs'][-1][1]=='CANCELED'
    # Each backup is committed separately. A failed second copy leaves
    # the first archive intact, but no original DML or changelog.
    submit(urls,ports,4,"DELETE FROM public.waiting WHERE id=1; DELETE FROM public.missing WHERE id=2;")
    failures=[]
    for url,(_,managed) in zip(urls,targets):
        wait_for(url,"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=4",'1')
        data=state(url,managed)
        run=data['runs'][-1]
        assert run[:2]==[104,'FAILED'] and len(data['history'])==2,run
        error=run[2]['detail']
        match=re.search(r'_([0-9]{14})_missing_public',error)
        assert match and '42P01' in error and data['logs'][-1][1]['priorBackupEnd']['error']==error,error
        archive=f'_{match[1]}_waiting_public'
        assert sql(managed,f'SELECT * FROM bbdataarchive."{archive}"')=='1|42|a'
        assert sql(managed,'SELECT * FROM waiting ORDER BY id')=="1|42|a\n2|44|b"
        failures.append(error.replace(match[0],'_TIME_missing_public'))
    assert failures[0]==failures[1],failures
    for _,managed in targets:
        sql(managed,"UPDATE pattern_items SET note=CASE id WHEN 1 THEN 'A_1' ELSE 'ax1' END")
    change="UPDATE public.pattern_items SET note=note || '; O''Brien' WHERE note ILIKE 'a!_%' ESCAPE '!' AND note NOT LIKE 'skip%';"
    stage=submit(urls,ports,5,change)
    restores=[]
    for url,port,(_,managed) in zip(urls,ports,targets):
        wait_for(url,"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=5",'1')
        data=state(url,managed)
        assert data['runs'][-1]==[105,'DONE',{'hasPriorBackup':True},True],data
        item,=[entry['priorBackupEnd']['priorBackupDetail']['items'][0]
               for run,entry in data['logs'] if run==105 and 'priorBackupEnd' in entry]
        archive=item['targetTable']['table']
        assert re.fullmatch(r'_[0-9]{14}_pattern_items_public',archive)
        assert sql(managed,f'SELECT * FROM bbdataarchive."{archive}"')=="1|42|A_1"
        assert sql(managed,'SELECT * FROM pattern_items ORDER BY id')=="1|42|A_1; O'Brien\n2|44|ax1"
        reply=call(port,dict(name=stage+'/tasks/5/taskRuns/105'),'',PREVIEW,HEADERS)
        assert reply['status']==200,reply
        rollback=reply['body']['statement']
        assert 'EXCLUDED."note"' in rollback and 'EXCLUDED."balance"' not in rollback
        restores.append(rollback.replace(archive,'_TIME_pattern_items_public'))
        sql(managed,'UPDATE pattern_items SET balance=99 WHERE id=1')
        sql(managed,rollback)
        assert sql(managed,'SELECT * FROM pattern_items ORDER BY id')=="1|99|A_1\n2|44|ax1"
    assert restores[0]==restores[1],restores
    return dict(pattern_rollback=restores[0],state=results[0],preview=previews[0],partial_failure=failures[0])


def main():
    parser = argparse.ArgumentParser()
    for key in ('source', 'go-binary', 'binary'):
        parser.add_argument('--'+key, required=True, type=Path)
    args = parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'], cwd=args.source, text=True).strip() == PIN
    subprocess.run(['git','diff','--exit-code',PIN], cwd=args.source, check=True)
    with tempfile.TemporaryDirectory(prefix='bb-batch-') as tmp, ExitStack() as stack:
        root = Path(tmp)
        targets = []
        for key in ('a','b'):
            (root/key).mkdir()
            port = stack.enter_context(target(root/key))
            targets.append((port, f'postgresql://preview@/alpha?host={root}/{key}&port={port}'))
        urls, go, rust = stack.enter_context(servers(root, args.go_binary.resolve(), args.binary.resolve(), prefix='archive-batch'))
        result = exercise(urls, [go,rust], targets)
    summary = dict(source=PIN, cases=5, web_calls=0, status='passed', services_cleaned=True)
    Path('benchmarks/results/task-archive-batch-cases.json').write_text(json.dumps(dict(summary=summary, **result), indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
