#!/usr/bin/env python3
"""Compare rollout reads, stage order, release state, retry clocks and paging."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_rollout_read import NAME as ROLLOUT, seed_rollouts
from urllib.parse import urlencode

PARENT=ROLLOUT+'/stages/-/tasks/-'
TASK=ROLLOUT+'/stages/prod/tasks/1'
NAME=TASK+'/taskRuns/2'


def verify(urls,ports):
    seed_rollouts(urls)
    for url in urls:
        sql(url,"""INSERT INTO task_run(project,id,task_id,attempt,status,created_at,updated_at)
        SELECT 'alpha',i,7,i-9,'FAILED','2025-01-01','2025-01-02' FROM generate_series(9,14) i;
        UPDATE task_run SET creator='a@example.com',started_at='2025-01-02T00:05:00.123456Z',
        result='{"detail":"done","has_prior_backup":true}',
        payload='{"schedulerInfo":{"reportTime":"2025-01-02T00:04:00Z","waitingCause":{"parallelTasksLimit":true}}}'
        WHERE project='alpha' AND id=2""")
    records=[]

    def check(label,*,subject=OWNER,name=NAME,parent=None,rest=False,log=False,**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        method='ListTaskRuns' if parent else 'GetTaskRun'
        req=dict(parent=parent,**fields) if parent else dict(name=name)
        path='/v1/'+(parent+'/taskRuns?'+urlencode(fields) if parent else name)
        if log:
            method='GetTaskRunLog'
            req=dict(parent=name)
            path='/v1/'+name+'/log'
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            if rest:
                reply=rest_call(port,'GET',path,None,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.RolloutService/'+method,headers)
            assert sql(url,'SELECT count(*) FROM audit_log')=='0'
            answers.append(reply)
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,reply=answers[0]))
        return answers[0]

    result=check('get')['body']
    assert result['name']==NAME and result['detail']=='done' and result['hasPriorBackup']
    assert result['schedulerInfo']['waitingCause']['parallelTasksLimit']
    check('REST get',rest=True)
    assert check('canonical',name=NAME.replace('prod/tasks/1','test/tasks/99'))['body']==result
    check('missing',name=TASK+'/taskRuns/99')
    check('other plan',name=NAME.replace('/5/','/6/'))
    check('no plan',name=NAME.replace('/5/','/77/'))
    check('bad suffix',name=TASK)
    check('bad name',name='projects/alpha/plans/5')
    check('bad plan',name=NAME.replace('/5/','/abc/'))
    check('bad task',name=NAME.replace('/1/','/-/'))
    check('bad run',name=TASK+'/taskRuns/x')
    check('removed stage',name=ROLLOUT+'/stages/gone/tasks/5/taskRuns/8')
    check('member',subject=USER)
    check('anonymous',subject=None)
    check('denied',name=NAME.replace('alpha','hidden'),subject=USER)
    other=check('same IDs',name=NAME.replace('alpha','hidden'))['body']
    assert other['detail']=='another project'
    check('outside',name=NAME.replace('alpha','outside'))
    rows=check('list',parent=PARENT)['body']['taskRuns']
    assert len(rows)==14 and rows[1]==result
    first=check('first',parent=PARENT,pageSize=7)['body']
    second=check('second',parent=PARENT,rest=True,pageSize=7,pageToken=first['nextPageToken'])['body']
    assert first['taskRuns']+second['taskRuns']==rows and 'nextPageToken' not in second
    assert check('one task',parent=TASK)['body']['taskRuns']==rows[:2]
    assert check('any stage',parent=PARENT[:-1]+'1')['body']['taskRuns']==rows[:2]
    assert len(check('one stage',parent=ROLLOUT+'/stages/test/tasks/-')['body']['taskRuns'])==4
    check('mismatched stage',parent=TASK.replace('prod','test'))
    check('negative',parent=PARENT,pageSize=-1)
    check('max',parent=PARENT,pageSize=2000)
    check('token',parent=PARENT,pageToken='!')
    check('bad parent',parent=ROLLOUT)
    check('bad task ID',parent=PARENT[:-1]+'x')
    check('no rollout',parent=PARENT.replace('/5/','/1/'))
    check('missing plan',parent=PARENT.replace('/5/','/77/'))
    check('archived',parent=PARENT.replace('alpha','archived'))
    check('outside list',parent=PARENT.replace('alpha','outside'))
    check('member list',parent=PARENT,subject=USER)
    check('denied list',parent=PARENT.replace('alpha','hidden'),subject=USER)
    check('anonymous list',parent=PARENT,subject=None)
    events=[
        ('COMMAND_RESPONSE','commandResponse',dict(error='orphan')),
        ('SCHEMA_DUMP_START','schemaDumpStart',{}),
        ('COMMAND_EXECUTE','commandExecute',dict(statement='SELECT 1',range=dict(start=1,end=9))),
        ('DATABASE_SYNC_START','databaseSyncStart',{}),
        ('COMMAND_EXECUTE','commandExecute',dict(statement='SELECT 2')),
        ('COMMAND_RESPONSE','commandResponse',dict(error='inner')),
        ('SCHEMA_DUMP_END','schemaDumpEnd',dict(error='dump')),
        ('COMMAND_RESPONSE','commandResponse',dict(affectedRows='9007199254740993',allAffectedRows=['1','2'])),
        ('DATABASE_SYNC_END','databaseSyncEnd',{}),
        ('TRANSACTION_CONTROL','transactionControl',dict(type='ROLLBACK',error='aborted')),
        ('PRIOR_BACKUP_START','priorBackupStart',{}),
        ('PRIOR_BACKUP_END','priorBackupEnd',dict(priorBackupDetail=dict(items=[dict(
            sourceTable=dict(database='demo',schema='public',table='t'),
            targetTable=dict(database='demo',schema='public',table='backup'))]))),
        ('COMPUTE_DIFF_START','computeDiffStart',{}),
        ('GHOST_MIGRATION_START','ghostMigrationStart',{}),
        ('COMPUTE_DIFF_END','computeDiffEnd',dict(error='diff')),
        ('GHOST_MIGRATION_END','ghostMigrationEnd',dict(error='ghost')),
        ('RETRY_INFO','retryInfo',dict(retry_count=2,maximum_retries=3,error='retry')),
        ('RELEASE_FILE_EXECUTE','releaseFileExecute',dict(version='1',filePath='one.sql')),
        ('SCHEMA_DUMP_START','schemaDumpStart',{}),
    ]
    values=[]
    for i,(kind,key,data) in enumerate(events):
        event=json.dumps({'type':kind,key:data,'replicaId':'worker-A'})
        values.append(f"('alpha',2,'2025-01-02T00:00:00.{i//9:06}Z','{event}')")
    for url in urls:
        sql(url,'INSERT INTO task_run_log(project,task_run_id,created_at,payload) VALUES '+','.join(values))
    entries=check('interleaved logs',log=True)['body']['entries']
    assert len(entries)==11
    assert entries[1]['commandExecute']['response']['affectedRows']=='9007199254740993'
    assert entries[3]['commandExecute']['response']['error']=='inner'
    assert 'endTime' not in entries[-1]['schemaDump']
    check('REST log',log=True,rest=True)
    check('no logs',log=True,name=TASK+'/taskRuns/1')
    check('log parent preserved',log=True,name=NAME.replace('prod/tasks/1','test/tasks/8'))
    check('missing log run',log=True,name=TASK+'/taskRuns/100')
    check('wrong log plan',log=True,name=NAME.replace('/5/','/6/'))
    check('missing log plan',log=True,name=NAME.replace('/5/','/77/'))
    check('bad log run',log=True,name=TASK+'/taskRuns/x')
    check('log member',log=True,subject=USER)
    check('log denied',log=True,name=NAME.replace('alpha','hidden'),subject=USER)
    other=check('log same IDs',log=True,name=NAME.replace('alpha','hidden'))['body']
    assert len(other['entries'])==1 and other['entries'][0]['retryInfo']['error']=='other'
    check('log outside',log=True,name=NAME.replace('alpha','outside'))
    check('log anonymous',log=True,subject=None)
    return records

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go',default='go')
    parser.add_argument('--go-binary',type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/bytebase-rust'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-task-run-read-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='task-run-read') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/task-run-read.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/task-run-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
