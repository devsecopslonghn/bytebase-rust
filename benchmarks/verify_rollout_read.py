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
from verify_plan_read import seed_plans
from urllib.parse import urlencode

PARENT='projects/alpha'
NAME=PARENT+'/plans/5/rollout'


def seed_rollouts(urls):
    seed_plans(urls)
    for url in urls:
        sql(url,"""INSERT INTO instance(workspace,project,resource_id,metadata)
            VALUES ('ws-a','alpha','scoped','{"engine":"POSTGRES"}');
        UPDATE task SET type='DATABASE_MIGRATE',db_name='demo';
        UPDATE task SET instance='scoped',payload='{"spec_id":"s1","sheet_sha256":"abc"}' WHERE id=1;
        UPDATE task SET payload='{"specId":"s2","release":"projects/alpha/releases/test",
            "releaseState":{"pendingRanges":[{"start":1,"end":3},{"start":4,"end":7}],
            "appliedCount":2,"computeTime":"2025-01-03T02:00:00Z",
            "deletedRevisions":[{"version":"2","deleteTime":"2025-01-02T03:00:00Z","deleter":"a@example.com"}]}}' WHERE id=2;
        UPDATE task SET type='DATABASE_CREATE',db_name=NULL,payload='{"specId":"s3","sheetSha256":"def"}' WHERE id=3;
        UPDATE task SET payload='{"skipped":true,"skippedReason":"parked","skipper":"b@example.com",
            "skipTime":"2025-01-03T03:00:00Z"}' WHERE id=4;
        INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',8,5,0,'DONE');
        UPDATE task_run SET created_at='2025-01-02T00:00:00Z',updated_at='2025-01-03T00:00:00Z';
        UPDATE task_run SET updated_at='2025-01-06T00:00:00Z' WHERE id=1;
        UPDATE task_run SET run_at='2025-01-02T00:01:00Z' WHERE id=2;
        UPDATE task_run SET updated_at='2025-01-04T00:00:00.123456Z' WHERE id=8;
        UPDATE plan SET deleted=true WHERE id=6;
        INSERT INTO plan(project,id,creator,name,description,created_at,updated_at,config)
        VALUES ('hidden',5,'a@example.com','Other plan','','2025-01-01','2025-01-02','{"hasRollout":true}');
        INSERT INTO task(project,id,plan_id,instance,environment,type,db_name)
        VALUES ('hidden',1,5,'local','prod','DATABASE_MIGRATE','other');
        INSERT INTO task_run(project,id,task_id,attempt,status,created_at,updated_at,result)
        VALUES ('hidden',2,1,0,'FAILED','2025-01-01','2025-02-01','{"detail":"another project"}');
        INSERT INTO task_run_log(project,task_run_id,created_at,payload)
        VALUES ('hidden',2,'2025-02-01','{"type":"RETRY_INFO","retryInfo":{"error":"other"}}')""")


def verify(urls,ports):
    seed_rollouts(urls)
    records=[]

    def check(label,*,subject=OWNER,name=NAME,parent=None,rest=False,**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        method='ListRollouts' if parent else 'GetRollout'
        req=dict(parent=parent,**fields) if parent else dict(name=name)
        path='/v1/'+(parent+'/rollouts?'+urlencode(fields) if parent else name)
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
    assert result['updateTime']=='2025-01-04T00:00:00.123456Z',result
    assert [s['id'] for s in result['stages']]==['test','prod']
    prod=result['stages'][1]['tasks']
    assert prod[0]['target']=='projects/alpha/instances/scoped/databases/demo'
    assert prod[1]['databaseUpdate']['releaseState']['pendingCount']==5
    check('REST get',rest=True)
    check('empty',name=NAME.replace('/5/','/6/'))
    check('no rollout',name=NAME.replace('/5/','/1/'))
    check('missing',name=NAME.replace('/5/','/88/'))
    check('bad suffix',name=NAME[:-1])
    check('bad ID',name=NAME.replace('/5/','/abc/'))
    check('member',subject=USER)
    check('anonymous',subject=None)
    check('denied',name=NAME.replace('alpha','hidden'),subject=USER)
    other=check('same IDs',name=NAME.replace('alpha','hidden'))['body']
    assert other['title']=='Other plan' and other['stages'][0]['tasks'][0]['status']=='FAILED'
    check('outside',name=NAME.replace('alpha','outside'))
    rows=check('list',parent=PARENT)['body']['rollouts']
    assert len(rows)==2 and rows[1]==result
    first=check('first',parent=PARENT,pageSize=1)['body']
    second=check('second',parent=PARENT,rest=True,pageSize=1,pageToken=first['nextPageToken'])['body']
    assert first['rollouts']+second['rollouts']==rows
    check('negative',parent=PARENT,pageSize=-1)
    check('max',parent=PARENT,pageSize=2000)
    check('token',parent=PARENT,pageToken='!')
    check('REST filter',parent=PARENT,rest=True,filter='task_type in ["DATABASE_CREATE"]')
    check('wildcard',parent='projects/-')
    check('archived',parent='projects/archived')
    check('outside list',parent='projects/outside')
    check('member list',parent=PARENT,subject=USER)
    check('denied list',parent='projects/hidden',subject=USER)
    check('anonymous list',parent=PARENT,subject=None)
    for f in [
        'task_type in ["DATABASE_CREATE"]','task_type in ["DATABASE_MIGRATE","DATABASE_CREATE"]',
        'task_type in ["GENERAL"]','task_type in ["TYPE_UNSPECIFIED"]',
        'task_type in ["bad"]','task_type in [12]','task_type in []','task_type in "bad"',
        'update_time >= "2025-01-05T00:00:00Z"','update_time <= "2025-01-01T00:00:00Z"',
        'update_time >= "2025-01-06T00:00:00Z" && task_type in ["DATABASE_MIGRATE"]',
        'title in ["title"]','title == "title"','create_time >= "2025-01-01T00:00:00Z"',
        'task_type in ["GENERAL"] || task_type in ["DATABASE_CREATE"]',
    ]:
        check(f,parent=PARENT,filter=f)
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
    with tempfile.TemporaryDirectory(prefix='bb-rollout-read-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='rollout-read') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/rollout-read.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/rollout-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
