#!/usr/bin/env python3
"""Compare review status projection and approval input versions."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_org_read import seed


def verify(urls,ports):
    seed(urls)
    for url in urls:
        sql(url,"""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','hidden','Hidden');
        INSERT INTO plan(id,project,creator,name,description,config) VALUES
        (1,'alpha','a@example.com','plan','','{"approvalInputVersion":"42"}'),
        (2,'alpha','a@example.com','plan','','{"approvalInputVersion":"9007199254740993"}');
        INSERT INTO issue(project,id,creator,name,status,type,plan_id)
        SELECT 'alpha',n,'a@example.com','Sample','OPEN','DATABASE_CHANGE',CASE WHEN n<=2 THEN n END
        FROM generate_series(1,6) n;
        INSERT INTO review_run(project,issue_id,status,created_at,updated_at,payload)
        SELECT 'alpha',id,status,'2025-04-02T00:00:00.123456Z','2025-04-03T00:00:00Z',payload::jsonb
        FROM (VALUES
        (1,'DONE','{"approvalInputVersion":"42","error":"fixture-private"}'),
        (2,'FAILED','{"approvalInputVersion":"9007199254740992","code":"FAILED_PRECONDITION","error":"unsynced"}'),
        (3,'FAILED','{"error":"unknown cause"}'),
        (4,'RUNNING','{"approvalInputVersion":"12","error":"fixture-private"}'),
        (5,'AVAILABLE','{}')
        ) t(id,status,payload)""")
    records=[]

    def check(label,uid=1,*,subject=OWNER,name=None,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        path='/bytebase.v1.IssueService/GetReviewRun'
        name=name or f'projects/alpha/issues/{uid}/reviewRun'
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            reply=rest_call(port,'GET','/v1/'+name,None,headers) if rest else call(port,dict(name=name),'',path,headers)
            assert 'fixture-private' not in json.dumps(reply)
            assert sql(url,'SELECT count(*) FROM audit_log')=='0'
            answers.append(reply)
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,reply=answers[0]))
        return answers[0]

    assert check('complete')['body']['state']=='SUCCEEDED'
    failed=check('outdated failure',2)['body']
    assert failed['outdated'] and failed['error']['code']==9
    assert check('no code',3)['body']['error']['code']==2
    for i in [4,5]:
        running=check('active '+str(i),i)['body']
        assert running['state']=='RUNNING' and 'endTime' not in running and not running.get('outdated')
    check('missing run',6)
    check('missing issue',99)
    check('non-numeric','abc')
    check('bad suffix',name='projects/alpha/issues/1/other')
    check('REST',2,rest=True)
    check('REST missing',6,rest=True)
    check('anonymous',subject=None)
    check('member',subject=USER)
    check('hidden',subject=USER,name='projects/hidden/issues/1/reviewRun')
    check('foreign',name='projects/outside/issues/1/reviewRun')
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
    with tempfile.TemporaryDirectory(prefix='bb-review-run-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='review-run') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/review-run.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/review-run-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
