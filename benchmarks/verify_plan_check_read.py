#!/usr/bin/env python3
"""Compare plan check run results and reports."""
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


def verify(urls,ports):
    seed_plans(urls)
    for url in urls:
        # The Go scheduler claims AVAILABLE runs every five seconds, skipping
        # archived projects. Reuse both IDs there to check project isolation.
        sql(url,"""INSERT INTO plan(project,id,creator,name,description)
        VALUES ('archived',2,'a@example.com','Archived plan','');
        INSERT INTO plan_check_run(project,id,plan_id,status,result)
        VALUES ('alpha',3,1,'CANCELED','{}'),('alpha',4,2,'RUNNING','{}'),('archived',4,2,'AVAILABLE','{}'),
        ('alpha',5,4,'DONE','{"approvalInputVersion":"22","results":[
          {"status":"WARNING","title":"Synthetic","type":"PLAN_CHECK_TYPE_STATEMENT_ADVISE",
           "code":42,"content":"Example","sheetSha256":"abc","target":"instances/local/databases/demo",
           "sqlReviewReport":{"startPosition":{"line":2,"column":1},"endPosition":{"line":2,"column":4}}},
          {"status":"SUCCESS","type":"PLAN_CHECK_TYPE_STATEMENT_SUMMARY_REPORT",
           "sqlSummaryReport":{"statementTypes":["CREATE_TABLE","DROP_TABLE"],"affectedRows":"9007199254740993"}},
          {"status":"ERROR","type":"PLAN_CHECK_TYPE_GHOST_SYNC"},{}]}');
        UPDATE plan_check_run SET created_at='2025-02-02T03:04:05.654321Z'""")
    records=[]

    def check(label,i=1,*,name=None,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        name=name or f'projects/alpha/plans/{i}/planCheckRun'
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            reply=rest_call(port,'GET','/v1/'+name,None,headers) if rest else call(port,dict(name=name),'','/bytebase.v1.PlanService/GetPlanCheckRun',headers)
            assert sql(url,'SELECT count(*) FROM audit_log')=='0'
            assert 'approvalInputVersion' not in json.dumps(reply)
            answers.append(reply)
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,reply=answers[0]))
        return answers[0]

    for i in range(1,6):
        reply=check('get '+str(i),i)
        assert reply['status']==200
        if i==2:
            assert reply['body']['status']=='RUNNING'
    queued=check('queued in archived project',name='projects/archived/plans/2/planCheckRun')
    assert queued['status']==200 and 'status' not in queued['body'],queued
    check('REST reports',4,rest=True)
    check('REST failure',3,rest=True)
    check('member',subject=USER)
    check('anonymous',subject=None)
    check('missing',99)
    check('no checks',6)
    check('leading zero','04')
    check('invalid id','text')
    check('bad name',name='projects/alpha/plans')
    check('foreign',name='projects/outside/plans/1/planCheckRun')
    check('hidden',name='projects/hidden/plans/1/planCheckRun',subject=USER)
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
    with tempfile.TemporaryDirectory(prefix='bb-plan-check-read-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-check-read') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-check-read.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-check-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
