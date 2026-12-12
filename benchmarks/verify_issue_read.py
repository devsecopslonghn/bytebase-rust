#!/usr/bin/env python3
"""Compare issue resources, approval decisions and project scope."""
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
    template=dict(flow=dict(roles=['roles/a','roles/b']),title='Approve',description='two steps')
    approval=dict(approvalFindingDone=True,approvalTemplate=template,approvalInputVersion='42')
    approved=dict(status='APPROVED',principal='users/a@example.com')
    docs=[
        ('DATABASE_CHANGE',dict(labels=['first','second'],draft=True,riskLevel='HIGH')),
        ('ROLE_GRANT',dict(roleGrant=dict(role='roles/a',user='users/a@example.com',condition=dict(expression='true'),expiration='3600s'),approval=dict(approvalFindingDone=True))),
        ('ACCESS_GRANT',dict(accessGrantId='grant1',approval=approval)),
    ]
    for statuses in [['APPROVED'],['APPROVED','PENDING'],['APPROVED','APPROVED'],['REJECTED'],['APPROVED','REJECTED']]:
        people=[dict(approved,status=status,principal=f'users/user{i}@example.com') for i,status in enumerate(statuses)]
        docs.append(('DATABASE_CHANGE',dict(approval=dict(approval,approvers=people))))
    for url in urls:
        sql(url,"""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','hidden','Hidden');
        INSERT INTO plan(project,id,creator,name,description) VALUES ('alpha',2,'a@example.com','test','');""")
        for i,(kind,payload) in enumerate(docs,1):
            status=['OPEN','DONE','CANCELED'][i%3]
            sql(url,f"""INSERT INTO issue(project,id,creator,name,status,type,plan_id,description,payload,created_at,updated_at)
            VALUES ('alpha',{i},'a@example.com','Issue {i}','{status}','{kind}',{'2' if i==1 else 'NULL'},'世界','{json.dumps(payload)}','2025-01-01T00:00:00.123456Z','2025-02-01T00:00:00Z')""")
    records=[]

    def check(label,i=1,*,name=None,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        name=name or f'projects/alpha/issues/{i}'
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            reply=rest_call(port,'GET','/v1/'+name,None,headers) if rest else call(port,dict(name=name),'','/bytebase.v1.IssueService/GetIssue',headers)
            assert sql(url,'SELECT count(*) FROM audit_log')=='0'
            answers.append(reply)
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,reply=answers[0]))
        return answers[0]

    for i,status in enumerate(['CHECKING','SKIPPED','PENDING','PENDING','PENDING','APPROVED','REJECTED','REJECTED'],1):
        assert check(f'{status} {i}',i)['body']['approvalStatus']==status
    check('REST',1,rest=True)
    check('REST approved',6,rest=True)
    check('member',subject=USER)
    check('anonymous',subject=None)
    check('foreign',name='projects/outside/issues/1')
    check('hidden',name='projects/hidden/issues/1',subject=USER)
    check('missing',99)
    check('bad id','oops')
    check('negative',-1)
    check('bad name',name='projects/alpha/issues')
    check('canonical','001')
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
    with tempfile.TemporaryDirectory(prefix='bb-issue-read-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='issue-read') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/issue-read.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/issue-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
