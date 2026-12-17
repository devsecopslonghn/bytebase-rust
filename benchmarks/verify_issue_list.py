#!/usr/bin/env python3
"""Compare issue lists, IAM-scoped searches and pagination."""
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
    template=dict(flow=dict(roles=['roles/projectOwner','roles/b']),title='Approve',description='two steps')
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
        sql(url,"""INSERT INTO issue(project,id,creator,name,status,type,payload,created_at,updated_at)
        SELECT p,8,'a@example.com','Hidden','OPEN','DATABASE_CHANGE','{}','2025-01-01T00:00:00Z','2025-01-02T00:00:00Z'
        FROM unnest(ARRAY['hidden','outside','archived']) AS p;
        UPDATE issue SET payload=payload||'{"labels":["tag","dev"],"riskLevel":"LOW"}' WHERE id=2;
        UPDATE issue SET payload=payload||'{"labels":["tag"],"riskLevel":"HIGH"}' WHERE id=3;
        UPDATE issue SET ts_vector=to_tsvector('simple',name||' '||description),
        updated_at=updated_at+id*interval '1 second'""")
    from urllib.parse import urlencode
    records=[]

    def check(label,*,parent='projects/alpha',subject=OWNER,rest=False,search=False,**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        answers=[]
        path='/bytebase.v1.IssueService/'+('SearchIssues' if search else 'ListIssues')
        req=dict(parent=parent,**fields)
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            if rest:
                route='/v1/'+parent+'/issues'+(':search' if search else '?'+urlencode(fields))
                reply=rest_call(port,'POST' if search else 'GET',route,fields if search else None,headers)
            else:
                reply=call(port,req,'',path,headers)
            assert sql(url,'SELECT count(*) FROM audit_log')=='0'
            answers.append(reply)
        assert answers[0]==answers[1],(label,[str(x)[:340] for x in answers])
        records.append(dict(name=label,reply=answers[0]))
        return answers[0]

    assert len(check('list')['body']['issues'])==7
    check('REST list',rest=True,orderBy='update_time asc',pageSize=3)
    check('REST search',search=True,rest=True,parent='projects/-',pageSize=3)
    for search in [False,True]:
        for who in [OWNER,USER,None]:
            check(f'auth {search} {who}',subject=who,search=search)
        for p in ['hidden','missing','outside','archived','-']:
            check(f'{p} {search}',parent='projects/'+p,search=search,subject=USER)
        check(f'bad order {search}',orderBy='name',search=search)
        check(f'negative {search}',pageSize=-1,search=search)
        check(f'token {search}',pageToken='!',search=search)
    first=check('all first',search=True,parent='projects/-',pageSize=1)
    check('all second',search=True,parent='projects/-',pageSize=1,pageToken=first['body']['nextPageToken'])
    for q in ['Issue','Issue 2','Iss','%','(','_','Absent']:
        check('query '+q,query=q)
    for f in ['status == "DONE"','type == "ACCESS_GRANT"','type in ["ACCESS_GRANT","ROLE_GRANT"]','status in ["OPEN","CANCELED"]','risk_level in ["LOW"]','labels == "tag"','labels in ["tag","dev"]','labels == "tag" && status == "OPEN"','creator == "users/a@example.com"','creator == "users/missing@example.com"','create_time >= "2025-01-01T00:00:00Z"','create_time <= "2024-12-31T00:00:00Z"','status == "BAD"','type == "BAD"','status in []','unknown == "x"','approval_status == "BAD"','status != "OPEN"']:
        check(f,filter=f)
    for status in ['SKIPPED','PENDING','APPROVED','REJECTED','CHECKING']:
        check(status,search=True,filter=f'approval_status == "{status}"')
    found=check('project approver',filter='current_approver == "users/b@example.com"')
    assert [i['name'] for i in found['body']['issues']]==['projects/alpha/issues/3']
    check('cross-project approver',search=True,parent='projects/-',filter='current_approver == "users/b@example.com"')
    check('unknown approver',filter='current_approver == "users/missing@example.com"')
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
    with tempfile.TemporaryDirectory(prefix='bb-issue-list-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='issue-list') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/issue-list.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/issue-list-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
