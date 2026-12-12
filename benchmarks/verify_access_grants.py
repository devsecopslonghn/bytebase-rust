#!/usr/bin/env python3
"""Compare access grant reads, issue status filters and caller scope."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_workspace_rotate import licensed_pair
from verify_roles import rest_call
from verify_org_read import OWNER,USER


def seed(urls):
    from verify_org_read import seed as base
    base(urls)
    for url in urls:
        sql(url,"""INSERT INTO issue(id,creator,project,name,type,status,payload) VALUES
        (9,'a@example.com','alpha','closed','ACCESS_GRANT','CANCELED','{}'),
        (10,'a@example.com','alpha','rejected','ACCESS_GRANT','CANCELED','{"approval":{"approvalFindingDone":true,"approvalTemplate":{},"approvers":[{"status":"REJECTED"}]}}');
        INSERT INTO access_grant(id,project,creator,status,expire_time,payload) VALUES
        ('a','alpha','a@example.com','PENDING',NULL,'{"requestedDuration":"1800s","query":"SELECT  1","targets":["instances/db/databases/test"],"schema":"public","container":"demo","unmask":true,"export":true,"reason":"review"}'),
        ('b','alpha','b@example.com','ACTIVE','2099-01-01 00:00:00+00',jsonb_build_object('query','SELECT 100%', 'queryHash',repeat('ab',32),'requestedDuration','100s')),
        ('c','alpha','a@example.com','ACTIVE','2020-01-01 00:00:00+00','{}'),
        ('d','alpha','a@example.com','REVOKED',NULL,'{}'),
        ('e','alpha','a@example.com','PENDING',NULL,'{"issueId":"9"}'),
        ('f','alpha','b@example.com','PENDING',NULL,'{"issueId":"10"}'),
        ('other','outside','a@example.com','PENDING',NULL,'{}');
        UPDATE access_grant SET created_at='2024-01-01 00:00:00+00',updated_at='2024-01-02 00:00:00+00'""")

def state(url):
    return sql(url,'SELECT json_agg(g ORDER BY id) FROM access_grant g')

def verify(urls,ports):
    seed(urls)
    records=[]
    def check(label,status=200,*,key=None,parent='projects/alpha',mine=False,subject=OWNER,rest=False,**opts):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        method='GetAccessGrant' if key else 'SearchMyAccessGrants' if mine else 'ListAccessGrants'
        name=parent+'/accessGrants'+('/'+key if key else ':searchMy' if mine else '')
        req=dict(name=name) if key else dict(parent=parent,**opts)
        answers=[]
        for url,port in zip(urls,ports):
            before=state(url)
            if rest:
                from urllib.parse import urlencode
                reply=rest_call(port,'POST' if mine else 'GET','/v1/'+name+('' if mine else '?'+urlencode(opts)),opts if mine else None,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.AccessGrantService/'+method,headers)
            assert state(url)==before,label
            answers.append(reply)
        a,b=answers
        assert a==b and a['status']==status,(label,a,b)
        records.append(dict(name=label,status=status,body=a['body']))
        return a['body']
    check('anonymous',401,subject='')
    check('anonymous search',401,subject='',mine=True)
    check('list')
    check('pending',key='a',rest=True)
    check('active',key='b')
    check('not found',404,key='missing')
    check('foreign project',404,key='other',parent='projects/outside')
    check('foreign search',404,mine=True,parent='projects/outside')
    check('missing project search',404,mine=True,parent='projects/missing')
    check('no role list',403,subject=USER,parent='projects/archived')
    check('no role search',subject=USER,mine=True,parent='projects/archived')
    check('member',subject=USER)
    check('member search',mine=True,subject=USER,rest=True,orderBy='expire_time desc')
    check('my grants',mine=True)
    check('other creator',mine=True,filter='creator == "users/b@example.com"')
    token=check('first',pageSize=2)['nextPageToken']
    check('second',rest=True,pageSize=2,pageToken=token)
    check('invalid token',400,pageToken='???')
    check('order',orderBy='creator desc, create_time asc',rest=True)
    check('invalid order',400,orderBy='test')
    for s in ('ACTIVE','EXPIRED','REVOKED','PENDING','CANCELED','REJECTED'):
        check(s,filter=f'status == "{s}"')
    for f in ['status in ["ACTIVE","EXPIRED"]','query.contains("select 1")','query.contains("%")',
              'query == " SELECT  1 "','query == "SELECT 1"','query_hash == "'+'ab'*32+'"',
              'target == "instances/db/databases/test"','issue == "projects/alpha/issues/9"',
              'schema == "public" && container == "demo"','unmask == true || export == true',
              'name == "projects/alpha/accessGrants/f"','creator == "users/a@example.com"',
              'expire_time > "2022-01-01T00:00:00Z"','create_time <= "2025-01-01T00:00:00Z"']:
        check(f,filter=f)
    for f in ['status == "INVALID"','creator == "bad"','query_hash == "123"','name == "bad"',
              'issue == "bad"','unsupported == "x"','status != "PENDING"','status in []',
              'schema.contains("public")','unmask == "true"']:
        check(f,400,filter=f)
    return records

def actions(urls,ports,plan='FREE',license=None):
    if license:
        seed(urls)
    for url in urls:
        if license:
            sql(url,f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
        sql(url,"""CREATE FUNCTION fixture_grant_time() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN NEW.updated_at='2024-02-01 00:00:00+00'; RETURN NEW; END $$;
            CREATE TRIGGER fixture BEFORE UPDATE ON access_grant FOR EACH ROW EXECUTE FUNCTION fixture_grant_time()""")
    records=[]
    def change(label,key,activate,status=200,*,rest=False,subject=OWNER):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        name='projects/alpha/accessGrants/'+key
        op='ActivateAccessGrant' if activate else 'RevokeAccessGrant'
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                reply=rest_call(port,'POST','/v1/'+name+(':activate' if activate else ':revoke'),{},headers)
            else:
                reply=call(port,dict(name=name),'','/bytebase.v1.AccessGrantService/'+op,headers)
            after=state(url)
            if status!=200: assert after==before,label
            answers.append((reply,snapshot(url)['audit'],after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert one==two,(label,one,two)
        records.append(dict(plan=plan,name=label,status=status,body=a['body'],audit=left))
    change('anonymous','a',True,401,subject='')
    if plan!='ENTERPRISE':
        change('activate gate','a',True,403)
        change('revoke gate','b',False,403)
    else:
        change('pending revoke','a',False,400)
        change('activate ttl','a',True)
        change('already active','a',True)
        change('revoke','a',False,rest=True)
        change('already revoked','a',False,400)
        change('reactivate','a',True,rest=True)
        change('expired revoke','c',False)
        change('missing revoke','missing',False,404)
        change('missing activate','missing',True,500)
        change('cross scope','other',False,404)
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
    with tempfile.TemporaryDirectory(prefix='bb-access-grants-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='access-grants') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/access-grants.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert state(urls[0])==state(urls[1])

            records.extend(actions(urls,[port,rust]))
        licensed=root/'licensed'
        licensed.mkdir()
        paid_go,paid_rust,key,plans=licensed_pair(source,licensed,plans=True)
        for plan in ('TEAM','ENTERPRISE'):
            data=root/plan
            data.mkdir()
            with servers(data,paid_go,paid_rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='access-grants-'+plan) as (urls,p,q):
                records.extend(actions(urls,[p,q],plan,plans[plan]))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/access-grants-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
