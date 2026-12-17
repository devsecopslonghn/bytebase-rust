#!/usr/bin/env python3
"""Compare effective subscriptions, VCS user reports and redacted audits."""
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
        sql(url,"""INSERT INTO subscription(workspace,updated_at) VALUES('ws-a','2024-01-02 00:00:00.123456+00')""")

def state(url):
    return sql(url,"SELECT json_agg(u ORDER BY workspace,user_id) FROM vcs_provider_user u")

def verify(urls,ports,plan='FREE',license=None):
    seed(urls)
    if license:
        for url in urls:
            sql(url,f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
    records=[]
    def check(label,status=200,*,export=False,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        method='ExportVCSProviderUsers' if export else 'GetSubscription'
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                reply=rest_call(port,'GET','/v1/subscription'+(':vcsProviderUsersExport' if export else ''),None,headers)
            else:
                reply=call(port,{},'','/bytebase.v1.SubscriptionService/'+method,headers)
            assert state(url)==before,label
            answers.append((reply,snapshot(url)['audit']))
        (a,left),(b,right)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        records.append(dict(plan=plan,name=label,status=status,body=a['body'],audit=left))
        return a['body']
    check('anonymous',401,subject='')
    check('get')
    check('member',subject=USER,rest=True)
    check('unauthenticated export',401,export=True,subject='')
    check('member export',403,export=True,subject=USER)
    check('empty',export=True)
    for url in urls:
        sql(url,"""INSERT INTO vcs_provider_user(workspace,vcs_type,user_id,last_seen_at,payload) VALUES
        ('ws-a','GITHUB','=fixture','2099-01-02 00:00:00.123+00','{"userName":"+test","displayName":"a, b"}'),
        ('ws-a','GITLAB','@id','2099-01-01 00:00:00+00','{"userName":"-item","displayName":" two"}'),
        ('ws-a','BITBUCKET',chr(9)||'demo','2099-01-03 00:00:00+00',jsonb_build_object('userName','a"b','displayName',chr(10)||'line')),
        ('ws-a','AZURE_DEVOPS','dev','2099-01-04 00:00:00+00',jsonb_build_object('userName',chr(13)||'carriage','displayName','Đội')),
        ('old','GITHUB','outside','2099-01-01 00:00:00+00','{}'),
        ('ws-a','GITHUB','expired','2020-01-01 00:00:00+00','{}')""")
    check('csv',export=True,rest=True)
    for url in urls:
        sql(url,"INSERT INTO vcs_provider_user(workspace,vcs_type,user_id) VALUES('ws-a','UNKNOWN','test')")
    check('unknown provider',500,export=True)
    for url in urls:
        sql(url,"DELETE FROM vcs_provider_user WHERE vcs_type='UNKNOWN'")
    # License writes
    def upload(label,value,status=200,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)}
        req=dict(license=value)
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            def stored():
                return sql(url,"SELECT coalesce(value->>'license','') FROM setting WHERE workspace='ws-a' AND name='SYSTEM'")
            def other_fields():
                return sql(url,"SELECT value-'license' FROM setting WHERE workspace='ws-a' AND name='SYSTEM'")
            before=stored()
            untouched=other_fields()
            reply=(rest_call(port,'PATCH','/v1/subscription/license',req,headers) if rest else
                   call(port,req,'','/bytebase.v1.SubscriptionService/UploadLicense',headers))
            audit=snapshot(url)['audit']
            assert stored()==(value if status==200 else before),label
            assert untouched==other_fields(),label
            if value: assert value not in json.dumps(audit),label
            answers.append((reply,audit))
        (a,left),(b,right)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        records.append(dict(plan=plan,name=label,status=status,body=a['body'],audit=left))
    upload('denied','fixture-invalid',403,subject=USER)
    upload('invalid','fixture-invalid',400)
    upload('clear','',rest=True)
    check('cleared')
    if license:
        upload('restore',license)
        check('restored')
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
    with tempfile.TemporaryDirectory(prefix='bb-subscription-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='subscription') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/subscription.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert state(urls[0])==state(urls[1])


        licensed=root/'licensed'
        licensed.mkdir()
        paid_go,paid_rust,key,plans=licensed_pair(source,licensed,plans=True)
        for plan in ('TEAM','ENTERPRISE'):
            data=root/plan
            data.mkdir()
            with servers(data,paid_go,paid_rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='subscription-'+plan) as (urls,p,q):
                records.extend(verify(urls,[p,q],plan,plans[plan]))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/subscription-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
