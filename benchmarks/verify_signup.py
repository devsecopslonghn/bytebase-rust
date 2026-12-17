#!/usr/bin/env python3
"""Compare Signup state, subsequent password login and REST cookies with the pinned server."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time
from verify_login import auth_descriptor, verify_web, PIN, call, observe, rest_call, servers, sql

METHOD='/bytebase.v1.AuthService/Signup'
ORIGIN='https://example.com'


def verify(urls,go_port,rust_port,saas):
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    def compare(name,status,*,email='fresh@example.com',password='fixture-signup',title='New title',rest=False,created=False):
        mutate("DELETE FROM audit_log; DELETE FROM web_refresh_token; DELETE FROM login_attempt; UPDATE principal SET profile='{}'")
        req=dict(email=email,password=password,title=title)
        record=dict(name=name,saas=saas,rest=rest)
        values=[]
        for side,port,url in zip(['go','rust'],[go_port,rust_port],urls):
            before=sql(url,"SELECT count(*) FROM principal")
            start=time.time()
            result=rest_call(port,'signup',json.dumps(req)) if rest else call(port,req,ORIGIN,METHOD)
            end=time.time()
            assert result['status']==status,(side,name,result['body'])
            ws='ws-a'
            if created:
                ws=result['body']['user']['workspace'].split('/')[1]
                assert len(ws)==16
            raw,value=observe(url,result,req,ORIGIN,start,end,workspace=ws,audit_path=METHOD)
            assert not raw['state']['attempts']
            if rest:
                for row in value['state']['audit'] or []:
                    agent=row['payload']['requestMetadata'].pop('callerSuppliedUserAgent')
                    assert agent==('grpc-go/1.85.1' if side=='go' else 'migration-fixture')
            if status==200:
                normalized=email.strip().lower()
                assert value['claims']['sub']==normalized and len(raw['sessions'])==1
                assert result['body']['user']['title']==title and 'token' not in result['body']
                assert sql(url,f"SELECT password_hash LIKE '$2a$10$%' FROM principal WHERE email='{normalized}'")=='t'
                check=call(port,dict(email=normalized,password=password,web=True),ORIGIN)
                assert check['status']==200 and check['body']['user']['email']==normalized
                if created:
                    value=json.loads(json.dumps(value).replace(ws,'<generated>'))
            else:
                assert not raw['sessions']
                if name!='session-fault':
                    assert sql(url,"SELECT count(*) FROM principal")==before
            record[side]=raw
            values.append(value)
        left,right=values
        assert left==right,(name,{k:[left[k],right.get(k)] for k in left if left[k]!=right.get(k)})
        records.append(record)
    compare('email-limit',400,email='x'*255)
    compare('title-limit',400,title='界'*201)
    compare('byte-limit',400,password='é'*37)
    compare('combined',400,email='x'*255,password='x'*73,title='Z'*201)
    compare('empty-email',400,email='  ',password='',title='')
    compare('empty-title',400,title='',password='')
    compare('empty-password',400,password='')
    compare('invalid-email',400,email='broken')
    compare('robot',400,email='bot@service.bytebase.com')
    compare('workload',400,email='bot@workload.bytebase.com')
    if saas:
        compare('saas-existing',403,email='a@example.com',password='short')
        compare('saas-new',403)
        compare('rest-saas',403,rest=True)
        return records
    compare('exists',409,email=' A@EXAMPLE.COM ',password='short')
    compare('deleted',409,email='deleted@example.com')
    compare('short',400,password='abcdefg')
    compare('rest-limit',400,password='é'*37,rest=True)
    compare('rest-short',400,password='short',rest=True)
    compare('normalized',200,email=' FRESH@EXAMPLE.COM ')
    compare('repeated',409)
    compare('unicode-length',200,email='unicode@example.com',password='é'*4)
    compare('rest-success',200,email='rest@example.com',password='é'*36,rest=True)
    mutate("""UPDATE policy SET payload=jsonb_set(payload,'{bindings,0,members}',(payload#>'{bindings,0,members}')||'["users/invited@example.com"]') WHERE type='IAM'""")
    compare('invited',200,email='invited@example.com')
    mutate("""CREATE FUNCTION deny_signup() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic write failure'; END $$;
        CREATE TRIGGER reject_iam BEFORE UPDATE ON policy FOR EACH ROW EXECUTE FUNCTION deny_signup()""")
    compare('membership-fault',500,email='iam@example.com')
    mutate("""DROP TRIGGER reject_iam ON policy;
        CREATE TRIGGER reject_user BEFORE INSERT ON principal FOR EACH ROW EXECUTE FUNCTION deny_signup()""")
    compare('user-fault',500,email='failed@example.com')
    assert all('users/failed@example.com' in sql(u,"SELECT payload FROM policy WHERE type='IAM'") for u in urls)
    mutate('DROP TRIGGER reject_user ON principal')
    compare('retry-user',200,email='failed@example.com')
    mutate("CREATE TRIGGER reject_session BEFORE INSERT ON web_refresh_token FOR EACH ROW EXECUTE FUNCTION deny_signup()")
    compare('session-fault',500,email='session@example.com')
    mutate('DROP TRIGGER reject_session ON web_refresh_token')
    compare('retry-session',409,email='session@example.com')
    mutate("UPDATE workspace SET deleted=true WHERE resource_id='ws-a'")
    compare('bootstrap',200,email='bootstrap@example.com',created=True)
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
    records=[]
    with tempfile.TemporaryDirectory(prefix='bb-signup-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        descriptor=auth_descriptor(source,args.go,root)
        for saas in [False,True]:
            prefix='signup-'+('saas' if saas else 'self')
            data=root/prefix
            data.mkdir()
            with servers(data,go,args.binary.resolve(),prefix=prefix,saas=saas) as params:
                if not saas:verify_web(*params,"node",descriptor,"signup")
                records.extend(verify(*params,saas))
    Path('benchmarks/results/signup-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    summary=json.dumps(dict(source=PIN,cases=len(records),web_flows=4,web_calls=24,oracle='full Go app --ha',services_cleaned=True,status='passed'),indent=2)
    Path('benchmarks/results/signup-summary.json').write_text(summary+'\n')
    print(summary)


if __name__=='__main__':
    main()
