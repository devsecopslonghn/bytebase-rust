#!/usr/bin/env python3
"""Password reset state transitions against isolated full HA servers."""
import argparse
import hashlib
import hmac
import json
from datetime import datetime
from pathlib import Path
import subprocess
import tempfile
import time

from verify_login import PIN, SECRET, call, jwt, servers, snapshot, sql

METHOD='/bytebase.v1.AuthService/ResetPassword'
REST='/v1/auth:resetPassword'
EMAIL='a@example.com'
ORIGIN='https://example.com'
CODE='859271'
DIGEST=hmac.new(SECRET.encode(),CODE.encode(),hashlib.sha256).hexdigest()


def verify(urls,go_port,rust_port,saas):
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    def seed(purpose='PASSWORD_RESET',expires='2100-01-01',email=EMAIL):
        mutate(f"""DELETE FROM email_verification_code; DELETE FROM login_attempt; DELETE FROM web_refresh_token;
            UPDATE principal SET profile='{{"source":"fixture"}}';
            INSERT INTO login_attempt(identity,kind,attempts,last_attempt_at) VALUES
            ('{EMAIL}','PASSWORD',5,now()),('{EMAIL}','MFA',2,now());
            INSERT INTO web_refresh_token(token_hash,user_email,expires_at) VALUES
            ('one','{EMAIL}','2100-01-01'),('two','{EMAIL}','2100-01-01'),('other','b@example.com','2100-01-01');
            INSERT INTO email_verification_code(email,purpose,code_hash,expires_at,last_sent_at)
            VALUES ('{email}','{purpose}','{DIGEST}','{expires}','2024-01-01')""")
    def compare(name,status,email=EMAIL,code=CODE,password='new-fixture-pass',rest=False,caller=False,audit=False):
        mutate("DELETE FROM audit_log")
        req=dict(email=email,code=code,newPassword=password)
        headers={'Authorization':'Bearer '+jwt()} if caller else {}
        values=[]
        for side,port,url in zip(['go','rust'],[go_port,rust_port],urls):
            before=sql(url,"SELECT password_hash FROM principal WHERE email='a@example.com'")
            start=time.time()
            result=call(port,req,ORIGIN,REST if rest else METHOD,headers)
            end=time.time()
            assert result['status']==status,(side,name,result)
            assert not result['cookies']
            state=snapshot(url)
            rows=state['audit'] or []
            assert len(rows)==int(audit),(side,name,rows)
            for row in rows:
                payload=row['payload']
                assert payload['method']==METHOD and row['workspace']=='ws-a'
                assert 0<=float(payload.pop('latency').removesuffix('s'))<=end-start+.01
                for key in ['request','response']:
                    if key in payload:payload[key]=json.loads(payload[key])
                assert payload['request']=={'email':email}
                assert CODE not in json.dumps(payload) and password not in json.dumps(payload)
                if rest:
                    agent=payload['requestMetadata'].pop('callerSuppliedUserAgent')
                    assert agent==('grpc-go/1.85.1' if side=='go' else 'migration-fixture')
            after=sql(url,"SELECT password_hash FROM principal WHERE email='a@example.com'")
            assert (after!=before)==(status==200),(side,name)
            profile=state['users'][EMAIL]['profile']
            if 'lastLoginTime' in profile:
                assert name=='replay' and datetime.fromisoformat(profile['lastLoginTime']).timestamp()<=start+.001
                profile['lastLoginTime']='<checked>'
            if 'lastChangePasswordTime' in profile:
                if status==200:assert start-.001<=datetime.fromisoformat(profile['lastChangePasswordTime']).timestamp()<=end+.001
                profile['lastChangePasswordTime']='<checked>'
            sessions=sql(url,"SELECT string_agg(token_hash,',' ORDER BY token_hash) FROM web_refresh_token")
            if status==200:
                assert after.startswith('$2a$10$') and 'lastChangePasswordTime' in profile
                assert sessions==('one,other,two' if name=='revoke-fault' else 'other')
                assert not state['codes'] and state['attempts']==[[EMAIL,'MFA',2]]
                if not saas:
                    check=call(port,dict(email=EMAIL,password=password),ORIGIN)
                    assert check['status']==200,(side,name,check['status'])
            values.append(dict(result=result,profile=profile,sessions=sessions,audit=rows,
                               attempts=state['attempts'],codes=state['codes']))
        assert values[0]==values[1],(name,values)
        records.append(dict(name=name,saas=saas,rest=rest,matched=values[0]))
    seed()
    compare('email',400,email='')
    compare('code',400,code='')
    compare('password',400,password='')
    compare('long-email',400,email='x'*255)
    compare('long-code',400,code='x'*65)
    compare('long-password',400,password='é'*37)
    compare('invalid',401,email='bad',caller=True)
    seed('LOGIN')
    compare('wrong-purpose',401)
    seed(expires='2001-01-01')
    compare('expired',401)
    seed()
    for n in range(5):compare('wrong-'+str(n),401,code='000000',caller=True)
    compare('limited',429)
    seed(email='missing@example.com')
    compare('unknown',404,email='missing@example.com')
    seed()
    compare('policy',400,password='tiny',audit=True)
    compare('policy-spent',401)
    for rest in [False,True]:
        seed()
        compare('success',200,email=' A@Example.com ',rest=rest,caller=rest,audit=True)
        compare('replay',401,rest=rest)
    seed()
    mutate("""CREATE FUNCTION fail_reset() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic reset failure'; END $$;
        CREATE TRIGGER fail_password BEFORE UPDATE ON principal FOR EACH ROW EXECUTE FUNCTION fail_reset()""")
    compare('write-fault',500,audit=True)
    mutate('DROP TRIGGER fail_password ON principal')
    seed()
    mutate('CREATE TRIGGER fail_revoke BEFORE DELETE ON web_refresh_token FOR EACH ROW EXECUTE FUNCTION fail_reset()')
    compare('revoke-fault',200,audit=True)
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
    with tempfile.TemporaryDirectory(prefix='bb-reset-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        for saas in [False,True]:
            prefix='reset-'+('saas' if saas else 'self')
            data=root/prefix
            data.mkdir()
            with servers(data,go,args.binary.resolve(),prefix=prefix,saas=saas) as params:
                records.extend(verify(*params,saas))
    Path('benchmarks/results/reset-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    summary=json.dumps(dict(source=PIN,cases=len(records),oracle='full Go app --ha',services_cleaned=True,status='passed'),indent=2)
    Path('benchmarks/results/reset-summary.json').write_text(summary+'\n')
    print(summary)


if __name__=='__main__':
    main()
