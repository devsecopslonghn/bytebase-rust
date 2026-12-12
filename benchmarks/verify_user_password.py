#!/usr/bin/env python3
"""Self-service password changes and proof consumption across paired servers."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor


def verify(urls,ports,saas):
    from verify_project_create import snapshot as audit_snapshot
    from verify_login import PASSWORD, HASH, OTP, otp, snapshot
    from concurrent.futures import ThreadPoolExecutor
    import time
    records=[]
    def mutate(stmt):
        for url in urls:sql(url,stmt)
    def reset():
        mutate(f"""UPDATE principal SET password_hash='{HASH}',profile='{{}}',mfa_config='{{}}' WHERE email='a@example.com';
            DELETE FROM login_attempt;DELETE FROM web_refresh_token;
            INSERT INTO web_refresh_token(token_hash,user_email,expires_at) VALUES ('first','a@example.com',now()+interval '1 hour'),('other','b@example.com',now()+interval '1 hour')""")
    name='users/a@example.com'
    valid=dict(currentPassword=PASSWORD)
    def compare(label,status,proof=valid,*,target=name,password='changed-fixture',rest=False,auth='a@example.com',parallel=1):
        mutate('DELETE FROM audit_log')
        results=[]
        for port,url in zip(ports,urls):
            headers={'Authorization':'Bearer '+jwt(auth)} if auth else {}
            path='/v1/'+target+':changePassword' if rest else '/bytebase.v1.UserService/ChangePassword'
            req=dict(name='users/b@example.com' if rest else target,newPassword=password)
            if proof is not None:req['credential']=proof
            with ThreadPoolExecutor(max_workers=parallel) as pool:
                replies=list(pool.map(lambda _:call(port,req,'',path,headers),range(parallel)))
            replies.sort(key=lambda r:r['status'])
            assert [r['status'] for r in replies]==([status] if parallel==1 else [200,401]),(label,[r['status'] for r in replies])
            audit=audit_snapshot(url)['audit'] or []
            audit.sort(key=lambda row:row.get('status',{}).get('code',0))
            for row in audit:
                assert 'newPassword' not in row['request']
                assert not any(row['request'].get('credential',{}).values())
            for reply in replies:
                profile=reply['body'].get('profile',{})
                if 'lastChangePasswordTime' in profile:
                    assert profile['lastChangePasswordTime'].endswith('Z')
                    profile['lastChangePasswordTime']='present'
            state=snapshot(url)
            account=state['users']['a@example.com']
            if 'lastChangePasswordTime' in account['profile']:
                account['profile']['lastChangePasswordTime']='present'
            sessions=sql(url,"SELECT string_agg(user_email,',' ORDER BY user_email) FROM web_refresh_token")
            if status==200:
                assert sessions=='b@example.com'
                assert account['profile']['lastChangePasswordTime']=='present'
                assert sql(url,"SELECT password_hash LIKE '$2a$10$%' FROM principal WHERE email='a@example.com'")=='t'
            # A racing loser can claim its attempt before or after the successful clear.
            attempts=state['attempts']
            if parallel>1:
                assert attempts in [None,[['a@example.com','MFA',1]]]
                attempts='race'
            results.append((replies,audit,account,sessions,attempts,state['codes']))
        assert results[0]==results[1],(label,results)
        records.append(dict(label=label,status=status,saas=saas,rest=rest,parallel=parallel))
    reset()
    compare('anonymous',401,auth='')
    compare('missing proof',400,None)
    compare('empty proof',400,{})
    compare('bad name',400,target='bad')
    compare('not self',403,target='users/b@example.com')
    compare('long name',400,target='a'*261)
    compare('long password',400,password='x'*73)
    compare('long credential',400,dict(currentPassword='x'*73))
    compare('long OTP',400,dict(otpCode='x'*65))
    compare('REST self',400 if saas else 200,rest=True)
    if saas:
        compare('password sign-in disabled',400)
        return records
    reset()
    compare('short',400,password='short')
    compare('no MFA OTP',400,dict(otpCode='123456'))
    compare('no MFA recovery',400,dict(recoveryCode='fake'))
    compare('email ineligible',400,dict(emailCode='123456'))
    for i in range(5):
        compare('wrong password '+str(i),401,dict(currentPassword='wrong'))
    compare('locked',429)
    mutate("UPDATE login_attempt SET last_attempt_at=now()-interval '2 hours'")
    compare('same after proof',400,password=PASSWORD)
    compare('current password',200)
    compare('new credential works',200,dict(currentPassword='changed-fixture'),password='another-fixture')
    def factor():
        reset()
        mutate("""UPDATE principal SET mfa_config='{"otpSecret":"JBSWY3DPEHPK3PXP","recoveryCodes":["one-fixture","two-fixture"]}' WHERE email='a@example.com'""")
    factor()
    compare('wrong OTP',401,dict(otpCode='wrong'))
    compare('live OTP',200,dict(otpCode=otp(OTP,int(time.time()))))
    factor()
    compare('password with MFA',200)
    factor()
    compare('spend before equality refusal',400,dict(recoveryCode='one-fixture'),password=PASSWORD)
    compare('spent recovery',401,dict(recoveryCode='one-fixture'))
    compare('other recovery',200,dict(recoveryCode='two-fixture'))
    factor()
    compare('single spend',200,dict(recoveryCode='one-fixture'),parallel=2)
    reset()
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
    with tempfile.TemporaryDirectory(prefix='bb-user-password-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        desc=auth_descriptor(source,args.go,root)
        records=[]
        web=[]
        for saas in [False,True]:
            data=root/str(saas)
            data.mkdir()
            with servers(data,go,args.binary.resolve(),prefix='user-password-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas))
                if saas:continue
                runs=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/user-password.mjs',
                    f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
                web.extend(dict(saas=saas,**result) for result in runs)
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/user-password-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
