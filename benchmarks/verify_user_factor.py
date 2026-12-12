#!/usr/bin/env python3
"""MFA enrollment, rotation, disablement and recovery codes across paired servers."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor


def verify(urls,ports,saas):
    from verify_project_create import snapshot as audit_snapshot
    from verify_login import PASSWORD, OTP, otp, SECRET
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime,timezone,timedelta
    import time,re,hmac,hashlib
    start,enable,disable,regen,confirm='StartMFAEnrollment','EnableMFA','DisableMFA','RegenerateRecoveryCodes','ConfirmRecoveryCodes'
    user='users/a@example.com'
    current={'currentPassword':PASSWORD}
    email={'emailCode':'859271'}
    bootstrap=email if saas else current
    prior={'recoveryCode':'previous'}
    pending='MFRGGZDFMZTWQ2LK'
    version=datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z')
    old='2022-01-01T00:00:00Z'
    records=[]
    def mutate(stmt):
        for url in urls:sql(url,stmt)
    def setup(live=False,secret=pending,stamp=version,codes=True):
        config={}
        if live:config.update(otpSecret=OTP,recoveryCodes=['previous','another'])
        if stamp:config.update(tempOtpSecret=secret,tempOtpSecretCreatedTime=stamp,tempRecoveryCodes=['new-one','new-two'] if codes else [])
        digest=hmac.new(SECRET.encode(),b'859271',hashlib.sha256).hexdigest()
        mutate(f"""UPDATE principal SET mfa_config='{json.dumps(config)}' WHERE email='a@example.com';
            DELETE FROM login_attempt; DELETE FROM email_verification_code;
            INSERT INTO email_verification_code(email,purpose,code_hash,expires_at,last_sent_at) VALUES ('a@example.com','REAUTH','{digest}',now()+interval '10 minutes',now())""")
    def compare(method,label,status=200,*,name=user,auth='a@example.com',proof=None,stamp=None,code=None,rest=False,race=False):
        mutate('DELETE FROM audit_log')
        results=[]
        for port,url in zip(ports,urls):
            headers={'Authorization':'Bearer '+jwt(auth)} if auth else {}
            req=dict(name='users/b@example.com' if rest else name)
            if proof is not None:req['credential']=proof
            if stamp is not None:req['pendingVersion']=stamp
            if code is not None:req['otpCode']=code
            path='/v1/'+name+':'+method[0].lower()+method[1:] if rest else '/bytebase.v1.UserService/'+method
            before=time.time()
            with ThreadPoolExecutor(max_workers=2) as pool:
                replies=list(pool.map(lambda _:call(port,req,'',path,headers),range(2 if race else 1)))
            after=time.time()
            replies.sort(key=lambda r:r['status'])
            expected=[200,400] if race else [status]
            assert [r['status'] for r in replies]==expected,(label,[r['body'].get('message') for r in replies])
            audit=audit_snapshot(url)['audit'] or []
            audit.sort(key=lambda row:row.get('status',{}).get('code',0))
            for row in audit:
                assert not any(row['request'].get('credential',{}).values())
                assert 'otpCode' not in row['request']
                assert not {'otpSecret','recoveryCodes'}&row.get('response',{}).keys()
            state=json.loads(sql(url,"SELECT json_object_agg(email,mfa_config) FROM principal"))
            cfg=state['a@example.com']
            if status==200 and method in (start,regen):
                body=replies[0]['body']
                issued=body.pop('pendingVersion')
                t=datetime.fromisoformat(issued)
                assert before-1<t.timestamp()<after+1
                assert datetime.fromisoformat(cfg.pop('tempOtpSecretCreatedTime'))==t
                assert audit[0]['response'].pop('pendingVersion')==issued
                codes=body.pop('recoveryCodes')
                assert len(set(codes))==10 and all(re.fullmatch('[a-zA-Z0-9]{10}',v) for v in codes)
                assert codes==cfg.pop('tempRecoveryCodes')
                secret=cfg.pop('tempOtpSecret')
                if method==start:
                    assert re.fullmatch('[A-Z2-7]{32}',secret) and secret==body.pop('otpSecret')
                    expires=body.pop('expireTime')
                    assert datetime.fromisoformat(expires)-t==timedelta(minutes=5)
                    assert audit[0]['response'].pop('expireTime')==expires
                else:assert not secret
            if status==200 and method==confirm:
                assert replies[0]['body']['mfaEnabled'] and cfg['recoveryCodes']==['new-one','new-two']
                assert not any(k.startswith('temp') for k in cfg)
            if status==200 and method==disable:
                assert state[name[6:]]=={}
            attempts=sql(url,"SELECT string_agg(kind||attempts,',' ORDER BY kind) FROM login_attempt")
            remaining=sql(url,'SELECT count(*) FROM email_verification_code')
            results.append((replies,audit,state,attempts,remaining))
        assert results[0]==results[1],(label,[(r[0],r[1],r[3:]) for r in results])
        records.append(dict(method=method,label=label,status=status,saas=saas,rest=rest,race=race))
        return results[0]
    setup(stamp=None)
    for method in (start,enable,disable,regen,confirm):
        opts=dict(stamp=version,proof=current) if method in (enable,confirm) else {}
        compare(method,'anonymous',401,auth='',**opts)
        compare(method,'malformed',400,name='bad',**opts)
        if method!=disable:compare(method,'not self',403,name='users/b@example.com',**opts)
    compare(start,'long',400,name='a'*261)
    compare(enable,'missing version',400)
    compare(confirm,'required fields',400)
    compare(regen,'no factor',400)
    compare(start,'mint')
    compare(start,'replace pending',rest=True)
    setup(live=True)
    compare(regen,'regenerate',rest=True)
    compare(start,'rotate')
    setup()
    compare(enable,'superseded',400,stamp=old)
    compare(confirm,'superseded',400,stamp=old,proof=bootstrap)
    compare(enable,'wrong proof shape',400,stamp=version,proof=email)
    compare(enable,'wrong OTP',400,stamp=version,proof=None if saas else current,code='bad')
    if not saas:
        compare(enable,'no proof',400,stamp=version)
        compare(enable,'incorrect password',401,stamp=version,proof={'currentPassword':'bad'})
    verify=compare(enable,'verify only',stamp=version,proof=None if saas else current,code=otp(pending,int(time.time())),rest=True)
    assert 'otpSecret' not in verify[2]['a@example.com']
    compare(confirm,'missing OTP',400,stamp=version,proof=bootstrap)
    compare(confirm,'confirm',stamp=version,proof=bootstrap,code=otp(pending,int(time.time())),rest=True)
    compare(confirm,'stale retry',400,stamp=version,proof=bootstrap)
    setup(stamp=old)
    compare(enable,'expired',400,stamp=old)
    compare(confirm,'expired',400,stamp=old,code='bad',proof=bootstrap)
    setup(live=True)
    compare(enable,'live password refused',400,stamp=version,proof=current)
    compare(enable,'verify replacement',stamp=version,proof=prior,code=otp(pending,int(time.time())))
    compare(confirm,'rotation OTP field',400,stamp=version,proof=prior,code='bad')
    compare(confirm,'replace secret',stamp=version,proof={'recoveryCode':'another'})
    setup(live=True,secret='')
    compare(enable,'no pending secret',400,stamp=version)
    compare(confirm,'race',stamp=version,proof={'otpCode':otp(OTP,int(time.time()))},race=True)
    setup(live=True,codes=False)
    compare(confirm,'no pending codes',400,stamp=version,proof=prior)
    compare(disable,'proof required',400)
    compare(disable,'wrong channel',400,proof=current)
    compare(disable,'bad recovery',401,proof={'recoveryCode':'bad'})
    compare(disable,'clear',proof=prior,rest=True)
    compare(disable,'already disabled')
    compare(disable,'missing',404,name='users/missing@example.com')
    compare(disable,'deleted',404,name='users/deleted@example.com')
    compare(disable,'machine',403,name='users/b@example.com',auth='robot@service.bytebase.com')
    compare(disable,'admin',403 if saas else 200,name='users/b@example.com')
    mutate("""UPDATE setting SET value='{"require2fa":true}' WHERE name='WORKSPACE_PROFILE';
        UPDATE policy SET payload=jsonb_set(payload,'{bindings,1}','{"role":"roles/workspaceMember","members":["users/b@example.com"]}')
        WHERE workspace='ws-a' AND type='IAM' AND resource_type='WORKSPACE'""")
    compare(disable,'required member',400,name='users/b@example.com',auth='b@example.com')
    compare(disable,'required admin exception')
    mutate("UPDATE setting SET value='{}' WHERE name='WORKSPACE_PROFILE'")
    # Wait until confirmation has checked a live OTP and is blocked on the principal row.
    # A concurrent disable must win even after that proof has succeeded.
    from verify_sessions import pg_tool
    setup(live=True,secret='')
    mutate('DELETE FROM audit_log')
    blocked=[]
    for url,port in zip(urls,ports):
        with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as editor:
            editor.stdin.write("BEGIN; UPDATE principal SET mfa_config='{}' WHERE email='a@example.com'; SELECT 1;\n")
            editor.stdin.flush()
            assert editor.stdout.readline().strip()=='1'
            with ThreadPoolExecutor(1) as worker:
                req=dict(name=user,pendingVersion=version,credential=dict(otpCode=otp(OTP,int(time.time()))))
                future=worker.submit(call,port,req,'','/bytebase.v1.UserService/ConfirmRecoveryCodes',{'Authorization':'Bearer '+jwt()})
                try:
                    for _ in range(100):
                        if sql(url,"""SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()
                            AND wait_event_type='Lock' AND query ILIKE '%UPDATE principal%'""")=='1':
                            break
                        time.sleep(.025)
                    else:raise AssertionError('missing confirmation row wait')
                finally:
                    editor.communicate('COMMIT;\n')
                reply=future.result()
        assert reply['status']==400 and 'superseded' in reply['body']['message']
        assert sql(url,"SELECT mfa_config FROM principal WHERE email='a@example.com'")=='{}'
        blocked.append((reply,audit_snapshot(url)))
    assert blocked[0]==blocked[1]
    records.append(dict(method=confirm,label='disable during promotion',status=400,saas=saas))
    setup(stamp=None)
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
    with tempfile.TemporaryDirectory(prefix='bb-user-factor-') as tmp:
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
            with servers(data,go,args.binary.resolve(),prefix='user-factor-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas))
                runs=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/user-factor.mjs',
                    f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
                web.extend(dict(saas=saas,**result) for result in runs)
    summary=dict(web_calls=len(web)*2,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/user-factor-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
