#!/usr/bin/env python3
"""Protected SwitchWorkspace on real HA servers with separate PostgreSQL clones."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import tempfile
import time

from verify_login import auth_descriptor, PIN, OTP, SECRET, call, decoded, jwt, otp, servers, snapshot, sql, token
from verify_refresh import mutate_jwt, normalized, rows

METHOD='/bytebase.v1.AuthService/SwitchWorkspace'
REST='/v1/auth:switchWorkspace'
ORIGIN='https://example.com'
TARGET='workspaces/ws-b'
OLD='synthetic-refresh-cookie'
HASH=base64.urlsafe_b64encode(hashlib.sha256(OLD.encode()).digest()).decode().rstrip('=')
EXPIRY=int(time.time())+3600
PROFILE={'lastLoginWorkspace':'ws-a','lastLoginTime':'2025-01-01T00:00:00Z','lastChangePasswordTime':'2024-01-01T00:00:00Z','source':'fixture'}


def claims(raw,start,end):
    head,body,sig=raw.split('.')
    assert decoded(head)==dict(alg='HS256',kid='v1',typ='JWT')
    assert hmac.compare_digest(base64.urlsafe_b64decode(sig+'='),hmac.new(SECRET.encode(),f'{head}.{body}'.encode(),hashlib.sha256).digest())
    data=decoded(body)
    issued=data.pop('iat')
    assert int(start)<=issued<=int(end)
    assert data.pop('exp')-issued==(300 if data['aud']==['bb.user.mfa-temp'] else 3600)
    assert data['sub']=='a@example.com'
    return data


def verify(urls,go_port,rust_port,saas,descriptor,web_records):
    def mutate(statement):
        for url in urls:sql(url,statement)
    records=[]
    mutate("""INSERT INTO workspace(resource_id) VALUES ('ws-b'),('ws-c');
      INSERT INTO setting(workspace,name,value) VALUES ('ws-b','SYSTEM','{}'),('ws-b','WORKSPACE_PROFILE','{}');
      INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
      ('ws-b','WORKSPACE','workspaces/ws-b','IAM','{"bindings":[{"role":"roles/workspaceMember","members":["users/a@example.com"]}]}'),
      ('ws-c','WORKSPACE','workspaces/ws-c','IAM','{"bindings":[{"role":"roles/workspaceMember","members":["allUsers"]}]}');
      INSERT INTO user_group(id,workspace,name,payload) VALUES
      ('source-team','ws-a','source','{"members":[{"member":"users/a@example.com","role":"MEMBER"}]}'),
      ('target-team','ws-b','target','{"members":[{"member":"users/a@example.com","role":"MEMBER"}]}')""")
    if saas:mutate("INSERT INTO setting(workspace,name,value) VALUES ('ws-a','EMAIL','{}')")
    for codec in ['json','proto']:
        if saas:
            digest=hmac.new(SECRET.encode(),b'859271',hashlib.sha256).hexdigest()
            mutate(f"""INSERT INTO email_verification_code(email,purpose,code_hash,expires_at,last_sent_at)
                VALUES ('a@example.com','LOGIN','{digest}','2100-01-01','2024-01-01')""")
        mutate("DELETE FROM audit_log;UPDATE principal SET profile='{}'")
        script=Path(__file__).parent/'connect-web-client/login.mjs'
        results=json.loads(subprocess.check_output(['node',script,f'http://127.0.0.1:{go_port}',f'http://127.0.0.1:{rust_port}',descriptor,codec,'switchWorkspace','saas' if saas else 'self']))
        web_records.extend(dict(record,saas=saas) for record in results)
        for url in urls:
            state=snapshot(url)
            assert not rows(url) and not state['attempts']
            assert state['users']['a@example.com']['profile']['lastLoginWorkspace']=='ws-b'
            assert [a['payload']['method'].split('/')[-1] for a in state['audit']]==['Login','Logout']
    auth='Bearer '+jwt()
    def compare(name,status,workspace=TARGET,authorization=auth,web=False,cookie='',owner='',rest=False,**extra):
        req=dict(workspace=workspace,web=web,**extra)
        headers={}
        if authorization:headers['Authorization']=authorization
        if cookie:headers['Cookie']=cookie
        mutate(f"""DELETE FROM web_refresh_token;DELETE FROM audit_log;
            UPDATE principal SET profile='{json.dumps(PROFILE)}' WHERE email='a@example.com'""")
        if name=='profile-fault':
            mutate("CREATE TRIGGER deny_profile BEFORE UPDATE OF profile ON principal FOR EACH ROW EXECUTE FUNCTION switch_fault()")
        expiry={'expired-refresh':1,'zero-refresh':-62135596800}.get(name,EXPIRY)
        if owner:
            mutate(f"INSERT INTO web_refresh_token(token_hash,user_email,expires_at) VALUES ('{HASH}','{owner}',to_timestamp({expiry}))")
        values=[]
        record=dict(name=name,rest=rest,saas=saas)
        for side,port,url in zip(['go','rust'],[go_port,rust_port],urls):
            start=time.time()
            response=call(port,req,ORIGIN,REST if rest else METHOD,headers)
            end=time.time()
            assert response['status']==status,(side,name,response['body'])
            state=snapshot(url)
            sessions=rows(url)
            assert not state['audit']
            expected=PROFILE.copy()
            if name in ('missing-cookie','unknown-cookie','wrong-owner','delete-fault','insert-fault') or (
                status==200 and name!='profile-fault' and 'mfaTempToken' not in response['body']):
                expected['lastLoginWorkspace']=workspace.split('/')[1]
            assert state['users']['a@example.com']['profile']==expected,(side,name,state)
            if name in ('wrong-owner','insert-fault'):assert not sessions
            if name=='delete-fault':assert len(sessions)==1 and sessions[0]['hash']==HASH
            record[side]=dict(response=response,state=state,sessions=sessions)
            value=json.loads(json.dumps(record[side]))
            body=value['response']['body']
            if status==200 and 'mfaTempToken' in body:
                assert not response['cookies']
                body['mfaTempToken']=claims(body['mfaTempToken'],start,end)
                assert body['mfaTempToken']['aud']==['bb.user.mfa-temp']
            elif status==200:
                assert body['user']['workspace']==workspace
                assert body['user']['groups']==['groups/source-team'],body
                if web:
                    if name=='zero-refresh':
                        actual=sessions[0]['expires_us']/1e6
                        assert start-.001<=actual-604800<=end+.001
                        expiry=actual
                    checked=normalized(dict(response,before=start,after=end),sessions,ORIGIN,expiry)
                    if name=='zero-refresh':checked['state'][0]['expires_us']='<new absolute expiry>'
                    value['response']=checked['response']
                    value['sessions']=checked['state']
                    access=value['response']['claims']
                else:
                    assert not response['cookies']
                    access=body['token']=claims(body['token'],start,end)
                assert access['workspace_id']==workspace.split('/')[1] and access['aud']==['bb.user.access']
            else:
                assert not response['cookies']
            values.append(value)
        left,right=values
        assert left==right,(name,{k:[left[k],right.get(k)] for k in left if left[k]!=right.get(k)})
        records.append(record)
        return left

    compare('no-access',401,authorization='')
    compare('no-auth-limit',400,'x'*257,authorization='')
    compare('bad-header',401,authorization='Basic fixture')
    compare('bad-token',401,authorization='Bearer bad')
    compare('expired',401,authorization='Bearer '+jwt(expiry=1))
    compare('wrong-audience',401,authorization='Bearer '+mutate_jwt(jwt(),claims=dict(aud=['bb.user.mfa-temp'])))
    compare('mcp',401,authorization='Bearer '+jwt(token_use='mcp'))
    compare('legacy',401,authorization='Bearer '+mutate_jwt(jwt(),claims=dict(aud=['bb.user.access','bb.oauth2.access'])))
    compare('absent-user',401,authorization='Bearer '+jwt('absent@example.com'))
    compare('deleted',401,authorization='Bearer '+jwt('deleted@example.com'))
    compare('source-denied',401,authorization='Bearer '+jwt('b@example.com'))
    compare('service-account',400,authorization='Bearer '+jwt('robot@service.bytebase.com'))
    compare('empty',400,'')
    compare('prefix',400,'projects/ws-b')
    compare('malformed',400,'ws-b')
    compare('workspace-limit',400,'x'*257)
    compare('combined-limits',400,otpCode='x'*65,recoveryCode='y'*65,mfaTempToken='z'*4097)
    compare('missing-target',403,'workspaces/no')
    compare('deleted-target',403,'workspaces/old')
    compare('cli',200)
    compare('cookie-access',200,authorization='',cookie='access-token='+jwt())
    compare('all-users',403 if saas else 200,'workspaces/ws-c')
    compare('rest-cli',200,rest=True)
    compare('rest-denied',403,'workspaces/no',rest=True)
    compare('rest-no-access',401,authorization='',rest=True)
    compare('missing-cookie',400,web=True)
    cookie='refresh-token='+OLD
    compare('unknown-cookie',401,web=True,cookie=cookie)
    compare('wrong-owner',401,web=True,cookie=cookie,owner='b@example.com')
    compare('rotate',200,web=True,cookie=cookie,owner='a@example.com')
    compare('zero-refresh',200,web=True,cookie=cookie,owner='a@example.com')
    compare('expired-refresh',200,web=True,cookie=cookie,owner='a@example.com')
    compare('rest-rotate',200,web=True,cookie=cookie,owner='a@example.com',rest=True)
    mutate("""CREATE FUNCTION switch_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic write failure'; END $$;
        CREATE TRIGGER deny_delete BEFORE DELETE ON web_refresh_token FOR EACH ROW WHEN (OLD.token_hash='PLACEHOLDER') EXECUTE FUNCTION switch_fault()""".replace('PLACEHOLDER',HASH))
    compare('delete-fault',500,web=True,cookie=cookie,owner='a@example.com')
    mutate(f"""DROP TRIGGER deny_delete ON web_refresh_token;
        CREATE TRIGGER deny_insert BEFORE INSERT ON web_refresh_token FOR EACH ROW WHEN (NEW.token_hash<>'{HASH}') EXECUTE FUNCTION switch_fault()""")
    compare('insert-fault',500,web=True,cookie=cookie,owner='a@example.com')
    mutate('DROP TRIGGER deny_insert ON web_refresh_token')
    compare('profile-fault',200)
    mutate('DROP TRIGGER deny_profile ON principal')
    mutate(f"""DELETE FROM web_refresh_token;
      INSERT INTO web_refresh_token(token_hash,user_email,expires_at) VALUES ('{HASH}','a@example.com',to_timestamp({EXPIRY}))""")
    record=dict(name='concurrent-switch',saas=saas)
    for side,port,url in zip(['go','rust'],[go_port,rust_port],urls):
        def race(_):
            start=time.time()
            response=call(port,dict(workspace=TARGET,web=True),ORIGIN,METHOD,{'Authorization':auth,'Cookie':cookie})
            return dict(response,before=start,after=time.time())
        with ThreadPoolExecutor(max_workers=4) as workers:
            replies=sorted(workers.map(race,range(4)),key=lambda r:r['status'])
        assert [r['status'] for r in replies]==[200,401,401,401],replies
        assert all(not r['cookies'] and r['body']['message']=='invalid or expired refresh token' for r in replies[1:])
        sessions=rows(url)
        checked=normalized(replies[0],sessions,ORIGIN,EXPIRY)
        assert checked['response']['claims']['workspace_id']=='ws-b'
        assert not snapshot(url)['audit']
        record[side]=dict(responses=replies,sessions=sessions)
    records.append(record)
    mutate("""UPDATE principal SET mfa_config='{"otpSecret":"JBSWY3DPEHPK3PXP","recoveryCodes":["one-time"]}' WHERE email='a@example.com'""")
    compare('free-with-mfa-config',200)
    second=token(_key=SECRET.encode())
    compare('malformed-mfa',401,mfaTempToken='broken')
    compare('wrong-user',401,mfaTempToken=token(email='b@example.com',_key=SECRET.encode()))
    compare('no-proof',400,mfaTempToken=second)
    compare('invalid-otp',401,mfaTempToken=second,otpCode='bad')
    compare('recovery',200,mfaTempToken=second,recoveryCode='one-time')
    compare('recovery-replay',401,mfaTempToken=second,recoveryCode='one-time')
    compare('otp',200,mfaTempToken=second,otpCode=otp(OTP,int(time.time())))
    for i in range(5):compare('failed-'+str(i),401,mfaTempToken=second,otpCode='bad')
    compare('limited',429,mfaTempToken=second,otpCode=otp(OTP,int(time.time())))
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
    with tempfile.TemporaryDirectory(prefix='bb-switch-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        web_records=[]
        descriptor=auth_descriptor(source,args.go,root)
        for saas in [False,True]:
            prefix='switch-'+('saas' if saas else 'self')
            data=root/prefix
            data.mkdir()
            with servers(data,go,args.binary.resolve(),prefix=prefix,saas=saas) as params:
                records.extend(verify(*params,saas,descriptor,web_records))
    Path('benchmarks/results/switch-web.json').write_text(json.dumps(web_records,indent=2)+'\n')
    Path('benchmarks/results/switch-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    summary=json.dumps(dict(source=PIN,cases=len(records),web_flows=len(web_records),web_calls=8*len(web_records),oracle='full Go app --ha',services_cleaned=True,status='passed'),indent=2)
    Path('benchmarks/results/switch-summary.json').write_text(summary+'\n')
    print(summary)


if __name__=='__main__':
    main()
