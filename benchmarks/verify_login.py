#!/usr/bin/env python3
"""Full Go Login endpoint vs Rust Connect endpoint on cloned metadata."""
import argparse
import base64
from contextlib import contextmanager
from datetime import datetime
import hashlib
import hmac
import http.client
from http.cookies import SimpleCookie
import json
from pathlib import Path
import subprocess
import tempfile
import time

from verify_http import PIN
from verify_login_finalize import check_cookies
from verify_logout import app, SECRET, auth_descriptor, jwt
from verify_mfa import otp,token
from verify_refresh import rows
from verify_sessions import sql,pg_tool
from verify_tokens import decoded

PATH='/bytebase.v1.AuthService/Login'
PASSWORD='fixture-password'
HASH='$2a$04$La9XK.dIv1DKIdiGoZXuG.c2yYBzczS5iLd3.0FDgr0KXbAiZrzm.'
OTP='JBSWY3DPEHPK3PXP'


@contextmanager
def servers(root,go,rust,*,info=False,saas=False):
    prefix = ('auth-info-saas' if saas else 'auth-info') if info else 'login-core'
    pg=root/'pg'
    subprocess.run([pg_tool('initdb'),'-D',pg,'-A','trust','--no-locale','-E','UTF8'],check=True,stdout=subprocess.DEVNULL)
    subprocess.run([pg_tool('pg_ctl'),'-D',pg,'-l',root/'postgres.log','-o',f"-h '' -k {root}",'-w','start'],check=True,stdout=subprocess.DEVNULL)
    try:
        urls=[]
        for db in ['go_login','rust_login']:
            subprocess.run([pg_tool('createdb'),'-h',root,db],check=True)
            urls.append(f'postgresql:///{db}?host={root}&sslmode=disable')
        with app(go,urls[0],root,go=True,prefix=prefix,logsuffix='-bootstrap',go_args=['--ha']):
            pass
        sql(urls[0],"""UPDATE server_config SET payload='{"authSecret":"synthetic-logout-fixture-key"}';
        INSERT INTO workspace(resource_id) VALUES ('ws-a');
        INSERT INTO workspace(resource_id,deleted) VALUES ('old',TRUE);
        INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
          ('ws-a','WORKSPACE','workspaces/ws-a','IAM','{"bindings":[{"role":"roles/workspaceAdmin","members":["users/a@example.com","users/deleted@example.com"]}]}');
        INSERT INTO setting(workspace,name,value) VALUES ('ws-a','SYSTEM','{}'),('ws-a','WORKSPACE_PROFILE','{}');
        INSERT INTO principal(email,name,phone,password_hash,deleted) VALUES
          ('a@example.com','Synthetic A','+123','HASH',FALSE),('b@example.com','Synthetic B','','HASH',FALSE),('deleted@example.com','Deleted','','HASH',TRUE);
        INSERT INTO service_account(email,name,workspace,service_key_hash) VALUES ('robot@service.bytebase.com','Robot','ws-a','HASH');
        """.replace('HASH',HASH))
        dump=subprocess.check_output([pg_tool('pg_dump'),'-Fp','--no-owner','--no-acl',urls[0]])
        subprocess.run([pg_tool('psql'),'-X','-q','-v','ON_ERROR_STOP=1',urls[1]],input=dump,check=True,stdout=subprocess.DEVNULL)
        with app(go,urls[0],root,go=True,prefix=prefix,go_args=['--ha','--saas'] if saas else ['--ha']) as port:
            with app(rust,urls[1],root,prefix=prefix,extra_env={'BYTEBASE_SAAS':str(saas).lower()}) as rust_port:
                yield urls,port,rust_port
    finally:
        subprocess.run([pg_tool('pg_ctl'),'-D',pg,'-m','immediate','-w','stop'],check=True,stdout=subprocess.DEVNULL)


def call(port,request,origin,path=PATH,headers=None):
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=15)
    try:
        conn.request('POST',path,body=json.dumps(request),headers={'Content-Type':'application/json','Connect-Protocol-Version':'1','User-Agent':'migration-fixture','Origin':origin,**(headers or {})})
        response=conn.getresponse()
        return dict(status=response.status,body=json.loads(response.read()),cookies=response.headers.get_all('Set-Cookie',[]))
    finally:
        conn.close()


def snapshot(url):
    return json.loads(sql(url,"""SELECT json_build_object(
      'codes',(SELECT json_agg(json_build_array(email,purpose,code_hash) ORDER BY email,purpose) FROM email_verification_code),
      'attempts',(SELECT json_agg(json_build_array(identity,kind,attempts) ORDER BY identity,kind) FROM login_attempt),
      'users',(SELECT json_object_agg(email,json_build_object('profile',profile,'mfa',mfa_config,'name',name,'deleted',deleted)) FROM principal),
      'iam',(SELECT json_object_agg(workspace,payload) FROM policy WHERE type='IAM'),
      'audit',(SELECT json_agg(json_build_object('workspace',workspace,'payload',payload) ORDER BY created_at) FROM audit_log))"""))


def observe(url,response,request,origin,start,end):
    state=snapshot(url)
    sessions=rows(url)
    raw=dict(response=response,state=state,sessions=sessions)
    value=json.loads(json.dumps(raw))
    result=value['response']
    access=result['body'].get('token')
    if result['cookies']:
        jar=SimpleCookie()
        for header in result['cookies']:
            jar.load(header)
        access=jar['access-token'].value
        assert len(sessions)==1
        assert start-.001<=sessions[0]['expires_us']/1e6-604800<=end+.001
        result['cookies']=check_cookies(result['cookies'],sessions[0],dict(token=access,origin=origin),start,end)
        result['cookies'][0]=result['cookies'][0].replace(access,'<verified>')
        value['sessions']=[sessions[0]['email']]
    else:
        assert not sessions
    if access:
        head,body,sig=access.split('.')
        assert decoded(head)==dict(alg='HS256',kid='v1',typ='JWT')
        assert hmac.compare_digest(base64.urlsafe_b64decode(sig+'='),hmac.new(SECRET.encode(),f'{head}.{body}'.encode(),hashlib.sha256).digest())
        claims=decoded(body)
        assert int(start)<=claims.pop('iat')<=int(end)
        assert int(start)+3600<=claims.pop('exp')<=int(end)+3600
        assert claims['aud']==['bb.user.access'] and claims['workspace_id']=='ws-a'
        if sessions:assert sessions[0]['email']==claims['sub']
        if 'token' in result['body']:result['body']['token']='<verified>'
        value['claims']=claims
    for user in value['state']['users'].values():
        profile=user['profile']
        if 'lastLoginTime' in profile:
            assert start-.001<=datetime.fromisoformat(profile['lastLoginTime']).timestamp()<=end+.001
            profile['lastLoginTime']='<checked>'
    for row in value['state']['audit'] or []:
        audit=row['payload']
        assert audit['method']==PATH
        latency=float(audit.pop('latency').removesuffix('s'))
        assert 0<=latency<=end-start+.01
        for key in ['password','mfaTempToken','otpCode','recoveryCode','emailCode']:
            if request.get(key):assert request[key] not in json.dumps({k:v for k,v in audit.items() if k!='latency'})
        if access:assert access not in json.dumps({k:v for k,v in audit.items() if k!='latency'})
        for key in ['request','response']:
            if key in audit:audit[key]=json.loads(audit[key])
    return raw,value


def verify(urls,port,rust_port):
    records=[]
    def mutate(statement):
        for url in urls:
            sql(url,statement)
    def compare(name,expected,request,origin='',headers=None):
        mutate("""DELETE FROM audit_log;DELETE FROM web_refresh_token;UPDATE principal SET profile='{}'""")
        outputs=[]
        observations=[]
        for i,url in enumerate(urls):
            start=time.time()
            response=call([port,rust_port][i],request,origin,headers=headers)
            end=time.time()
            raw,value=observe(url,response,request,origin,start,end)
            outputs.append(raw)
            observations.append(value)
        left,right=observations
        assert left==right,(name,{k:[left.get(k),right.get(k)] for k in left if left[k]!=right.get(k)})
        assert left['response']['status']==expected,(name,left['response'])
        records.append(dict(name=name,request=request,go=outputs[0],rust=outputs[1]))
    valid=dict(email='a@example.com',password=PASSWORD)
    for name,request in [
        ('unicode-email',dict(email='é'*255)),
        ('password-bytes',dict(password='é'*256+'x')),
        ('idp-name',dict(idpName='x'*257)),
        ('otp',dict(otpCode='x'*65)),
        ('recovery',dict(recoveryCode='x'*65)),
        ('mfa',dict(mfaTempToken='x'*4097)),
        ('workspace',dict(workspace='x'*257)),
        ('email-code',dict(emailCode='x'*65)),
        ('oauth2',dict(idpContext={'oauth2Context':{'code':'x'*4097}})),
        ('oidc',dict(idpContext={'oidcContext':{'code':'x'*4097}})),
        ('multiple',dict(otpCode='x'*65,workspace='x'*257,emailCode='x'*65)),
    ]:
        compare('validation-'+name,400,request)
        for url in urls:
            state=snapshot(url)
            assert not state['audit'] and not state['attempts']
    compare('malformed-auth-header',401,valid,headers={'Authorization':'Basic synthetic'})
    compare('validation-before-auth-header',400,dict(password='a'*513),headers={'Authorization':'Basic synthetic'})
    compare('invalid-token-ignored',200,valid,headers={'Authorization':'Bearer synthetic'})
    caller={'Authorization':'Bearer '+jwt(),'X-Real-Ip':'192.0.2.77'}
    compare('caller-invalid-workspace',400,dict(valid,workspace='bad'),headers=caller)
    compare('caller-auth-error',401,dict(email='missing@example.com',password='synthetic'),headers=caller)
    compare('caller-empty-identity',401,{},headers=caller)
    compare('caller-federation',200,valid,headers={'Authorization':'Bearer '+jwt(act={'iss':'fixture','sub':'sample'})})
    compare('idp-invalid-name',400,dict(valid,idpName='bad'))
    compare('idp-empty',400,dict(valid,idpName='idps/'))
    compare('idp-unknown',404,dict(valid,idpName='idps/missing',idpContext={'oauth2Context':{'code':'synthetic-redirect'}}))
    mutate("""INSERT INTO idp(resource_id,workspace,name,domain,type,config) VALUES
        ('provider','ws-a','Provider','','OAUTH2','{}'),('issuer','ws-a','Issuer','','OIDC','{}')""")
    compare('provider-no-external-url',400,dict(valid,idpName='idps/provider'))
    mutate("""UPDATE setting SET value='{"externalUrl":"https://auth.example.com"}' WHERE name='WORKSPACE_PROFILE'""")
    compare('oauth2-requires-context',400,dict(valid,idpName='idps/provider'))
    compare('oidc-wrong-context',400,dict(valid,idpName='idps/issuer',idpContext={'oauth2Context':{'code':'synthetic-redirect'}}))
    for hint in ['bad','workspaces/','projects/ws-a','workspaces/a/b','workspaces/missing','workspaces/old']:
        compare('malformed-or-missing-workspace',400,dict(valid,workspace=hint))
    compare('malformed-email',401,dict(valid,email='invalid address'))
    compare('unknown',401,dict(valid,email='unknown@example.com'))
    compare('denied',401,dict(email=' A@example.com ',password='fixture-wrong',workspace='workspaces/ws-a'))
    compare('cli',200,valid)
    compare('web',200,dict(valid,web=True,workspace='workspaces/ws-a'),'https://example.com')
    compare('empty-workspace',200,dict(valid,web=True,workspace=''))
    compare('deleted',401,dict(valid,email='deleted@example.com'))
    compare('sa-cli',200,dict(valid,email='robot@service.bytebase.com'))
    compare('sa-web',403,dict(valid,email='robot@service.bytebase.com',web=True))
    compare('join-singleton',200,dict(valid,email='b@example.com',web=True))
    compare('caller-login-other-user',200,dict(valid,email='b@example.com'),headers={'Cookie':'access-token='+jwt()})
    for i in range(6):
        compare('lockout-'+str(i),401 if i<5 else 429,dict(valid,password='fixture-wrong'))
    compare('locked',429,valid)
    mutate("""DELETE FROM login_attempt;UPDATE principal SET mfa_config='{"otpSecret":"JBSWY3DPEHPK3PXP","recoveryCodes":["recovery-synthetic"]}' WHERE email='a@example.com'""")
    second=dict(mfaTempToken=token(_key=SECRET.encode()),workspace='workspaces/ws-a',web=True)
    compare('invalid-token',401,dict(second,mfaTempToken='invalid-fixture-token'))
    compare('missing-challenge',401,second)
    compare('recovery',200,dict(second,recoveryCode='recovery-synthetic'))
    compare('recovery-replay',401,dict(second,recoveryCode='recovery-synthetic'))
    compare('otp',200,dict(second,otpCode=otp(OTP,int(time.time()))))
    def seed_code(email,expires='2100-01-01',purpose='LOGIN'):
        digest=hmac.new(SECRET.encode(),b'859271',hashlib.sha256).hexdigest()
        mutate(f"""INSERT INTO email_verification_code(email,purpose,code_hash,expires_at,last_sent_at)
            VALUES ('{email}','{purpose}','{digest}','{expires}','2024-01-01')
            ON CONFLICT(email,purpose) DO UPDATE SET code_hash=excluded.code_hash,expires_at=excluded.expires_at""")
    def code_login(email='a@example.com',**options):
        return dict(dict(email=email,emailCode='859271',web=True),**options)
    compare('email-missing',400,code_login(''))
    compare('email-invalid',401,code_login('broken'))
    compare('email-conflict',400,code_login(password=PASSWORD))
    compare('email-absent-code',401,code_login())
    seed_code('a@example.com',purpose='PASSWORD_RESET')
    compare('email-purpose-isolation',401,code_login())
    seed_code('a@example.com','2001-01-01')
    compare('email-expired',401,code_login())
    seed_code('a@example.com')
    compare('email-wrong-keeps-row',401,code_login(emailCode='wrong-fixture'))
    compare('email-disabled-after-verification',400,code_login())
    mutate("""UPDATE setting SET value='{"allowEmailCodeSignin":true}' WHERE name='WORKSPACE_PROFILE'""")
    seed_code('denied@example.com')
    compare('email-disabled-onboarding',400,code_login('denied@example.com'))
    for u in urls:
        assert 'denied@example.com' not in snapshot(u)['users']
        assert 'users/denied@example.com' not in json.dumps(snapshot(u)['iam'])
    seed_code('a@example.com')
    compare('email-no-smtp',400,code_login())
    mutate("""INSERT INTO setting(workspace,name,value) VALUES ('ws-a','EMAIL','{}')""")
    seed_code('a@example.com')
    compare('email-existing',200,code_login(' A@example.com '))
    compare('email-replay',401,code_login())
    seed_code('deleted@example.com')
    compare('email-deleted',401,code_login('deleted@example.com'))
    mutate('ALTER TABLE email_verification_code RENAME TO unavailable_codes')
    try:
        # The snapshot query also requires the table. Call directly for this fault.
        request=code_login()
        offline=[call(port,request,''),call(rust_port,request,'')]
        assert offline[0]==offline[1] and offline[0]['status']==500,offline
        records.append(dict(name='email-read-fault',request=request,go=offline[0],rust=offline[1]))
    finally:
        mutate('ALTER TABLE unavailable_codes RENAME TO email_verification_code')
    seed_code('fresh@example.com')
    compare('email-onboarding',200,code_login('fresh@example.com'))
    hashes=[sql(u,"SELECT password_hash FROM principal WHERE email='fresh@example.com'") for u in urls]
    assert hashes[0]!=hashes[1] and all(len(h)==60 and h.startswith('$2a$10$') for h in hashes)
    mutate("""UPDATE policy SET payload=jsonb_set(payload,'{bindings,0,members}',(payload->'bindings'->0->'members') || '["users/invited@example.com"]'::jsonb) WHERE type='IAM' AND workspace='ws-a'""")
    seed_code('invited@example.com')
    compare('email-invited-admin',200,code_login('invited@example.com'))
    for u in urls:
        assert 'users/invited@example.com' in snapshot(u)['iam']['ws-a']['bindings'][0]['members']
    seed_code('robot@service.bytebase.com')
    compare('email-reserved',400,code_login('robot@service.bytebase.com'))
    mutate("""CREATE FUNCTION reject_new() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic principal failure'; END $$;
      CREATE TRIGGER fail_new BEFORE INSERT ON principal FOR EACH ROW EXECUTE FUNCTION reject_new()""")
    seed_code('retry@example.com')
    compare('provision-before-principal-failure',500,code_login('retry@example.com'))
    for u in urls:
        assert 'users/retry@example.com' in json.dumps(snapshot(u)['iam'])
        assert 'retry@example.com' not in snapshot(u)['users']
    mutate('DROP TRIGGER fail_new ON principal')
    seed_code('retry@example.com')
    compare('email-retry',200,code_login('retry@example.com'))
    seed_code('locked@example.com')
    for i in range(5):
        compare('email-lockout-'+str(i),401,code_login('locked@example.com',emailCode='wrong-fixture'))
    compare('email-locked-correct',429,code_login('locked@example.com'))
    mutate("""CREATE FUNCTION reject_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic audit failure'; END $$;
      CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION reject_audit()""")
    compare('audit-error-is-nonfatal',200,valid)
    return records


def verify_web(urls,go_port,rust_port,node,descriptor):
    script=Path(__file__).parent/'connect-web-client/login.mjs'
    records=[]
    for codec in ['json','proto']:
        for url in urls:
            sql(url,"DELETE FROM audit_log;UPDATE principal SET profile='{}'")
        records.extend(json.loads(subprocess.check_output([node,script,f'http://127.0.0.1:{go_port}',f'http://127.0.0.1:{rust_port}',descriptor,codec])))
        for url in urls:
            assert not rows(url)
            state=snapshot(url)
            assert not state['attempts']
            assert [r['payload']['method'] for r in state['audit']]==[PATH,PATH.replace('/Login','/Logout')]
            assert PASSWORD not in json.dumps(state['audit'])
            assert 'lastLoginTime' in state['users']['a@example.com']['profile']
    Path('benchmarks/results/login-core-web.json').write_text(json.dumps(records,indent=2)+'\n')


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go',default='go')
    parser.add_argument('--node',default='node')
    parser.add_argument('--go-binary',type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/bytebase-rust'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-login-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        descriptor=auth_descriptor(source,args.go,root)
        with servers(root,go,args.binary.resolve()) as params:
            verify_web(*params,args.node,descriptor)
            records=verify(*params)
    Path('benchmarks/results/login-core-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    summary=json.dumps(dict(source=PIN,cases=len(records),oracle='full Go app --ha',rust='release Connect server',web_flows=4,web_calls=24,status='passed',services_cleaned=True),indent=2)
    Path('benchmarks/results/login-core-summary.json').write_text(summary+'\n')
    print(summary)


if __name__=='__main__':
    main()
