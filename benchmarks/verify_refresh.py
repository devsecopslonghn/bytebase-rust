#!/usr/bin/env python3
"""Full-app Refresh differential: actual Go handler, opaque/JWT cookies and real DB state."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import gzip
import hashlib
import hmac
import http.client
from http.cookies import SimpleCookie
from email.utils import parsedate_to_datetime
import json
import re
from pathlib import Path
import subprocess
import tempfile
import time
from verify_logout import app,jwt,SECRET,auth_descriptor
from verify_sessions import pg_tool,sql
from verify_http import PIN
PATH='/bytebase.v1.AuthService/Refresh'
EXPIRY=4102444800

def mutate_jwt(token,header=None,claims=None):
    parts=token.split('.')
    values=[json.loads(base64.urlsafe_b64decode(v+'='*(-len(v)%4))) for v in parts[:2]]
    values[0].update(header or {});values[1].update(claims or {})
    signed='.'.join(base64.urlsafe_b64encode(json.dumps(v).encode()).decode().rstrip('=') for v in values)
    return signed+'.'+base64.urlsafe_b64encode(hmac.new(SECRET.encode(),signed.encode(),hashlib.sha256).digest()).decode().rstrip('=')

def call(port,headers,binary=False):
    body=b'' if binary else b'{}'
    if headers.get('Content-Encoding')=='gzip':body=gzip.compress(body,mtime=0)
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10);before=time.time()
    try:
        conn.request('POST',PATH,body=body,headers={'Content-Type':'application/proto' if binary else 'application/json','Connect-Protocol-Version':'1','User-Agent':'migration-refresh-fixture',**headers})
        response=conn.getresponse();payload=response.read();cookies=[v for k,v in response.getheaders() if k.lower()=='set-cookie'];encoding=response.getheader('content-encoding')
        if encoding=='gzip':payload=gzip.decompress(payload)
        return dict(status=response.status,content_type=response.getheader('content-type'),encoding=encoding,body=json.loads(payload) if payload else None,cookies=cookies,before=before,after=time.time())
    finally:conn.close()

def rows(url):
    return json.loads(sql(url,"SELECT coalesce(json_agg(json_build_object('hash',token_hash,'email',user_email,'expires_us',(extract(epoch FROM expires_at)*1000000)::bigint) ORDER BY token_hash),'[]'::json) FROM web_refresh_token"))

def normalized(response,state,origin,expected_expiry=EXPIRY):
    result={k:v for k,v in response.items() if k not in ['before','after','cookies']};cookies=SimpleCookie()
    for value in response['cookies']:cookies.load(value)
    assert len(cookies)==(2 if response['status']==200 else 0),response
    if response['status']!=200:return dict(response=result,state=state)
    access=cookies['access-token'];refresh=cookies['refresh-token'];parts=access.value.split('.')
    assert len(parts)==3
    assert hmac.compare_digest(base64.urlsafe_b64decode(parts[2]+'='*(-len(parts[2])%4)),hmac.new(SECRET.encode(),'.'.join(parts[:2]).encode(),hashlib.sha256).digest())
    head=json.loads(base64.urlsafe_b64decode(parts[0]+'='*(-len(parts[0])%4)));assert head==dict(alg='HS256',kid='v1',typ='JWT')
    claims=json.loads(base64.urlsafe_b64decode(parts[1]+'='*(-len(parts[1])%4)))
    assert int(response['before'])<=claims['iat']<=int(response['after'])
    assert int(response['before'])+3600<=claims['exp']<=int(response['after'])+3600
    assert claims['iss']=='bytebase' and claims['aud']==['bb.user.access'] and claims['sub']=='a@example.com'
    assert len(base64.urlsafe_b64decode(refresh.value+'='*(-len(refresh.value)%4)))==32 and '=' not in refresh.value
    assert access['path']==refresh['path']=='/' and access['httponly'] and refresh['httponly'] and access['samesite']==refresh['samesite']=='Strict'
    assert bool(access['secure'])==bool(refresh['secure'])==origin.startswith('https')
    expiry=parsedate_to_datetime(access['expires']).timestamp();assert int(response['before'])+604800<=expiry<=int(response['after'])+604800,(response,expiry)
    age=int(refresh['max-age'])
    if expected_expiry<response['before']:
        assert age==0
    else:
        assert int(expected_expiry-response['after'])<=age<=int(expected_expiry-response['before'])
    digest=base64.urlsafe_b64encode(hashlib.sha256(refresh.value.encode()).digest()).decode().rstrip('=')
    assert state==[dict(hash=digest,email='a@example.com',expires_us=round(expected_expiry*1000000))],(response,state)
    result['claims']={k:v for k,v in claims.items() if k not in ['iat','exp']};result['cookies']=[dict(name=c.key,path=c['path'],http_only=bool(c['httponly']),secure=bool(c['secure']),same_site=c['samesite']) for c in [access,refresh]]
    return dict(response=result,state=[dict(hash='issued-random-token-verified',email='a@example.com',expires_us=round(expected_expiry*1000000))])

@contextmanager
def hold_session(url,digest):
    lock=subprocess.Popen([pg_tool('psql'),'-X','-qAt',url],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
    try:
        lock.stdin.write(f"BEGIN;SELECT pg_backend_pid();SELECT token_hash FROM web_refresh_token WHERE token_hash='{digest}' FOR UPDATE;\n");lock.stdin.flush()
        pid=int(lock.stdout.readline().strip());assert lock.stdout.readline().strip()==digest
        yield pid
    finally:
        if lock.poll() is None:
            lock.stdin.write('ROLLBACK;\n\\q\n');lock.stdin.flush();lock.stdin.close()
            lock.wait(timeout=5)
        assert lock.returncode==0,lock.stderr.read()

def blocked(url,pid):
    deadline=time.monotonic()+5
    while time.monotonic()<deadline:
        count=int(sql(url,f"SELECT count(*) FROM pg_stat_activity WHERE {pid}=ANY(pg_blocking_pids(pid))"))
        if count:return count
        time.sleep(.01)
    raise AssertionError('request did not reach session row lock')

def settled_cancellation(url,pid):
    deadline=time.monotonic()+5
    while time.monotonic()<deadline:
        if sql(url,f"SELECT count(*) FROM pg_stat_activity WHERE {pid}=ANY(pg_blocking_pids(pid))")=='0':return
        time.sleep(.01)
    raise AssertionError(('request remained blocked after cancellation',url,pid))

def main():
    p=argparse.ArgumentParser();p.add_argument('--source',required=True,type=Path);p.add_argument('--go',default='go');p.add_argument('--go-binary',type=Path);p.add_argument('--node');p.add_argument('--binary',type=Path,default=Path('target/debug/bytebase-rust'));a=p.parse_args();source=a.source.resolve();records=[];diagnostics=0
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bytebase-refresh-') as folder:
        root=Path(folder);pg=root/'pg'
        go=a.go_binary.resolve() if a.go_binary else root/'go-bytebase'
        if not a.go_binary:
            subprocess.run([a.go,'build','-p=4','-ldflags=-w -s','-o',str(go),'./backend/bin/server/main.go'],cwd=source,check=True)
        descriptor=auth_descriptor(source,a.go,root)
        subprocess.run([pg_tool('initdb'),'-D',str(pg),'-A','trust','--no-locale','-E','UTF8'],check=True,stdout=subprocess.DEVNULL)
        subprocess.run([pg_tool('pg_ctl'),'-D',str(pg),'-l',str(root/'postgres.log'),'-o',f"-h '' -k {root}",'-w','start'],check=True,stdout=subprocess.DEVNULL)
        urls=[]
        try:
            for name in ['go_refresh','rust_refresh']:
                subprocess.run([pg_tool('createdb'),'-h',str(root),name],check=True);urls.append(f'postgresql:///{name}?host={root}&sslmode=disable')
            with app(go,urls[0],root,go=True,prefix='refresh',logsuffix='-bootstrap',go_args=['--ha']):pass
            sql(urls[0],"""UPDATE server_config SET payload='{"authSecret":"synthetic-logout-fixture-key"}';
INSERT INTO workspace(resource_id) VALUES ('ws-a'),('ws-b') ON CONFLICT DO NOTHING;
INSERT INTO principal(name,email,password_hash,deleted) VALUES ('Synthetic A','a@example.com','unused',false),('Synthetic B','b@example.com','unused',false),('Deleted','deleted@example.com','unused',true);
INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES ('ws-a','WORKSPACE','workspaces/ws-a','IAM','{"bindings":[{"members":["users/a@example.com"]}]}'),('ws-b','WORKSPACE','workspaces/ws-b','IAM','{}');
""")
            dump=subprocess.check_output([pg_tool('pg_dump'),'-Fp','--no-owner','--no-acl',urls[0]]);subprocess.run([pg_tool('psql'),'-X','-q','-v','ON_ERROR_STOP=1',urls[1]],input=dump,check=True,stdout=subprocess.DEVNULL)
            with app(go,urls[0],root,go=True,prefix='refresh',go_args=['--ha']) as gp,app(a.binary.resolve(),urls[1],root,prefix='refresh') as rp:
                expired=jwt(expiry=int(time.time())-60);valid=jwt();cases=[
                    ('expired-access',expired,{},200),('valid-access',valid,{},200),('bearer',expired,{'bearer':True},200),
                    ('missing-refresh',expired,{'no_refresh':True},401),('missing-access','',{},401),('invalid-access','bad.jwt',{},401),
                    ('subject-mismatch',jwt(subject='b@example.com'),{},401),('empty-workspace',jwt(workspace=''),{},401),('nonmember',jwt(workspace='ws-b'),{},401),
                    ('malformed-header',expired,{'Authorization':'Basic fixture'},401),('quoted-refresh',expired,{'quoted_refresh':True},401),
                    ('expired-refresh',expired,{'expires':1},401),('deleted-user',jwt(subject='deleted@example.com'),{'email':'deleted@example.com'},401),
                    ('short-session',expired,{'short':True},200),('https',expired,{'Origin':'https://example.com'},200),('http',expired,{'Origin':'http://example.com'},200),
                    ('mcp-access',jwt(token_use='mcp'),{},200),('future-access',jwt(nbf=int(time.time())+3600),{},200),('gzip',expired,{'Content-Encoding':'gzip','Accept-Encoding':'gzip'},200),
                    ('other-kid',mutate_jwt(expired,header={'kid':'other'}),{},200),('numeric-kid',mutate_jwt(expired,header={'kid':42}),{},200),('other-audience-issuer',mutate_jwt(expired,claims={'aud':['other'],'iss':'other'}),{},200),('bad-signature',expired[:-8]+'AAAAAAAA',{},401),('bearer-no-fallback',expired,{'Authorization':'Bearer bad.jwt'},401),('consume-db-error',expired,{'hide':'web_refresh_token'},500),('user-db-error',expired,{'hide':'principal'},500),('insert-db-error',expired,{'reject_insert':True},500),
                ]
                for expression,allowed in [('false',False),('request.time < timestamp("2020-01-01T00:00:00Z")',False),('resource.database == "x"',True),('resource.database == "x" && false',False),('1/0 == 0',False),('undeclared == "x"',False)]:
                    cases.append(('condition-'+expression,expired,{'condition':expression},200 if allowed else 401))
                cases.extend([('all-users',expired,{'members':['allUsers']},200),('deleted-workspace',expired,{'deleted_workspace':True},401)])
                cases.extend([
                    ('malformed-profile',expired,{'bad_profile':{'source':42}},500),
                    ('malformed-profile-alias',expired,{'bad_profile':{'x':'é','lastLoginWorkspace':-123}},500),
                    ('malformed-profile-bool',expired,{'bad_profile':{'source':False}},500),
                    ('malformed-binding',expired,{'bad_binding':42},500),
                    ('malformed-binding-bool',expired,{'bad_binding':False},500),
                    ('malformed-expression',expired,{'bad_binding':{'expression':-567}},500),
                ])
                for name,access,options,status in cases:
                    for binary in [False,True]:
                        refresh='fixture-'+name+'-'+str(binary);digest=base64.urlsafe_b64encode(hashlib.sha256(refresh.encode()).digest()).decode().rstrip('=');expiry=int(time.time())+30 if options.get('short') else options.get('expires',EXPIRY);email=options.get('email','a@example.com')
                        for url in urls:
                            sql(url,'TRUNCATE audit_log,web_refresh_token');sql(url,f"INSERT INTO web_refresh_token(token_hash,user_email,expires_at) VALUES ('{digest}','{email}',to_timestamp({expiry}))")
                        payload=dict(bindings=[dict(members=options.get('members',['users/a@example.com']))])
                        if 'condition' in options:payload['bindings'][0]['condition']=dict(expression=options['condition'])
                        if 'bad_binding' in options:payload['bindings'][0]['condition']=options['bad_binding']
                        profile=json.dumps(options.get('bad_profile',{})).replace("'","''")
                        encoded=json.dumps(payload).replace("'","''")
                        for url in urls:
                            sql(url,f"UPDATE policy SET payload='{encoded}' WHERE workspace='ws-a'")
                            sql(url,f"UPDATE workspace SET deleted={'true' if options.get('deleted_workspace') else 'false'} WHERE resource_id='ws-a'")
                            sql(url,"UPDATE principal SET profile='"+profile+"' WHERE email='a@example.com'")
                        headers={k:v for k,v in options.items() if k in ['Origin','Authorization','Content-Encoding','Accept-Encoding']};cookie=[]
                        if access:cookie.append('access-token='+access)
                        if not options.get('no_refresh'):cookie.append('refresh-token='+('"'+refresh+'"' if options.get('quoted_refresh') else refresh))
                        headers['Cookie']='; '.join(cookie)
                        if options.get('bearer'):headers['Authorization']='Bearer '+access;headers['Cookie']='refresh-token='+refresh
                        if options.get('hide'):
                            for url in urls:sql(url,f"ALTER TABLE {options['hide']} RENAME TO hidden_refresh_table")
                        if options.get('reject_insert'):
                            for url in urls:sql(url,f"ALTER TABLE web_refresh_token ADD CONSTRAINT reject_refresh CHECK (token_hash='{digest}') NOT VALID")
                        try:responses=[call(port,headers,binary) for port in [gp,rp]]
                        finally:
                            if options.get('hide'):
                                for url in urls:sql(url,f"ALTER TABLE hidden_refresh_table RENAME TO {options['hide']}")
                            if options.get('reject_insert'):
                                for url in urls:sql(url,'ALTER TABLE web_refresh_token DROP CONSTRAINT reject_refresh')
                        states=[rows(url) for url in urls]
                        assert all(response['status']==status for response in responses),(name,responses)
                        observations=[normalized(response,state,headers.get('Origin',''),expiry) for response,state in zip(responses,states)]
                        if 'bad_profile' in options or 'bad_binding' in options:
                            assert observations[0]['state']==observations[1]['state']==[]
                            assert responses[0]['body']['code']==responses[1]['body']['code']=='internal'
                            assert responses[0]['cookies']==responses[1]['cookies']==[]
                            # Go randomizes ASCII vs non-breaking space after proto:.
                            # Preserve both original responses in the case evidence.
                            for item in observations:
                                body=item['response']['body']
                                item['response']['body']=dict(body,message=re.sub(r'proto:[ \u00a0]+','proto: ',body['message'],count=1))
                            assert 'proto: ' in observations[0]['response']['body']['message']
                            diagnostics+=1
                        assert observations[0]==observations[1],(name,responses,states,observations)
                        assert all(sql(url,'SELECT count(*) FROM audit_log')=='0' for url in urls),(name,'unexpected audit')
                        if status!=200:
                            preserved=name in ['missing-refresh','malformed-header','quoted-refresh','consume-db-error']
                            assert states[0]==([dict(hash=digest,email=email,expires_us=expiry*1000000)] if preserved else []),(name,states)
                        if status==200:
                            replay=[call(port,headers,binary) for port in [gp,rp]]
                            after=[rows(url) for url in urls]
                            assert after==states,(name,'replay changed session state')
                            assert all(r['status']==401 and r['body']==dict(code='unauthenticated',message='invalid refresh token') and not r['cookies'] for r in replay)
                            records.append(dict(name=name+'-replay',binary=binary,go_response=replay[0],rust_response=replay[1],go_state=after[0],rust_state=after[1]))
                        records.append(dict(name=name,binary=binary,go_response=responses[0],rust_response=responses[1],go_state=states[0],rust_state=states[1],comparison=observations[0]))

                for url in urls:
                    sql(url,"UPDATE workspace SET deleted=false WHERE resource_id='ws-a';UPDATE principal SET profile='{}' WHERE email='a@example.com';UPDATE policy SET payload='{\"bindings\":[{\"members\":[\"users/a@example.com\"]}]}' WHERE workspace='ws-a';TRUNCATE audit_log,web_refresh_token")
                # Deterministic contention makes request cancellation and duplicate spend observable.
                deadline_results=[];disconnect_results=[];races=[]
                for port,url in zip([gp,rp],urls):
                    refresh='deadline-fixture';digest=base64.urlsafe_b64encode(hashlib.sha256(refresh.encode()).digest()).decode().rstrip('=')
                    sql(url,'TRUNCATE web_refresh_token');sql(url,f"INSERT INTO web_refresh_token(token_hash,user_email,expires_at) VALUES ('{digest}','a@example.com',to_timestamp({EXPIRY}))")
                    headers={'Cookie':'access-token='+expired+'; refresh-token='+refresh,'Connect-Timeout-Ms':'250'}
                    with hold_session(url,digest) as pid,ThreadPoolExecutor(max_workers=1) as executor:
                        future=executor.submit(call,port,headers);observed=blocked(url,pid);response=future.result(timeout=5)
                        assert response['status']==500,response
                        settled_cancellation(url,pid)
                    time.sleep(.05);current=rows(url);assert current==[dict(hash=digest,email='a@example.com',expires_us=EXPIRY*1000000)],(url,response,current)
                    deadline_results.append(dict(response=response,state=current,blocked_queries=observed))
                    connection=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
                    with hold_session(url,digest) as pid:
                        connection.request('POST',PATH,body='{}',headers={'Content-Type':'application/json','Connect-Protocol-Version':'1','Cookie':'access-token='+expired+'; refresh-token='+refresh})
                        observed=blocked(url,pid);connection.close();settled_cancellation(url,pid)
                    time.sleep(.1);current=rows(url);disconnect_results.append(dict(state=current,blocked_queries=observed))
                    assert current==[dict(hash=digest,email='a@example.com',expires_us=EXPIRY*1000000)],('disconnect continued past consumed session',url,current)
                    with ThreadPoolExecutor(max_workers=16) as executor:
                        with hold_session(url,digest) as pid:
                            futures=[executor.submit(call,port,{'Cookie':'access-token='+expired+'; refresh-token='+refresh}) for _ in range(16)]
                            observed=blocked(url,pid)
                        responses=[f.result(timeout=10) for f in futures]
                    winners=[r for r in responses if r['status']==200];assert len(winners)==1,responses
                    current=rows(url);winner=normalized(winners[0],current,'')
                    assert all(r['status']==401 and r['body']==dict(code='unauthenticated',message='invalid refresh token') for r in responses if r['status']!=200),responses
                    races.append(dict(responses=responses,state=current,winner=winner,blocked_queries=observed))
                for key in ['status','content_type','encoding','body','cookies']:assert deadline_results[0]['response'][key]==deadline_results[1]['response'][key],deadline_results
                assert races[0]['winner']==races[1]['winner'],races
                records.extend([dict(name='deadline-under-row-lock',results=deadline_results),dict(name='disconnect-under-row-lock',results=disconnect_results),dict(name='sixteen-concurrent-refreshes',results=races)])
                if a.node:
                    for url in urls:
                        sql(url,"UPDATE workspace SET deleted=false WHERE resource_id='ws-a';UPDATE principal SET profile='{}' WHERE email='a@example.com';UPDATE policy SET payload='{\"bindings\":[{\"members\":[\"users/a@example.com\"]}]}' WHERE workspace='ws-a';TRUNCATE audit_log,web_refresh_token")
                        for refresh in ['node-json','node-proto']:
                            digest=base64.urlsafe_b64encode(hashlib.sha256(refresh.encode()).digest()).decode().rstrip('=')
                            sql(url,f"INSERT INTO web_refresh_token(token_hash,user_email,expires_at) VALUES ('{digest}','a@example.com',to_timestamp({EXPIRY}))")
                    web=json.loads(subprocess.check_output([a.node,Path(__file__).resolve().parent/'connect-web-client/refresh.mjs',f'http://127.0.0.1:{gp}',f'http://127.0.0.1:{rp}',str(descriptor),expired],text=True))
                    for backend,url in zip(['go','rust'],urls):
                        current=rows(url);assert len(current)==2,current
                        expected=[]
                        for result in [r for r in web if r['backend']==backend]:
                            cookie=SimpleCookie();cookie.load(result['cookie']);digest=base64.urlsafe_b64encode(hashlib.sha256(cookie['refresh-token'].value.encode()).digest()).decode().rstrip('=')
                            expected.append(dict(hash=digest,email='a@example.com',expires_us=EXPIRY*1000000))
                        assert sorted(expected,key=lambda r:r['hash'])==current
                        assert sql(url,'SELECT count(*) FROM audit_log')=='0'
                    Path('benchmarks/results/refresh-web-cases.json').write_text(json.dumps(dict(calls=web,go_state=rows(urls[0]),rust_state=rows(urls[1])),indent=2)+'\n')

        finally:subprocess.run([pg_tool('pg_ctl'),'-D',str(pg),'-m','immediate','-w','stop'],check=True,stdout=subprocess.DEVNULL)
    assert diagnostics==12
    Path('benchmarks/results/refresh-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,cases=len(records),oracle='full Go app --ha (cold metadata reads)',connect_web_calls=12 if a.node else 0,parser_diagnostics_matched=diagnostics,parser_diagnostic_differences=0,services_cleaned=True,status='passed'),indent=2))
if __name__=='__main__':main()
