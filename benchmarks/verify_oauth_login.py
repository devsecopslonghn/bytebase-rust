#!/usr/bin/env python3
"""Local OAuth2 issuer with isolated Go and Rust Login servers."""
import argparse
import base64
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import tempfile
from threading import Thread
import time
from urllib.parse import parse_qs,quote_plus

from verify_login import PIN, call, observe, servers, sql

CLIENT='fixture app+id'
SECRET='synthetic+secret&value'
CODE='synthetic redirect/code'
TOKEN='opaque-synthetic-access'


class Provider(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def respond(self,data,status=200,form=False):
        body=data.encode() if form else json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/x-www-form-urlencoded' if form else 'application/json')
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        values=parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
        expected={'grant_type':['authorization_code'],'redirect_uri':[self.server.redirect],'code':[CODE]}
        if self.server.basic:
            encoded=base64.b64encode((quote_plus(CLIENT)+':'+quote_plus(SECRET)).encode()).decode()
            assert self.headers['Authorization']=='Basic '+encoded
        else:
            expected.update(client_id=[CLIENT],client_secret=[SECRET])
            assert 'Authorization' not in self.headers
        assert self.path=='/token' and values==expected
        assert self.headers['Content-Type'].startswith('application/x-www-form-urlencoded')
        self.server.events.append('token')
        if self.server.mode=='denied':
            self.respond({'error':'invalid_grant'},400)
        elif self.server.mode=='no-token':
            self.respond({'token_type':'bearer'})
        elif self.server.mode=='form':
            self.respond('access_token='+TOKEN,form=True)
        else:
            self.respond(self.token_response())

    def token_response(self):
        return {'access_token':TOKEN,'token_type':'bearer'}

    def do_GET(self):
        assert self.path=='/me' and self.headers['Authorization']=='Bearer '+TOKEN
        self.server.events.append('userinfo')
        self.respond(self.server.claims,503 if self.server.mode=='offline' else 200)


def verify(urls,go_port,rust_port,server,saas):
    cases=[]
    def mutate(statement):
        for url in urls:
            sql(url,statement)
    base=f'http://127.0.0.1:{server.server_port}'
    server.redirect=('https://deployment.example/base' if saas else 'https://workspace.example')+'/oauth/callback'
    mutate("""UPDATE setting SET value='{"externalUrl":"https://workspace.example"}' WHERE name='WORKSPACE_PROFILE'""")
    def compare(mode,email,status,domain='login.example.com',basic=False,global_idp=False,created=False,phone='+14155552671'):
        scope='NULL' if global_idp else "'ws-a'"
        config=dict(clientId=CLIENT,clientSecret=SECRET,tokenUrl=base+'/token',userInfoUrl=base+'/me',
                    authStyle='IN_HEADER' if basic else 'IN_PARAMS',
                    fieldMapping=dict(identifier='profile.email',displayName='profile.name',phone='phone'))
        mutate(f"""DELETE FROM audit_log; DELETE FROM web_refresh_token; DELETE FROM idp;
          UPDATE principal SET profile='{{}}';
          INSERT INTO idp(resource_id,workspace,name,domain,type,config)
          VALUES ('sample',{scope},'Fixture','{domain}','OAUTH2','{json.dumps(config)}')""")
        server.mode=mode
        server.basic=basic
        server.claims=dict(profile=dict(email=email,name='External User'),phone=phone)
        request=dict(idpName='idps/sample',idpContext=dict(oauth2Context=dict(code=CODE)),web=True)
        if mode=='precedence':
            request.update(password='wrong',email='a@example.com')
        values=[]
        record=dict(name=mode,saas=saas,scope=scope,basic=basic)
        for side,port,url in zip(['go','rust'],[go_port,rust_port],urls):
            server.events=[]
            start=time.time()
            response=call(port,request,'https://dashboard.example')
            end=time.time()
            assert response['status']==status,(side,mode,response['body'])
            assert server.events==(['token'] if mode in ('denied','no-token') else ['token','userinfo'])
            ws='ws-a'
            if created:
                ws=sql(url,"SELECT resource_id FROM workspace WHERE resource_id NOT IN ('old','ws-a') ORDER BY created_at DESC LIMIT 1")
                assert len(ws)==16 and response['body']['user']['workspace']=='workspaces/'+ws
            raw,value=observe(url,response,request,'https://dashboard.example',start,end,workspace=ws)
            assert not any(secret in json.dumps(raw['state']['audit']) for secret in (SECRET,CODE,TOKEN))
            assert not raw['state']['attempts']
            if status!=200:
                assert not raw['sessions']
            if created:
                title=sql(url,f"SELECT payload->>'title' FROM workspace WHERE resource_id='{ws}'")
                assert title=='Default Workspace',title
                user=value['response']['body']['user']
                assert user['title']=='External User' and user['email']==email.lower()
                assert user.get('phone','')==(phone if phone.startswith('+') else '')
                assert sql(url,f"SELECT password_hash LIKE '$2a$10$%' FROM principal WHERE email='{email.lower()}'")=='t'
            for key in ['state','response','claims']:
                if key in value and saas:
                    for ident,alias in ids[side].items():
                        value[key]=json.loads(json.dumps(value[key]).replace(ident,alias))
            if created:
                ids[side][ws]='generated-'+mode
                value=json.loads(json.dumps(value).replace(ws,ids[side][ws]))
            record[side]=dict(events=server.events,observed=raw)
            values.append(value)
        left,right=values
        assert left==right,(mode,{k:[left.get(k),right.get(k)] for k in left if left[k]!=right.get(k)})
        cases.append(record)

    ids={'go':{},'rust':{}}
    if not saas:
        compare('denied','a@example.com',500)
        compare('no-token','a@example.com',500)
        compare('offline','a@example.com',500)
        compare('missing',None,400)
        compare('not-string',42,400)
        compare('invalid','alice',400,domain='')
        compare('new-enterprise','new@example.com',403)
        compare('new-team','new@example.com',403,domain='github.com')
        compare('existing','A@EXAMPLE.COM',200)
        compare('precedence','a@example.com',200)
        compare('basic','a@example.com',200,basic=True)
        compare('form','a@example.com',200)
        mutate("""CREATE FUNCTION reject_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic write failure'; END $$;
            CREATE TRIGGER reject_policy BEFORE UPDATE ON policy FOR EACH ROW EXECUTE FUNCTION reject_write()""")
        compare('membership-fault','b',500)
        assert all('users/b@example.com' not in sql(u,'SELECT payload FROM policy') for u in urls)
        mutate('DROP TRIGGER reject_policy ON policy')
        compare('domain','b',200)
        saved=sql(urls[0],"SELECT payload FROM policy WHERE type='IAM'")
        extra=json.loads(saved)
        extra['bindings'][0]['members'].extend(f'users/seat{i}@example.com' for i in range(18))
        mutate(f"UPDATE policy SET payload='{json.dumps(extra)}' WHERE type='IAM'")
        compare('reactivate-limit','deleted@example.com',429)
        mutate(f"UPDATE policy SET payload='{saved}' WHERE type='IAM'")
        mutate('CREATE TRIGGER reject_update BEFORE UPDATE OF deleted ON principal FOR EACH ROW EXECUTE FUNCTION reject_write()')
        compare('reactivate-fault','deleted@example.com',500)
        assert all(sql(u,"SELECT deleted FROM principal WHERE email='deleted@example.com'")=='t' for u in urls)
        mutate('DROP TRIGGER reject_update ON principal')
        compare('reactivate','deleted@example.com',200)
    else:
        compare('global-member','a@example.com',200,global_idp=True)
        compare('saas-scoped','b@example.com',200,basic=True)
        mutate("""CREATE FUNCTION reject_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic write failure'; END $$;
            CREATE TRIGGER reject_insert BEFORE INSERT ON principal FOR EACH ROW EXECUTE FUNCTION reject_write()""")
        compare('create-fault','First@Example.com',500,global_idp=True)
        assert all(sql(u,"SELECT count(*) FROM workspace WHERE NOT deleted")=='1' for u in urls)
        mutate('DROP TRIGGER reject_insert ON principal')
        compare('new-global','First@Example.com',200,global_idp=True,created=True)
        compare('new-invalid-phone','Second@Example.com',200,global_idp=True,created=True,phone='invalid')
    return cases


def run(provider,verify,label,deployments):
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
    with tempfile.TemporaryDirectory(prefix='bb-'+label+'-') as tmp, ThreadingHTTPServer(('127.0.0.1',0),provider) as server:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        thread=Thread(target=server.serve_forever)
        thread.start()
        try:
            for saas in deployments:
                prefix=label+'-login-'+('saas' if saas else 'self')
                data=root/prefix
                data.mkdir()
                external='https://Deployment.Example:443/base/' if saas else ''
                with servers(data,go,args.binary.resolve(),prefix=prefix,saas=saas,external=external) as params:
                    records.extend(verify(*params,server,saas))
        finally:
            server.shutdown()
            thread.join()
    Path(f'benchmarks/results/{label}-login-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    summary=json.dumps(dict(source=PIN,cases=len(records),oracle='full Go app --ha',issuer='loopback only',services_cleaned=True,status='passed'),indent=2)
    Path(f'benchmarks/results/{label}-login-summary.json').write_text(summary+'\n')
    print(summary)


if __name__=='__main__':
    run(Provider,verify,'oauth',[False,True])
