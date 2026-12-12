#!/usr/bin/env python3
"""Local SMTP and PostgreSQL differential for AuthService email-code delivery."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
from pathlib import Path
import re
from socketserver import ThreadingTCPServer, StreamRequestHandler
from verify_auth_info import fixture_tls
import subprocess
import tempfile
from threading import Thread
import time
from verify_login import PIN, SECRET, call, jwt, servers, sql, snapshot

EMAIL='a@example.com'
WS='workspaces/ws-a'
LOGIN='SendEmailLoginCode'
RESET='RequestPasswordReset'


class SMTP(StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(6)
        def tls():
            self.connection=self.server.context.wrap_socket(self.connection,server_side=True)
            self.rfile=self.connection.makefile('rb')
            self.wfile=self.connection.makefile('wb',buffering=0)
        def send(line):
            self.wfile.write(line.encode()+b'\r\n')
        def read():
            return self.rfile.readline(16384).rstrip(b'\r\n')
        if self.server.implicit:tls()
        send('220 local')
        commands=[]
        while raw:=read():
            cmd=raw.decode()
            if cmd.startswith('EHLO'):
                if self.server.legacy:
                    send('500 no extensions')
                    continue
                send('250-local\r\n250-8BITMIME\r\n250-STARTTLS\r\n250 AUTH LOGIN PLAIN CRAM-MD5')
            elif cmd.startswith('HELO '):send('250 local')
            elif cmd=='STARTTLS':
                send('220 ready')
                tls()
            elif cmd.startswith('AUTH '):
                mechanism=cmd.split()[1]
                commands.append(mechanism)
                if mechanism=='PLAIN':
                    assert base64.b64decode(raw.split()[2])==b'\0fixture\0local-only'
                elif mechanism=='LOGIN':
                    for prompt,value in [('Username:','fixture'),('Password:','local-only')]:
                        send('334 '+base64.b64encode(prompt.encode()).decode())
                        assert base64.b64decode(read())==value.encode()
                elif mechanism=='CRAM-MD5':
                    send('334 '+base64.b64encode(b'local-test').decode())
                    assert base64.b64decode(read())==b'fixture '+hmac.new(b'local-only',b'local-test',hashlib.md5).hexdigest().encode()
                else:raise AssertionError(mechanism)
                send('235 OK')
            elif cmd.startswith(('MAIL FROM:','RCPT TO:')):
                commands.append(cmd)
                send('250 OK')
            elif cmd=='DATA':
                if self.server.fail:
                    send('554 synthetic failure')
                    return
                send('354 send')
                lines=[]
                while True:
                    line=self.rfile.readline(16384)
                    if line==b'.\r\n':break
                    assert line
                    lines.append(line)
                self.server.messages.append((commands,b''.join(lines).decode()))
                send('250 received')
            elif cmd=='QUIT':
                send('221 bye')
                return
            else:raise AssertionError('unexpected SMTP command')


def verify(urls,go_port,rust_port,saas,smtp,setting):
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    def configure(value):
        mutate(f"""INSERT INTO setting(workspace,name,value) VALUES ('ws-a','EMAIL','{json.dumps(value)}')
          ON CONFLICT(workspace,name) DO UPDATE SET value=EXCLUDED.value""")
    def compare(name,method,status,email=EMAIL,ws=WS,count=0,audit=False,rest=False,parallel=1,caller=False):
        mutate('DELETE FROM audit_log')
        req=dict(email=email)
        if ws is not None:req['workspace']=ws
        path='/bytebase.v1.AuthService/'+method
        route='/v1/auth:'+method[0].lower()+method[1:] if rest else path
        values=[]
        for side,port,url in zip(['go','rust'],[go_port,rust_port],urls):
            smtp.messages.clear()
            headers={'Authorization':'Bearer '+jwt()} if caller else {}
            def invoke(_):return call(port,req,'https://example.com',route,headers)
            start=time.time()
            with ThreadPoolExecutor(max_workers=parallel) as pool:
                results=list(pool.map(invoke,range(parallel)))
            end=time.time()
            assert all(r['status']==status and not r['cookies'] for r in results),(side,name,results)
            assert len(smtp.messages)==count,(side,name,len(smtp.messages),results)
            state=snapshot(url)
            rows=state['audit'] or []
            assert len(rows)==parallel*int(audit),(side,name,rows)
            for row in rows:
                payload=row['payload']
                assert row['workspace']=='ws-a' and payload['method']==path
                assert 0<=float(payload.pop('latency').removesuffix('s'))<=end-start+.01
                for key in ['request','response']:
                    if key in payload:payload[key]=json.loads(payload[key])
                if rest:
                    agent=payload['requestMetadata'].pop('callerSuppliedUserAgent')
                    assert agent==('grpc-go/1.85.1' if side=='go' else 'migration-fixture')
            messages=[]
            codes=state['codes'] or []
            for commands,body in smtp.messages:
                code=re.search(r'code is: (\d{6})',body)[1]
                assert code not in json.dumps(rows) and code not in json.dumps(results)
                digest=hmac.new(SECRET.encode(),code.encode(),hashlib.sha256).hexdigest()
                purpose='LOGIN' if method==LOGIN else 'PASSWORD_RESET'
                assert [email.strip().lower(),purpose,digest] in codes
                assert sql(url,f"SELECT expires_at-last_sent_at=interval '10 minutes' FROM email_verification_code WHERE code_hash='{digest}'")=='t'
                messages.append([commands,body.replace(code,'<checked>')])
                if name=='redeem-login':
                    check=call(port,dict(email=EMAIL,emailCode=code),'https://example.com')
                    assert check['status']==200 and check['body']['user']['email']==EMAIL
                elif name=='redeem-reset':
                    check=call(port,dict(email=EMAIL,code=code,newPassword='new-fixture-password'),
                        'https://example.com','/bytebase.v1.AuthService/ResetPassword')
                    assert check['status']==200
                if name.startswith('redeem-'):
                    assert sql(url,f"SELECT count(*) FROM email_verification_code WHERE code_hash='{digest}'")=='0'

            if name=='delivery-failure':
                for r in results:
                    assert r['body']['message'].startswith('failed to send email:')
                    r['body']['message']='<delivery failure>'
                for row in rows:row['payload']['status']['message']='<delivery failure>'
            values.append(dict(results=results,attempts=state['attempts'],audit=rows,
                codes=[c[:2] for c in codes],messages=messages))
        assert values[0]==values[1],(name,values)
        records.append(dict(name=name,saas=saas,matched=values[0]))
    for method in [LOGIN,RESET]:
        compare('required',method,400,email='')
        compare('bad-workspace',method,400,ws='bad')
        compare('long-email',method,400,email='x'*255)
        compare('long-workspace',method,400,ws='x'*257)
    compare('silent-unconfigured',RESET,200,audit=True)
    compare('disabled',LOGIN,400,audit=True)
    configure(setting)
    mutate("""UPDATE setting SET value='{"allowEmailCodeSignin":true}' WHERE name='WORKSPACE_PROFILE'""")
    compare('bad-email',LOGIN,400,email='bad')
    compare('unknown-reset',RESET,200,email='nobody@example.com',caller=True)
    compare('deleted-reset',RESET,200,email='deleted@example.com')
    compare('machine-reset',RESET,200,email='robot@service.bytebase.com')
    compare('reset',RESET,200,email=' A@EXAMPLE.COM ',count=1,audit=True,rest=True)
    compare('reset-cooldown',RESET,200,audit=True)
    compare('concurrent-login',LOGIN,200,count=1,audit=True,parallel=4)
    compare('login-cooldown',LOGIN,200,audit=True,caller=True)
    compare('new-login',LOGIN,200,email='fresh@example.com',count=1,rest=True)
    compare('environment-reset',RESET,200,email='b@example.com',ws=None,count=1)
    compare('environment-login',LOGIN,200 if saas else 400,email='env@example.com',ws=None,count=int(saas))
    mutate("UPDATE login_attempt SET attempts=1000 WHERE kind='EMAIL_CODE_SEND'")
    compare('exhausted',LOGIN,429,audit=True)
    mutate("UPDATE login_attempt SET last_attempt_at=now()-interval '2 hours';DELETE FROM email_verification_code")
    smtp.fail=True
    compare('delivery-failure',LOGIN,500,audit=True)
    compare('silent-failure',RESET,200,audit=True)
    smtp.fail=False
    compare('retry',LOGIN,200,count=1,audit=True)
    for auth,mode in [('LOGIN','STARTTLS'),('PLAIN','SSL_TLS'),('CRAM_MD5','ENCRYPTION_NONE')]:
        smtp.implicit=mode=='SSL_TLS'
        configure({**setting,'smtp':dict(setting['smtp'],authentication=auth,username='fixture',password='local-only',encryption=mode)})
        mutate("UPDATE email_verification_code SET last_sent_at=now()-interval '61 seconds'")
        compare(auth,LOGIN,200,count=1,audit=True)
    smtp.implicit=False
    configure(setting)
    smtp.legacy=True
    mutate('DELETE FROM email_verification_code')
    compare('legacy',LOGIN,200,count=1,audit=True)
    smtp.legacy=False
    mutate('DELETE FROM email_verification_code')
    compare('redeem-reset',RESET,200,count=1,audit=True)
    compare('redeem-login',LOGIN,200,count=1,audit=True)
    configure({})
    mutate('DELETE FROM email_verification_code')
    compare('unsupported',LOGIN,500,audit=True)
    compare('unsupported-cooldown',LOGIN,200,audit=True)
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
    with tempfile.TemporaryDirectory(prefix='bb-mail-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        cert=root/"cert.pem"
        with ThreadingTCPServer(('127.0.0.1',0),SMTP) as smtp:
            smtp.context=fixture_tls(root,args.go,cert)
            smtp.messages=[]
            smtp.implicit=smtp.fail=smtp.legacy=False
            setting={'type':'SMTP','from':'fixture@example.com','fromName':'Mã thử',
                     'smtp':dict(host='127.0.0.1',port=smtp.server_address[1],authentication='AUTHENTICATION_NONE')}
            env=dict(SSL_CERT_FILE=str(cert),EMAIL_CONFIG=json.dumps(setting))
            thread=Thread(target=smtp.serve_forever)
            thread.start()
            try:
                for saas in [False,True]:
                    prefix='mail-'+('saas' if saas else 'self')
                    data=root/prefix
                    data.mkdir()
                    with servers(data,go,args.binary.resolve(),prefix=prefix,saas=saas,fixture_env=env) as params:
                        records.extend(verify(*params,saas,smtp,setting))
            finally:
                smtp.shutdown()
                thread.join()
    Path('benchmarks/results/mail-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    summary=json.dumps(dict(source=PIN,cases=len(records),oracle='full Go app --ha',smtp='loopback',
        services_cleaned=True,status='passed'),indent=2)
    Path('benchmarks/results/mail-summary.json').write_text(summary+'\n')
    print(summary)


if __name__=='__main__':
    main()
