#!/usr/bin/env python3
"""Local SMTP and PostgreSQL differential for UserService reauthentication mail."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
from pathlib import Path
import re
from socketserver import ThreadingTCPServer
from verify_auth_info import fixture_tls
import subprocess
import tempfile
from threading import Thread
from verify_mail import SMTP
from verify_logout import auth_descriptor
from verify_login import PIN, SECRET, call, jwt, servers, sql, snapshot

EMAIL='a@example.com'


def verify(urls,go_port,rust_port,saas,smtp,setting):
    from verify_project_create import snapshot as audit_snapshot
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    def compare(label,status=200,*,name='users/a@example.com',auth=EMAIL,rest=False,count=0,parallel=1):
        mutate('DELETE FROM audit_log')
        results=[]
        for port,url in zip([go_port,rust_port],urls):
            smtp.messages.clear()
            headers={'Authorization':'Bearer '+jwt(auth)} if auth else {}
            path='/v1/'+name+':requestReauthCode' if rest else '/bytebase.v1.UserService/RequestReauthCode'
            req=dict(name='users/b@example.com' if rest else name)
            with ThreadPoolExecutor(max_workers=parallel) as pool:
                replies=list(pool.map(lambda _:call(port,req,'',path,headers),range(parallel)))
            assert all(r['status']==status and not r['cookies'] for r in replies),(label,replies)
            audit=audit_snapshot(url)['audit']
            state=snapshot(url)
            assert not state['attempts']
            assert len(smtp.messages)==count,(label,len(smtp.messages))
            mail=[]
            for commands,body in smtp.messages:
                code=re.search(r'verification code is: (\d{6})',body)[1]
                digest=hmac.new(SECRET.encode(),code.encode(),hashlib.sha256).hexdigest()
                assert [EMAIL,'REAUTH',digest] in state['codes']
                assert code not in json.dumps([replies,audit])
                assert sql(url,f"SELECT expires_at-last_sent_at=interval '10 minutes' FROM email_verification_code WHERE code_hash='{digest}'")=='t'
                mail.append([commands,body.replace(code,'<checked>')])
            if label=='delivery failure':
                # Rust deliberately omits SMTP server text from the response and audit.
                expected=('failed to send email: DATA command failed: 554 "synthetic failure"'
                          if port==go_port else 'failed to send email: SMTP status 554')
                assert replies[0]['body']['message']==audit[0]['status']['message']==expected
                assert not state['codes']
                replies[0]['body']['message']=audit[0]['status']['message']='SMTP 554'
            results.append((replies,audit,mail,[row[:2] for row in state['codes'] or []]))
        assert results[0]==results[1],(label,results)
        records.append(dict(saas=saas,label=label,status=status,parallel=parallel,rest=rest,messages=count))
    compare('anonymous',401,auth='')
    compare('long name',400,name='x'*261)
    compare('malformed',400,name='bad')
    compare('other',403,name='users/b@example.com')
    compare('machine',400,name='users/robot@service.bytebase.com',auth='robot@service.bytebase.com')
    if not saas:
        compare('self hosted',400)
        compare('REST self hosted',400,rest=True)
        return records
    compare('unconfigured',500)
    mutate(f"""INSERT INTO setting(workspace,name,value) VALUES ('ws-a','EMAIL','{json.dumps(setting)}')
          ON CONFLICT(workspace,name) DO UPDATE SET value=EXCLUDED.value""")
    mutate("""UPDATE principal SET mfa_config='{"otpSecret":"synthetic"}' WHERE email='a@example.com'""")
    compare('live MFA',400)
    mutate("""UPDATE principal SET mfa_config='{"tempOtpSecret":"synthetic"}' WHERE email='a@example.com'""")
    compare('pending enrollment',rest=True,count=1)
    compare('cooldown')
    mutate('DELETE FROM email_verification_code')
    smtp.fail=True
    compare('delivery failure',500)
    smtp.fail=False
    compare('concurrent resend',parallel=4,count=1)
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
    web=[]
    with tempfile.TemporaryDirectory(prefix='bb-reauth-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        desc=auth_descriptor(source,args.go,root)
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
                    prefix='reauth-'+('saas' if saas else 'self')
                    data=root/prefix
                    data.mkdir()
                    with servers(data,go,args.binary.resolve(),prefix=prefix,saas=saas,fixture_env=env) as params:
                        records.extend(verify(*params,saas,smtp,setting))
                        if saas:
                            urls,port,rust=params
                            for url in urls:sql(url,'DELETE FROM email_verification_code')
                            smtp.messages.clear()
                            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/reauth.mjs',
                                f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
                            assert len(web)==4 and len(smtp.messages)==2
            finally:
                smtp.shutdown()
                thread.join()
    Path('benchmarks/results/reauth-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    summary=json.dumps(dict(source=PIN,web_calls=len(web),cases=len(records),oracle='full Go app --ha',smtp='loopback',smtp_difference='Rust omits upstream error text on DATA rejection',
        services_cleaned=True,status='passed'),indent=2)
    Path('benchmarks/results/reauth-summary.json').write_text(summary+'\n')
    print(summary)


if __name__=='__main__':
    main()
