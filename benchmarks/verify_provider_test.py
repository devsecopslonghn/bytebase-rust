#!/usr/bin/env python3
"""Test provider configuration against loopback fixtures without starting login sessions."""
import argparse
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
from socketserver import ThreadingTCPServer
import subprocess
import tempfile
from threading import Thread
import time
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_oauth_login import Provider,CLIENT,SECRET,CODE
from verify_oidc_login import Issuer
import verify_ldap_login as directory

@contextmanager
def local(handler):
    cls=ThreadingTCPServer if handler==directory.Directory else ThreadingHTTPServer
    with cls(('127.0.0.1',0),handler) as server:
        server.mode='ok'
        server.basic=False
        server.events=[]
        server.base=f'http://127.0.0.1:{server.server_address[1]}'
        Thread(target=server.serve_forever,daemon=True).start()
        try:yield server
        finally:server.shutdown()


def verify(urls,ports,oauth,oidc,ldap,root,desc):
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    def compare(label,status=200,*,auth='a@example.com',rest=False,**req):
        headers={'Authorization':'Bearer '+jwt(auth)} if auth else {}
        path='/v1/idps/sample:test' if rest else '/bytebase.v1.IdentityProviderService/TestIdentityProvider'
        values=[]
        for port in ports:
            for s in (oauth,oidc,ldap):s.events=[]
            before=time.time()
            reply=call(port,req,'',path,headers)
            assert not reply['cookies'] and not any(raw in json.dumps(reply) for raw in (SECRET,CODE,directory.PASSWORD,directory.SECRET))
            claims=reply['body'].get('claims',{})
            if 'exp' in claims:
                expiration=float(claims.pop('exp'))
                assert before+298<expiration<time.time()+301
            values.append((reply,oauth.events,oidc.events,ldap.events))
        assert values[0]==values[1] and values[0][0]['status']==status,(label,values)
        records.append(dict(label=label,status=status,rest=rest))
        return values[0][0]['body']
    mutate('DELETE FROM audit_log')
    compare('anonymous',401,auth=None)
    compare('permission',403,auth='robot@service.bytebase.com')
    compare('missing',404)
    compare('external URL',400,identityProvider={})
    mutate("""UPDATE setting SET value='{"externalUrl":"https://workspace.example"}' WHERE name='WORKSPACE_PROFILE'""")
    compare('unsupported',400,identityProvider={})
    compare('validation',400,identityProvider=dict(title='x'*201))
    oauth.redirect='https://workspace.example/oauth/callback'
    oauth.claims=dict(profile=dict(email='a@example.com',name='Example'),phone='+14155552671',verified=True,roles=['dev','ops'])
    config=dict(clientId=CLIENT,clientSecret=SECRET,tokenUrl=oauth.base+'/token',userInfoUrl=oauth.base+'/me',authStyle='IN_PARAMS',
                fieldMapping=dict(identifier='profile.email',displayName='profile.name',phone='phone'))
    item=dict(name='idps/sample',type='OAUTH2',config=dict(oauth2Config=config))
    compare('missing oauth context',400,identityProvider=item)
    complete=dict(identityProvider=item,oauth2Context=dict(code=CODE))
    assert compare('oauth',**complete)['userInfo']['email']=='a@example.com'
    compare('rest oauth',rest=True,**complete)
    mutate(f"""INSERT INTO idp(resource_id,workspace,name,domain,type,config) VALUES
        ('sample','ws-a','Sample','example.com','OAUTH2','{json.dumps(config)}')""")
    config.pop('clientSecret')
    compare('stored configuration',**complete)
    # The Rust connection test requires fresh credentials after an endpoint change.
    changed=dict(config,userInfoUrl=oauth.base+'/changed')
    oauth.events=[]
    denied=call(ports[1],dict(complete,identityProvider=dict(item,config=dict(oauth2Config=changed))),
                '', '/bytebase.v1.IdentityProviderService/TestIdentityProvider',{'Authorization':'Bearer '+jwt()})
    assert denied['status']==400 and not oauth.events
    assert denied['body']['message']=='supply credentials when changing the provider connection'
    oidc.redirect='https://workspace.example/oidc/callback'
    oidc.algorithm='RS256'
    oidc.key=root/'issuer.pem'
    oidc.public=json.loads(subprocess.check_output(['node','-e',"""
        const crypto=require('crypto');
        const {privateKey,publicKey}=crypto.generateKeyPairSync('rsa',{modulusLength:2048});
        require('fs').writeFileSync(process.argv[1],privateKey.export({format:'pem',type:'pkcs8'}),{mode:0o600});
        console.log(JSON.stringify(publicKey.export({format:'jwk'})));
    """,oidc.key]))
    oidc.public.update(kid='test',alg='RS256',use='sig')
    oidc.claims={'sub':'fixture'}
    oidc_config=dict(issuer=oidc.base,clientId=CLIENT,clientSecret=SECRET,authStyle='IN_PARAMS',fieldMapping=dict(identifier='account.email',groups='org.teams'))
    issuer=dict(type='OIDC',config=dict(oidcConfig=oidc_config))
    compare('missing oidc context',400,identityProvider=issuer)
    oidc.mode='partial'
    compare('oidc',identityProvider=issuer,oidcContext=dict(code=CODE))
    ldap.username='Alice'
    ldap.protocol=''
    ldap.mode='connect-only'
    ldap_config=dict(host='127.0.0.1',port=ldap.server_address[1],bindDn=directory.SERVICE,bindPassword=directory.SECRET,
                 baseDn='dc=fixture',userFilter='(uid=%s)',fieldMapping=dict(identifier='mail',displayName='cn',phone='phone'))
    account=dict(type='LDAP',config=dict(ldapConfig=ldap_config))
    compare('directory connection',identityProvider=account)
    compare('incomplete directory input',400,identityProvider=account,ldapContext={'username':'Alice'})
    ldap.mode='mapping'
    compare('directory mapping',identityProvider=account,ldapContext=dict(username='Alice',password=directory.PASSWORD))
    web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/provider-test.mjs',
        *[f'http://127.0.0.1:{p}' for p in ports],desc],input=json.dumps(dict(token=jwt(),request=complete)),text=True))
    for url in urls:
        assert sql(url,'SELECT (SELECT count(*) FROM web_refresh_token)+(SELECT count(*) FROM audit_log)+(SELECT count(*) FROM login_attempt)')=='0'
    return records,web


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go-binary',type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/bytebase-rust'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-provider-test-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run(['go','build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        desc=auth_descriptor(source,'go',root)
        with servers(root,go,args.binary.resolve(),prefix='provider-test') as (urls,p,q),local(Provider) as oauth,local(Issuer) as oidc,local(directory.Directory) as ldap:
            records,web=verify(urls,[p,q],oauth,oidc,ldap,root,desc)
    summary=dict(rust_only_checks=1,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/provider-test-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
