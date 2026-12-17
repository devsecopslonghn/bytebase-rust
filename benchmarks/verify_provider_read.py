#!/usr/bin/env python3
"""IAM-scoped provider projections against pinned Go and isolated PostgreSQL."""
import argparse
from collections import Counter
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import tempfile
from threading import Thread
from urllib.parse import urlencode
from verify_auth_info import Discovery
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call


def verify(urls,ports,saas,discovery):
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    def compare(label,status=200,*,name=None,auth='a@example.com',rest=False,parent='workspaces/ws-a',scoped=False):
        method='GetIdentityProvider' if name is not None else 'ListIdentityProviders'
        req=dict(name=name) if name is not None else dict(parent=parent)
        headers={'Authorization':'Bearer '+jwt(auth)} if auth else {}
        results=[]
        for port in ports:
            if rest:
                path=name if name else parent+'/idps' if scoped else 'idps?'+urlencode(req)
                reply=rest_call(port,'GET','/v1/'+path,None,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.IdentityProviderService/'+method,headers)
            assert 'hidden-fixture' not in json.dumps(reply)
            assert not reply['cookies']
            results.append(reply)
        assert results[0]==results[1] and results[0]['status']==status,(label,results)
        records.append(dict(saas=saas,label=label,method=method,rest=rest,status=status))
        return results[0]['body']
    mutate("""DELETE FROM audit_log;
        INSERT INTO idp(resource_id,workspace,name,domain,type,config) VALUES
        ('global',NULL,'Global','hidden-fixture','OAUTH2','{}'),
        ('foreign','old','Outside','hidden-fixture','OAUTH2','{}')""")
    compare('empty')
    compare('anonymous',401,auth=None)
    compare('missing parent',400,parent='')
    compare('invalid prefix',400,parent='projects/p')
    compare('invalid path',400,parent='workspaces/ws-a/nested')
    compare('workspace mismatch',403,parent='workspaces/old')
    compare('denied list',403,auth='robot@service.bytebase.com')
    compare('denied get',403,auth='robot@service.bytebase.com',name='idps/local')
    compare('foreign',404,name='idps/foreign')
    compare('global',404,name='idps/global')
    compare('wrong prefix',400,name='roles/example')
    compare('malformed name',400,name='bad')
    compare('missing',404,name='idps/missing')
    mutate("""INSERT INTO idp(resource_id,workspace,name,domain,type,config) VALUES
        ('oauth','ws-a','OAuth','example.com','OAUTH2','{"authUrl":"https://example.invalid/start","tokenUrl":"https://example.invalid/token","userInfoUrl":"https://example.invalid/info","clientId":"client","clientSecret":"hidden-fixture","scopes":["email","openid"],"fieldMapping":{"identifier":"email","displayName":"name","groups":"group","phone":"phone"},"authStyle":"IN_HEADER"}'),
        ('ldap','ws-a','Directory','example.org','LDAP','{"host":"ldap.example.invalid","port":636,"bindDn":"admin","bindPassword":"hidden-fixture","baseDn":"dc=test","userFilter":"(uid=*)","securityProtocol":"LDAPS","fieldMapping":{"identifier":"uid"}}')""")
    for key in ('oauth','ldap'):
        assert compare(key,name='idps/'+key)==compare('rest '+key,name='idps/'+key,rest=True)
    issuer='http://127.0.0.1:'+str(discovery.server_port)
    config=dict(issuer=issuer+'/ok',clientId='test',clientSecret='hidden-fixture',scopes=['openid'],fieldMapping={'identifier':'sub'},authStyle='IN_PARAMS')
    mutate(f"""INSERT INTO idp(resource_id,workspace,name,domain,type,config) VALUES
        ('issuer','ws-a','Issuer','example.net','OIDC','{json.dumps(config)}')""")
    body=compare('discovery',name='idps/issuer')
    assert body['config']['oidcConfig']['authEndpoint']=='https://public.example/authorize'
    full=compare('all')
    assert [p['name'] for p in full['identityProviders']]==['idps/issuer','idps/ldap','idps/oauth']
    assert compare('query parent',rest=True)==full
    assert compare('path parent',rest=True,scoped=True)==full
    config['issuer']=issuer+'/bad'
    mutate(f"""UPDATE idp SET config='{json.dumps(config)}' WHERE resource_id='issuer'""")
    assert 'authEndpoint' not in compare('invalid discovery',name='idps/issuer')['config']['oidcConfig']
    assert all(sql(url,'SELECT count(*) FROM audit_log')=='0' for url in urls)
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
    with tempfile.TemporaryDirectory(prefix='bb-provider-read-') as tmp:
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
            with servers(data,go,args.binary.resolve(),prefix='provider-read-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas,discovery))
                runs=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/provider-read.mjs',
                    f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
                web.extend(dict(saas=saas,**result) for result in runs)
                assert all(sql(url,'SELECT count(*) FROM audit_log')=='0' for url in urls)
    summary=dict(web_calls=len(web)*2,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/provider-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    with ThreadingHTTPServer(("127.0.0.1",0),Discovery) as discovery:
        discovery.requests=Counter()
        Thread(target=discovery.serve_forever,daemon=True).start()
        try:main()
        finally:discovery.shutdown()
