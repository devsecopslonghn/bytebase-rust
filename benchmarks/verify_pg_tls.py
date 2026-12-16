#!/usr/bin/env python3
"""Compare PostgreSQL, MySQL and MariaDB TLS previews and connection validation on disposable metadata databases."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
import http.client
from verify_login import PIN,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_org_read import OWNER
from verify_database_catalog import seed

from verify_project_create import snapshot

from verify_pg_preview import target

def request(port,method,req,headers):
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=15)
    try:
        conn.request("POST","/bytebase.v1.InstanceService/"+method,body=json.dumps(req),
                     headers={"Content-Type":"application/json","Connect-Protocol-Version":"1","User-Agent":"migration-fixture",**headers})
        response=conn.getresponse()
        return dict(status=response.status,body=json.loads(response.read()),
                    category=response.getheader("bytebase-connection-failure-category"))
    finally:
        conn.close()

def verify(urls,ports,number,ca,other_ca,identity=None,*,engine='POSTGRES'):
    if engine=='POSTGRES':
        seed(urls)
    else:
        assert engine in ('MYSQL','MARIADB')
    records=[]
    admin=dict(id='admin',type='ADMIN',host='127.0.0.1',port=number,username='preview',password='synthetic-pg-fixture',useSsl=True,verifyTlsCertificate=True,sslCa=ca)
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    if identity:
        admin.update(identity)
        if engine!='POSTGRES':
            admin['username']='clientcert'
    cases=[
        ('inline','ListInstanceDatabase',{},200),
        ('trusted','CreateInstance',{},200),
        ('invalid PEM','CreateInstance',dict(sslCa='not-pem'),400),
        ('untrusted','CreateInstance',dict(sslCa=other_ca),400),
        ('write','UpdateInstance',{},200),
        ('stored','ListInstanceDatabase',None,200),
    ]
    if identity:
        cases.extend([
            ("no client identity","CreateInstance",dict(sslKey="",sslCert=""),400),
            ("missing key","CreateInstance",dict(sslKey=""),400),
            ("missing cert","CreateInstance",dict(sslCert=""),400),
        ])
    elif engine=='POSTGRES':
        cases.extend([
            ("invalid hostname","CreateInstance",dict(host="localhost"),400),
            ("network","CreateInstance",dict(port="1"),400),
            ("missing database","CreateInstance",dict(database="not_created"),400),
        ])
    categories={"no client identity":"ssl_tls_failed","untrusted":"ssl_tls_failed","invalid hostname":"ssl_tls_failed",
                "network":"network_unreachable","missing database":"unknown"}
    if engine!='POSTGRES':
        # REQUIRE X509 rejects a missing client identity during SQL authentication.
        categories['no client identity']='auth_failed'
    for label,method,changes,status in cases:
        results=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            instance=dict(engine=engine,dataSources=[dict(admin,**(changes or {}))])
            if method=='CreateInstance':
                req=dict(instanceId='preview',instance=instance,validateOnly=True)
            elif method=='UpdateInstance':
                req=dict(instance=dict(instance,name='instances/shared'),updateMask='dataSources')
            else:
                req=dict(name='instances/shared')
                if changes is not None:req['instance']=instance
            reply=request(port,method,req,headers)
            audit=snapshot(url)['audit']
            assert reply['status']==status,(label,reply)
            assert '-----BEGIN' not in json.dumps([reply,audit])
            assert 'synthetic-pg-fixture' not in json.dumps([reply,audit])
            if label in categories:
                assert reply['category']==categories[label],(label,reply['category'])
                assert reply['body']['code']=='invalid_argument' and audit[0]['status']['code']==3
                assert 'failed to connect to database' in reply['body']['message']
                # Driver diagnostics vary. Check outcome, category and redaction separately.
                reply['body']['message']=audit[0]['status']['message']='<connection failure>'
            elif method=='ListInstanceDatabase':
                expected=['alpha','team db','zulu']
                if engine=='POSTGRES':
                    expected.insert(1,'postgres')
                assert reply['body']==dict(databases=expected)
            elif status==200:
                assert reply['body']['dataSources'][0]['sslCaSet']
            if label=='write':
                data=json.loads(sql(url,"SELECT metadata FROM instance WHERE resource_id='shared'"))['dataSources'][0]
                if identity:
                    assert data['obfuscatedSslCert'] and data['obfuscatedSslKey']
                    assert not any(k in data for k in ('sslKey','sslCert'))
                assert data['obfuscatedSslCa'] and data['obfuscatedPassword'] and 'sslCa' not in data
            results.append((reply,audit))
        assert results[0]==results[1],(label,results)
        records.append(dict(name=label,status=status,method=method,client_cert=bool(identity),category=reply["category"]))
    return records

def rotate(urls,ports,pg,other):
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    records=[]
    cert=(pg/'client.crt').read_text()
    key=(pg/'client.key').read_text()
    ca=(pg/'ca.pem').read_text()
    other_cert=(other/'client.crt').read_text()
    other_key=(other/'client.key').read_text()
    def check(label,mask,changes,status=200,preview=False):
        results=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            def stored():
                return json.loads(sql(url,"SELECT metadata FROM instance WHERE resource_id='shared'"))['dataSources'][0]
            before=stored()
            req=dict(name='instances/shared',dataSource=dict(id='admin',**changes),updateMask=mask,validateOnly=preview)
            reply=request(port,'UpdateDataSource',req,headers)
            audit=snapshot(url)['audit']
            after=stored()
            assert '-----BEGIN' not in json.dumps([reply,audit,after]),label
            assert reply['status']==status,(label,reply['status'])
            if status!=200 or preview:assert before==after,label
            if preview and status==200:assert not audit,label
            if label=='disable':
                assert not any(k.startswith('obfuscatedSsl') for k in after),label
            if label=='rotate':
                assert before['obfuscatedSslKey']!=after['obfuscatedSslKey']
            if label=='retain':
                assert all(before[k]==after[k] for k in ['obfuscatedSslKey','obfuscatedSslCert','obfuscatedSslCa'])
            if label=='mismatch':
                assert 'invalid ssl_cert or ssl_key PEM' in reply['body']['message']
                reply['body']['message']=audit[0]['status']['message']='<invalid certificate pair>'
            results.append((reply,audit,after))
        assert results[0]==results[1],label
        records.append(dict(name=label,status=status,method='UpdateDataSource',client_cert=True))
    check('retain','database',dict(database='team db'))
    check('preview stored pair','database',dict(database='alpha'),preview=True)
    check('missing key','sslKey',{},400)
    check('missing certificate','sslCert',{},400)
    check('mismatch','sslCert',dict(sslCert=other_cert),400)
    check('bad CA','sslCa',dict(sslCa='not-pem'),400)
    check('rotate','sslKey,sslCert',dict(sslCert=other_cert,sslKey=other_key))
    check('restore','sslCert,sslKey',dict(sslKey=key,sslCert=cert))
    check('clear identity','sslKey,sslCert',{})
    check('disable','useSsl',dict(useSsl=False))
    check('re-enable','sslCert,sslKey,sslCa,useSsl',dict(useSsl=True,sslCa=ca,sslKey=key,sslCert=cert))
    check('preview restored pair','database',dict(database='alpha'),preview=True)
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
    with tempfile.TemporaryDirectory(prefix='bb-pg-tls-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with target(root,tls=True) as number,servers(root,go,args.binary.resolve(),prefix='pg-tls') as (urls,port,rust):
            other=root/'other'
            other.mkdir()
            subprocess.run(['go','run',Path(__file__).parent/'fixtures/pg-tls/main.go',other],check=True)
            records=verify(urls,[port,rust],number,(root/'target/ca.pem').read_text(),(other/'ca.pem').read_text())
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/pg-tls.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


        mutual=root/'mutual'
        mutual.mkdir()
        with target(mutual,tls=True,client_cert=True) as number,servers(mutual,go,args.binary.resolve(),prefix='pg-mtls') as (urls,port,rust):
            pg=mutual/'target'
            identity=dict(sslCert=(pg/'client.crt').read_text(),sslKey=(pg/'client.key').read_text())
            records.extend(verify(urls,[port,rust],number,(pg/'ca.pem').read_text(),(other/'ca.pem').read_text(),identity))
            records.extend(rotate(urls,[port,rust],pg,other))
            web.extend(json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/pg-tls.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True)))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/pg-tls-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
