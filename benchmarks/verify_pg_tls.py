#!/usr/bin/env python3
"""Compare PostgreSQL database previews and connection validation on disposable metadata databases."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_database_catalog import seed

from verify_project_create import snapshot

from verify_pg_preview import target

def verify(urls,ports,number,ca,other_ca):
    seed(urls)
    records=[]
    admin=dict(id='admin',type='ADMIN',host='127.0.0.1',port=number,username='preview',password='synthetic-pg-fixture',useSsl=True,verifyTlsCertificate=True,sslCa=ca)
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    for label,method,changes,status in [
        ('inline','ListInstanceDatabase',{},200),
        ('trusted','CreateInstance',{},200),
        ('invalid PEM','CreateInstance',dict(sslCa='not-pem'),400),
        ('untrusted','CreateInstance',dict(sslCa=other_ca),400),
        ('write','UpdateInstance',{},200),
        ('stored','ListInstanceDatabase',None,200),
    ]:
        results=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            instance=dict(engine='POSTGRES',dataSources=[dict(admin,**(changes or {}))])
            if method=='CreateInstance':
                req=dict(instanceId='preview',instance=instance,validateOnly=True)
            elif method=='UpdateInstance':
                req=dict(instance=dict(instance,name='instances/shared'),updateMask='dataSources')
            else:
                req=dict(name='instances/shared')
                if changes is not None:req['instance']=instance
            reply=call(port,req,'','/bytebase.v1.InstanceService/'+method,headers)
            audit=snapshot(url)['audit']
            assert reply['status']==status,(label,reply)
            assert 'BEGIN CERTIFICATE' not in json.dumps([reply,audit])
            assert 'synthetic-pg-fixture' not in json.dumps([reply,audit])
            if label=='untrusted':
                assert reply['body']['code']=='invalid_argument' and audit[0]['status']['code']==3
                assert 'failed to connect to database' in reply['body']['message']
                # Driver diagnostics vary. Check outcome, category and redaction separately.
                reply['body']['message']=audit[0]['status']['message']='<connection failure>'
            elif method=='ListInstanceDatabase':
                assert reply['body']==dict(databases=['alpha','postgres','team db','zulu'])
            elif status==200:
                assert reply['body']['dataSources'][0]['sslCaSet']
            if label=='write':
                data=json.loads(sql(url,"SELECT metadata FROM instance WHERE resource_id='shared'"))['dataSources'][0]
                assert data['obfuscatedSslCa'] and data['obfuscatedPassword'] and 'sslCa' not in data
            results.append((reply,audit))
        assert results[0]==results[1],(label,results)
        records.append(dict(name=label,status=status,method=method))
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


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/pg-tls-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
