#!/usr/bin/env python3
"""Compare database lookup and ordered batch lookup on disposable metadata databases."""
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

def verify(urls,ports):
    seed(urls)
    for url in urls:
        sql(url,"""UPDATE instance SET environment='prod',metadata='{"engine":"POSTGRES","title":"Shared PG","version":"16","dataSources":[{"type":"ADMIN","id":"main","host":"localhost","username":"tester","port":"5432","password":"fixture-private","sshPrivateKey":"fixture-private","sslCa":"fixture-private","sslKey":"fixture-private","sslCert":"fixture-private","useSsl":true}]}' WHERE resource_id='shared';
        UPDATE db SET metadata='{"lastSyncTime":"2025-01-01T00:00:00Z","release":"v1","labels":{"env":"demo"},"backupAvailable":true,"syncStatus":"SYNC_STATUS_FAILED","syncError":"offline"}' WHERE instance='shared' AND name='demo';
        UPDATE db SET environment='local-env' WHERE instance='local'""")
        private='fixture-private'
        sources=[
            dict(id='azure',type='ADMIN',authenticationType='AZURE_IAM',azureCredential=dict(clientId='client',tenantId='tenant',clientSecret=private)),
            dict(id='aws',type='READ_ONLY',authenticationType='AWS_RDS_IAM',awsCredential=dict(accessKeyId=private,secretAccessKey=private,sessionToken=private,roleArn=private)),
            dict(id='gcp',type='READ_ONLY',authenticationType='GOOGLE_CLOUD_SQL_IAM',gcpCredential=dict(content=private)),
            dict(id='vault',type='READ_ONLY',externalSecret=dict(secretType='VAULT_KV_V2',url='https://example.invalid',authType='TOKEN',token=private)),
            dict(id='role',type='READ_ONLY',externalSecret=dict(secretType='VAULT_KV_V2',authType='VAULT_APP_ROLE',appRole=dict(roleId=private,secretId=private,mountPath='path')))]
        sql(url,"UPDATE instance SET metadata=metadata || '"+json.dumps(dict(activation=True,dataSources=sources))+"'::jsonb WHERE resource_id='local'")
    records=[]
    shared='instances/shared/databases/demo'
    local='projects/alpha/instances/local/databases/demo'
    denied='instances/shared/databases/denied'
    def check(label,name=shared,*,subject=OWNER,parent=None,names=None,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        path='/bytebase.v1.DatabaseService/'
        if parent is None:
            path+='GetDatabase'
            req=dict(name=name)
            route='/v1/'+name
        else:
            from urllib.parse import urlencode
            path+='BatchGetDatabases'
            req=dict(parent=parent,names=names or [])
            route='/v1/'+parent+'/databases:batchGet?'+urlencode({'names':names or []},doseq=True)
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            reply=rest_call(port,'GET',route,None,headers) if rest else call(port,req,'',path,headers)
            assert 'fixture-private' not in json.dumps(reply)
            audit=sql(url,'SELECT count(*) FROM audit_log')
            answers.append((reply,audit))
        assert answers[0]==answers[1],(label,answers)
        reply,audit=answers[0]
        assert audit=='0'
        if label=='batch':
            assert [r['name'] for r in reply['body']['databases']]==[local,shared,local]
        if label=='local':
            assert reply['body']['instanceResource']['dataSources'][1]['awsCredential']=={}
        if label=='hidden':assert reply['status']==403
        if label=='batch forbidden':assert reply['status']==404 and 'databases' not in reply['body']
        records.append(dict(name=label,reply=reply))
    check('anonymous',subject='')
    check('bad','bad')
    check('shared')
    check('local',local)
    check('user',subject=USER)
    check('hidden',denied,subject=USER)
    check('archived',denied)
    check('deleted','instances/shared/databases/gone')
    check('retired','instances/retired/databases/demo')
    check('archived owner','projects/archived/instances/owned-archive/databases/demo')
    check('foreign','instances/foreign/databases/other')
    check('missing','instances/shared/databases/none')
    check('no owner','instances/local/databases/demo')
    check('wrong owner','projects/beta/instances/local/databases/demo')
    check('REST',rest=True)
    check('REST local',local,rest=True)
    check('anonymous batch',parent='-',names=[shared],subject='')
    check('bad parent',parent='wrong')
    check('empty',parent='-')
    check('batch',parent='-',names=[local,shared,local])
    check('batch bad id',parent='-',names=['bad'])
    check('batch forbidden',parent='-',names=[shared,denied],subject=USER)
    check('batch foreign',parent='-',names=['instances/foreign/databases/other'])
    check('batch missing',parent='-',names=[shared,shared+'x'])
    check('batch parent absent',parent='instances/none',names=[shared])
    check('batch parent project',parent='projects/alpha',names=[local,shared])
    check('batch wrong project',parent='projects/z',names=[shared])
    check('batch wrong instance',parent='instances/shared',names=[local])
    check('batch local parent',parent='projects/alpha/instances/local',names=[local])
    check('batch wrong owner',parent='projects/alpha/instances/local',names=[shared])
    check('batch REST',parent='instances/shared',names=[shared,shared],rest=True)
    check('batch REST local',parent='projects/alpha/instances/local',names=[local],rest=True)
    check('batch REST project',parent='projects/alpha',names=[local,shared],rest=True)
    check('batch unauthorized parent',parent='projects/archived',names=[shared],subject=USER)
    check('batch project mismatch',parent='projects/alpha',names=[denied])
    check('batch owner mismatch',parent='projects/alpha',names=['instances/local/databases/demo'])
    check('batch owner absent',parent='instances/local',names=[local])
    check('batch foreign parent',parent='instances/foreign',names=[local])
    check('batch deleted parent',parent='projects/archived/instances/owned-archive',names=[shared])
    check('batch archived',parent='-',names=[denied])
    check('bad project',parent='projects/missing',names=[shared])
    check('REST hidden',denied,subject=USER,rest=True)
    check('bad get','instance/foo/databases/bar')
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
    with tempfile.TemporaryDirectory(prefix='bb-database-read-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='database-read') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/database-read.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/database-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
