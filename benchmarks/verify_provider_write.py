#!/usr/bin/env python3
"""Licensed and free provider mutations on isolated metadata databases."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_workspace_rotate import licensed_pair
from verify_roles import rest_call
from urllib.parse import urlencode


def state(url):
    rows=json.loads(sql(url,"""SELECT json_agg(json_build_array(workspace,resource_id,name,domain,type,config)
        ORDER BY resource_id) FROM idp"""))
    for row in rows or []:
        for field in ['clientSecret','bindPassword']:
            if field in row[-1]:
                assert row[-1][field] in ('hidden-fixture','hidden-replacement')
                row[-1][field]=row[-1][field]=='hidden-replacement'
    return rows


def verify(urls,ports,license=None):
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    if license:
        mutate(f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
    mutate("""INSERT INTO idp(resource_id,workspace,name,domain,type,config) VALUES
        ('foreign','old','Other','example.net','LDAP','{"fieldMapping":{"identifier":"uid"}}'),
        ('local','ws-a','Local','example.com','OAUTH2','{"fieldMapping":{"identifier":"email"}}');
        INSERT INTO role(resource_id,workspace,name,description,permissions) VALUES
        ('updater','ws-a','Updater','','{"permissions":["bb.identityProviders.update"]}');
        UPDATE policy SET payload=jsonb_set(payload,'{bindings,1}','{"role":"roles/updater","members":["serviceAccounts/robot@service.bytebase.com"]}') WHERE type='IAM'""")
    def compare(label,op,status=200,*,auth='a@example.com',rest=False,**req):
        mutate('DELETE FROM audit_log')
        results=[]
        headers={'Authorization':'Bearer '+jwt(auth)} if auth else {}
        for url,port in zip(urls,ports):
            before=state(url)
            if rest:
                body=req.get('identityProvider')
                path={'Create':'idps','Update':(body or {}).get('name'),'Delete':req.get('name')}[op]
                query=urlencode({k:v for k,v in req.items() if k not in ('name','identityProvider')})
                reply=rest_call(port,{'Create':'POST','Update':'PATCH','Delete':'DELETE'}[op],'/v1/'+path+'?'+query,body,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.IdentityProviderService/'+op+'IdentityProvider',headers)
            assert "hidden-" not in json.dumps(reply)
            after=state(url)
            if status!=200 or req.get("validateOnly"):assert before==after,label
            results.append((reply,snapshot(url)['audit'],after))
        left,right=results
        assert left[0]==right[0] and left[0]['status']==status,(label,left[0],right[0])
        assert left[1]==right[1],(label,left[1],right[1])
        assert left[2]==right[2],(label,left[2],right[2])
        records.append(dict(label=label,method=op,licensed=bool(license),status=status,rest=rest))
        return left[0]['body']
    name='idps/demo'
    robot='robot@service.bytebase.com'
    config=dict(authUrl='https://example.invalid/start',clientId='client',clientSecret='hidden-fixture',fieldMapping=dict(identifier='email'))
    item=dict(title='Demo',domain='example.com',type='OAUTH2',config=dict(oauth2Config=config))
    create=dict(identityProviderId='demo',identityProvider=item)
    patch=dict(identityProvider=dict(item,name=name),updateMask='title')
    compare('anonymous','Create',401,auth=None,**create)
    compare('denied','Create',403,auth=robot,**create)
    compare('title length','Create',400,**dict(create,identityProvider=dict(item,title='x'*201)))
    compare('create permission for upsert','Update',403,auth=robot,allowMissing=True,**patch)
    compare('missing input','Update',400,updateMask='domain')
    compare('missing mask','Update',400,identityProvider=item)
    compare('foreign','Delete',404,name='idps/foreign')
    compare('remove','Delete',name='idps/local')
    compare('missing','Delete',404,name='idps/local')
    if not license:
        compare('enterprise required','Create',403,**create)
        compare('team required','Create',403,**dict(create,identityProvider=dict(item,domain='github.com')))
        compare('update license','Update',403,**patch)
        return records
    compare('external URL','Create',400,**create)
    mutate("""UPDATE setting SET value='{"externalUrl":"https://example.invalid"}' WHERE name='WORKSPACE_PROFILE'""")
    compare('invalid id','Create',400,**dict(create,identityProviderId='Bad'))
    compare('uppercase domain','Create',400,**dict(create,identityProvider=dict(item,domain='Example.com')))
    compare('config mismatch','Create',400,**dict(create,identityProvider=dict(item,type='OIDC')))
    compare('missing config','Create',400,**dict(create,identityProvider=dict(item,config={})))
    compare('failed validation','Create',400,**dict(create,identityProviderId='Bad',validateOnly=True))
    compare('validation only','Create',rest=True,validateOnly=True,**create)
    compare('create','Create',**create)
    compare('duplicate','Create',409,**create)
    compare('unknown mask','Update',500,**dict(patch,updateMask='type'))
    compare('foreign update','Update',404,identityProvider=dict(item,name='idps/foreign'),updateMask='title')
    compare('missing update','Update',404,identityProvider=dict(item,name='idps/other'),updateMask='title')
    compare('upsert','Update',allowMissing=True,identityProvider=dict(item,name='idps/other'),updateMask='title')
    compare('domain','Update',400,identityProvider=dict(item,name=name,domain='Example.com'),updateMask='domain')
    compare('title','Update',rest=True,identityProvider=dict(name=name,title='Changed'),updateMask='title')
    compare('retain oauth','Update',identityProvider=dict(name=name,config=dict(oauth2Config=dict(config,clientSecret=''))),updateMask='config')
    compare('replace oauth','Update',identityProvider=dict(name=name,config=dict(oauth2Config=dict(config,clientSecret='hidden-replacement'))),updateMask='config')
    compare('wrong config','Update',400,identityProvider=dict(name=name,config=dict(ldapConfig=dict(host='x',fieldMapping={}))),updateMask='config')
    ldap=dict(host='directory.example.invalid',bindPassword='hidden-fixture',fieldMapping=dict(identifier='uid'))
    compare('create directory','Create',rest=True,identityProviderId='directory',identityProvider=dict(type='LDAP',config=dict(ldapConfig=ldap)))
    compare('retain bind password','Update',identityProvider=dict(name='idps/directory',config=dict(ldapConfig=dict(ldap,bindPassword=''))),updateMask='config')
    compare('REST delete','Delete',rest=True,name=name)
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go-binary',type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/bytebase-rust'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-provider-write-') as tmp:
        root=Path(tmp)
        original=args.go_binary or root/'original'
        if not args.go_binary:
            subprocess.run(['go','build','-p=4','-ldflags=-w -s','-o',original,'./backend/bin/server/main.go'],cwd=source,check=True)
        free=root/'free'
        free.mkdir()
        with servers(free,original.resolve(),args.binary.resolve(),prefix='provider-write-free') as (urls,p,q):
            records=verify(urls,[p,q])
        go,rust,key,license=licensed_pair(source,root)
        desc=auth_descriptor(source,'go',root)
        paid=root/'paid'
        paid.mkdir()
        with servers(paid,go,rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='provider-write-paid') as (urls,p,q):
            records.extend(verify(urls,[p,q],license))
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/provider-write.mjs',
                f'http://127.0.0.1:{p}',f'http://127.0.0.1:{q}',desc],input=jwt(),text=True))
            assert state(urls[0])==state(urls[1])
    summary=dict(web_calls=len(web)*3,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/provider-write-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
