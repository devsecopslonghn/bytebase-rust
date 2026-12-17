#!/usr/bin/env python3
"""Compare instance data source changes, persisted rows and audits on disposable metadata databases."""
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

def state(url):
    return json.loads(sql(url,"SELECT json_agg(json_build_array(resource_id,project,deleted,environment,metadata) ORDER BY resource_id) FROM instance"))

def verify(urls,ports,license=None):
    seed(urls)
    records=[]
    shared='instances/shared'
    local='projects/alpha/instances/local'
    admin=dict(id='main',type='ADMIN',authenticationType='PASSWORD',host='127.0.0.1',port='1',username='a')
    reader=dict(id='reader',type='READ_ONLY',authenticationType='PASSWORD',host='127.0.0.1',port='1')
    for url in urls:
        sql(url,"UPDATE instance SET metadata=metadata || $v$"+json.dumps(dict(dataSources=[admin,reader]))+"$v$::jsonb WHERE resource_id IN ('shared','local')")
    def check(label,method='Update',name=shared,ds=admin,subject=OWNER,rest=False,mask='host',**flags):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        action=method+'DataSource'
        req=dict(name=name,**flags)
        if ds is not None:req['dataSource']=ds
        if method=='Update' and mask is not None:req['updateMask']=mask
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                path='/v1/'+name+':'+action[0].lower()+action[1:]
                if method=='Update':reply=rest_call(port,'PATCH',path+'?updateMask='+mask,ds,headers)
                else:reply=rest_call(port,'POST',path,dict(dataSource=ds),headers)
            else:reply=call(port,req,'','/bytebase.v1.InstanceService/'+action,headers)
            after=state(url)
            answers.append((reply,snapshot(url)['audit'],before!=after,after))
        a,audit,changed,_=answers[0]
        assert answers[0]==answers[1],(label,answers[0][:3],answers[1][:3])
        assert 'hidden-fixture' not in json.dumps(answers)
        if a['status']!=200:assert not changed,label
        if label=='credentials':assert changed and 'obfuscatedPassword' in json.dumps(answers[1][3])
        if label=='clear':assert 'obfuscatedPassword' not in json.dumps(answers[1][3])
        records.append(dict(name=label,reply=a,audit=audit,changed=changed))
    if license:
        for url in urls:
            sql(url,f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM';
                       UPDATE instance SET metadata=metadata || '{{"activation":true}}'::jsonb WHERE resource_id='shared'""")
        check('paid inactive',name=local,ds=reader)
        check('paid change',ds=dict(reader,username='paid'),mask='username')
        check('paid remove','Remove',ds=reader)
        check('paid add','Add',ds=dict(reader,password='hidden-fixture'))
        check('paid remove REST','Remove',ds=reader,rest=True)
        check('paid implicit',ds=reader,allowMissing=True)
        assert [r['reply']['status'] for r in records]==[403,200,200,200,200,200]
        return records
    check('anonymous',subject='')
    for method in ['Update','Add','Remove']:
        check('missing '+method,method,ds=None)
        check('denied '+method,method,subject=USER)
        check('deleted '+method,method,name='instances/retired',ds=reader)
        check('bad '+method,method,name='bad',ds=reader)
        check('foreign '+method,method,name='instances/foreign',ds=reader)
    check('no mask',mask=None)
    check('empty mask',mask='')
    check('unknown',mask='id')
    check('missing id',ds=dict(id='none'))
    check('RO update',ds=reader)
    check('credentials',ds=dict(admin,password='hidden-fixture',username='sample'),mask='username,password')
    check('port',ds=dict(admin,port='5432'),mask='port')
    check('clear',ds=dict(id='main'),mask='password,username')
    check('TLS',ds=dict(admin,useSsl=True,verifyTlsCertificate=True),mask='useSsl,verifyTlsCertificate')
    check('REST local',name=local,ds=dict(admin,host='localhost'),subject=USER,rest=True)
    check('remove admin','Remove')
    check('remove missing','Remove',ds=dict(id='none'))
    check('add admin','Add')
    check('duplicate','Add',ds=reader)
    check('second reader','Add',ds=dict(reader,id='second'))
    check('remove reader','Remove',ds=dict(id='reader',password='hidden-fixture'))
    check('REST remove local','Remove',name=local,ds=reader,subject=USER,rest=True)
    check('add empty id','Add',ds=dict(reader,id=''))
    check('add reader','Add',ds=reader)
    check('REST add local','Add',name=local,ds=reader,subject=USER,rest=True)
    check('allow missing',ds=reader,allowMissing=True)
    check('implicit admin',ds=dict(admin,id='other'),allowMissing=True)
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
    with tempfile.TemporaryDirectory(prefix='bb-instance-sources-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='instance-sources') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/instance-sources.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


        from verify_workspace_rotate import licensed_pair
        licensed=root/'licensed'
        licensed.mkdir()
        paid_go,paid_rust,key,plans=licensed_pair(source,licensed,plans=True)
        for plan in ('TEAM','ENTERPRISE'):
            data=root/plan
            data.mkdir()
            with servers(data,paid_go,paid_rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='instance-sources-'+plan) as (urls,p,q):
                records.extend(dict(r,plan=plan) for r in verify(urls,[p,q],plans[plan]))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/instance-sources-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
