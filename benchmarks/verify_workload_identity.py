#!/usr/bin/env python3
"""Paired workload identity lifecycle, configuration, IAM and filtered pagination."""
import argparse
import http.client
from urllib.parse import urlencode
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from datetime import datetime


def rest_call(port,method,req,headers):
    verb={'Get':'GET','List':'GET','Update':'PATCH','Create':'POST','Delete':'DELETE','Undelete':'POST'}[method]
    body=req.get('workloadIdentity',{})
    name=req.get('name',body.get('name'))
    resource=req['parent']+'/workloadIdentities' if 'parent' in req else name
    query=urlencode({k:v for k,v in req.items() if k not in ('name','parent','workloadIdentity')})
    path='/v1/'+resource+(':undelete' if method=='Undelete' else '')+'?'+query
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
    try:
        conn.request(verb,path,json.dumps(body) if verb in ('POST','PATCH') else None,dict(headers,**{'Content-Type':'application/json'}))
        r=conn.getresponse()
        return dict(status=r.status,body=json.loads(r.read()),cookies=r.headers.get_all('Set-Cookie',[]))
    finally:
        conn.close()


def verify(urls,ports,saas):
    records=[]
    def mutate(statement):
        for url in urls:
            sql(url,statement)
    mutate("""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','test','T');
        UPDATE policy SET payload=jsonb_set(payload,'{bindings,1}','{"role":"roles/workspaceMember","members":["users/b@example.com"]}') WHERE type='IAM';
        INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES ('ws-a','PROJECT','projects/test','IAM','{"bindings":[{"role":"roles/projectOwner","members":["users/b@example.com"]}]}')""")
    def compare(label,method,status=200,*,auth='a@example.com',rest=False,**req):
        mutate('DELETE FROM audit_log')
        results=[]
        for url,port in zip(urls,ports):
            headers={'Authorization':'Bearer '+jwt(auth)} if auth else {}
            path='/bytebase.v1.WorkloadIdentityService/'+method+('WorkloadIdentities' if method=='List' else 'WorkloadIdentity')
            reply=rest_call(port,method,req,headers) if rest else call(port,req,'',path,headers)
            audit=snapshot(url)['audit']
            body=reply['body']
            times=json.loads(sql(url,"SELECT coalesce(json_object_agg(email,created_at),'{}') FROM workload_identity"))
            def normalize(account):
                if 'email' in account:
                    created=datetime.fromisoformat(account.pop('createTime').replace('Z','+00:00'))
                    assert created==datetime.fromisoformat(times[account['email']])
            if reply['status']==200:
                if method=='List':
                    for item in body.get('workloadIdentities',[]):normalize(item)
                elif method!='Delete':
                    normalize(body)
                    if audit:normalize(audit[0]['response'])
            state=sql(url,"SELECT json_agg(json_build_array(workspace,project,email,name,deleted,config) ORDER BY email) FROM workload_identity")
            results.append((reply,audit,state))
        assert results[0]==results[1] and results[0][0]['status']==status,(label,results)
        records.append(dict(label=label,saas=saas,method=method,rest=rest,status=status))
        return results[0][0]['body']
    project='projects/test'
    ws='workspaces/ws-a'
    name='workloadIdentities/job@test.workload.bytebase.com'
    account=dict(name=name,title='Batch')
    config=dict(providerType='OIDC',issuerUrl=' https://issuer.example.invalid ',jwksUrl=' https://issuer.example.invalid/keys ',allowedAudiences=[' ci ',' test '],subjectPattern=' repo:team/* ')
    def identity(**fields):
        return dict(title='Job',workloadIdentityConfig=dict(config,**fields))
    create=dict(parent=project,workloadIdentityId='job',workloadIdentity=identity())
    compare('unauthenticated','List',401,parent=ws,auth=None)
    compare('bad parent','List',400,parent='bad')
    compare('workspace mismatch','List',403,parent='workspaces/other')
    compare('missing project','List',404,parent='projects/unknown')
    compare('workspace read','List',parent=ws,rest=True)
    compare('invalid filter','List',400,parent=ws,filter='unknown == "bad"')
    compare('bad token','List',400,parent=ws,pageToken='bad')
    compare('missing id','Create',400,parent=project)
    compare('missing body','Create',400,parent=project,workloadIdentityId='job')
    compare('invalid id','Create',400,**dict(create,workloadIdentityId='Bad Job'))
    compare('title length','Create',400,**dict(create,workloadIdentity={'title':'x'*201}))
    compare('slash','Create',400,**dict(create,workloadIdentityId='job/bad'))
    compare('missing config','Create',400,**dict(create,workloadIdentity={'title':'Job'}))
    mutate("UPDATE project SET deleted=true WHERE resource_id='test'")
    compare('archived project','Create',404,**create)
    mutate("UPDATE project SET deleted=false WHERE resource_id='test'")
    compare('wildcard project','Create',404,**dict(create,parent='projects/-'))
    for label,fields in [
        ('unspecified provider',dict(providerType=0)),
        ('unknown provider',dict(providerType=91)),
        ('missing issuer',dict(issuerUrl=' ')),
        ('plain issuer',dict(issuerUrl='http://issuer.example.invalid')),
        ('private issuer',dict(issuerUrl='https://localhost')),
        ('plain keys',dict(jwksUrl='http://issuer.example.invalid/keys')),
        ('missing audiences',dict(allowedAudiences=[])),
        ('empty audience',dict(allowedAudiences=['ci',' '])),
        ('missing subject',dict(subjectPattern=' ')),
        ('wildcard subject',dict(subjectPattern=' * ')),
        ('missing owner',dict(subjectPattern='repo:*')),
    ]:
        compare(label,'Create',400,**dict(create,workloadIdentity=identity(**fields)))
    created=compare('project create','Create',**create)
    assert created['workloadIdentityConfig']['allowedAudiences']==['ci','test']
    compare('duplicate','Create',409,**create)
    compare('workspace create','Create',400 if saas else 200,rest=True,**dict(create,parent=ws))
    compare('second project account','Create',rest=True,**dict(create,workloadIdentityId='worker'))
    compare('project member','List',parent=project,auth='b@example.com')
    first=compare('page one','List',parent=project,pageSize=1,rest=True)
    compare('page two','List',parent=project,pageToken=first['nextPageToken'])
    compare('empty result','List',parent=project,filter='name == "Absent"')
    compare('match','List',parent=project,filter='name == "Job"')
    compare('wrong resource','Get',400,name='users/example')
    compare('invalid address','Get',400,name='workloadIdentities/bad')
    compare('invalid domain','Get',400,name='workloadIdentities/a@example.com')
    compare('unknown','Get',404,name='workloadIdentities/missing@workload.bytebase.com')
    compare('get','Get',name=name,rest=True)
    compare('mask required','Update',400,workloadIdentity=account)
    compare('body required','Update',400,updateMask='title')
    compare('ignored mask','Update',workloadIdentity=account,updateMask='email')
    compare('rename','Update',rest=True,workloadIdentity=account)
    compare('missing replacement','Update',400,workloadIdentity=account,updateMask='workloadIdentityConfig')
    compare('invalid replacement','Update',400,workloadIdentity=dict(identity(subjectPattern='*'),name=name),updateMask='title,workloadIdentityConfig')
    compare('replace','Update',workloadIdentity=dict(identity(providerType='GITLAB',subjectPattern='project_path:team/*',jwksUrl=''),name=name),updateMask='title,workloadIdentityConfig')
    compare('active','Undelete',400,name=name)
    compare('member denied','Delete',403,auth='b@example.com',name=name)
    compare('delete','Delete',rest=True,name=name)
    compare('deleted visible','Get',name=name)
    compare('deleted hidden','List',parent=project)
    compare('filter deleted','List',parent=project,showDeleted=True,filter='state == "DELETED"')
    compare('deleted duplicate','Create',409,**create)
    compare('deleted update','Update',404,workloadIdentity=account,updateMask='title')
    compare('deleted twice','Delete',404,name=name)
    compare('restore','Undelete',rest=True,name=name)
    compare('restored','Get',name=name)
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
    with tempfile.TemporaryDirectory(prefix='bb-workload-identity-') as tmp:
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
            with servers(data,go,args.binary.resolve(),prefix='workload-identity-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas))
                runs=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/workload-identity.mjs',
                    f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
                web.extend(dict(saas=saas,**result) for result in runs)
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/workload-identity-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
