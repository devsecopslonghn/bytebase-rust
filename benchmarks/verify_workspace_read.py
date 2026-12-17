#!/usr/bin/env python3
"""Exercise workspace reads on isolated Go and Rust metadata, including audit records."""
import argparse
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
from verify_project_create import snapshot
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor

def verify(urls,ports,saas):
    records=[]
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    def compare(label,id=None,*,auth='a@example.com',status=200,rest=False):
        headers={}
        if auth:
            headers['Authorization']='Bearer '+(auth if auth=='bad' else jwt(auth))
        name='workspaces/'+id if id is not None else 'workspaces'
        replies=[]
        for port in ports:
            if rest:
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
                try:
                    conn.request('GET','/v1/'+name,headers=headers)
                    res=conn.getresponse()
                    reply=dict(status=res.status,body=json.loads(res.read()),cookies=res.headers.get_all('Set-Cookie',[]))
                finally:
                    conn.close()
            else:
                method='GetWorkspace' if id is not None else 'ListWorkspaces'
                reply=call(port,dict(name=name) if id is not None else {},'','/bytebase.v1.WorkspaceService/'+method,headers)
            replies.append(reply)
        assert replies[0]==replies[1] and replies[0]['status']==status,(saas,label,replies)
        records.append(dict(saas=saas,label=label,reply=replies[0]))
        return replies[0]['body']
    mutate("""UPDATE workspace SET payload='{"title":"First","logo":"synthetic-logo"}' WHERE resource_id='ws-a';
        DELETE FROM audit_log""")
    compare('public default','-',auth='')
    compare('bad token default','-',auth='bad',rest=True)
    compare('default','-')
    compare('anonymous named','ws-a',auth='',status=401 if saas else 200)
    compare('anonymous list',auth='',status=401)
    compare('bad token list',auth='bad',status=401)
    compare('named','ws-a',rest=True)
    compare('deleted','old',status=401 if saas else 404)
    compare('absent','missing',status=401 if saas else 404)
    compare('malformed','ws-a/extra',status=400)
    mutate("""INSERT INTO workspace(resource_id,payload,created_at) VALUES
        ('other','{"title":"Second"}',now()+interval '1s'),('public','{}',now()+interval '2s'),
        ('expired','{}',now()+interval '3s'),('private','{}',now()+interval '4s');
        INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
        ('other','WORKSPACE','workspaces/other','IAM','{"bindings":[{"role":"roles/workspaceMember","members":["users/a@example.com"]}]}'),
        ('public','WORKSPACE','workspaces/public','IAM','{"bindings":[{"role":"roles/workspaceMember","members":["allUsers"]}]}'),
        ('expired','WORKSPACE','workspaces/expired','IAM','{"bindings":[{"role":"roles/workspaceMember","members":["users/a@example.com"],"condition":{"expression":"false"}}]}')""")
    compare('alternate member','other')
    compare('allUsers','public',status=401 if saas else 200)
    compare('expired','expired',status=401 if saas else 200)
    compare('unrelated','private',status=401 if saas else 200,rest=True)
    compare('member list',rest=True)
    body=compare('member list connect')
    assert [w['name'] for w in body['workspaces']]==['workspaces/ws-a','workspaces/other']+([] if saas else ['workspaces/public'])
    compare('service account list',auth='robot@service.bytebase.com')
    for url in urls:
        assert sql(url,'SELECT count(*) FROM audit_log')=='0'
    mutate("""UPDATE policy SET updated_at=to_timestamp(1700000000.1239) WHERE workspace='ws-a' AND type='IAM';
        CREATE FUNCTION fail_title() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN IF NEW.payload->>'title'='failure' THEN RAISE EXCEPTION 'fixture failure'; END IF; RETURN NEW; END $$;
        CREATE TRIGGER fail_title BEFORE UPDATE ON workspace FOR EACH ROW EXECUTE FUNCTION fail_title()""")
    def operation(label,status=200,*,name='workspaces/ws-a',iam=False,mask='title',title='Updated',subject='a@example.com',rest=False,absent=False):
        mutate('DELETE FROM audit_log')
        method='GetIamPolicy' if iam else 'UpdateWorkspace'
        req=dict(resource=name) if iam else {} if absent else dict(workspace=dict(name=name,title=title))
        if not iam and mask is not None:
            req['updateMask']=mask
        results=[]
        headers={'Authorization':'Bearer '+jwt(subject)}
        for url,port in zip(urls,ports):
            query='SELECT json_object_agg(resource_id,payload) FROM workspace'
            before=json.loads(sql(url,query))
            if rest:
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
                try:
                    conn.request('GET' if iam else 'PATCH','/v1/'+name+(':getIamPolicy' if iam else ''),
                        body=None if iam else json.dumps(req),headers={**headers,'Content-Type':'application/json'})
                    res=conn.getresponse()
                    reply=dict(status=res.status,body=json.loads(res.read()),cookies=res.headers.get_all('Set-Cookie',[]))
                finally:
                    conn.close()
            else:
                reply=call(port,req,'','/bytebase.v1.WorkspaceService/'+method,headers)
            after=json.loads(sql(url,query))
            if not iam and status==200:
                before['ws-a']['title']=title
            assert before==after,(label,reply,after)
            results.append((reply,snapshot(url)['audit']))
        (a,audit),(b,other)=results
        assert a==b and a['status']==status,(label,a,b)
        assert audit==other,(label,audit,other)
        records.append(dict(saas=saas,label=label,reply=a,audit=audit))
    robot='robot@service.bytebase.com'
    operation('get IAM',iam=True)
    operation('REST IAM',iam=True,rest=True)
    operation('foreign IAM',403,iam=True,name='workspaces/other')
    operation('dash IAM',403,iam=True,name='workspaces/-')
    operation('empty IAM resource',iam=True,name='')
    operation('IAM denied',403,iam=True,subject=robot)
    operation('update denied',403,subject=robot)
    operation('absent',400,mask=None,absent=True)
    operation('mask missing',400,mask=None)
    operation('mask empty',400,mask='')
    operation('title empty',400,title='')
    operation('bad mask',400,mask='name')
    operation('logo entitlement',403,mask='title,logo')
    operation('database error',500,title='failure')
    operation('foreign name writes current',name='workspaces/other')
    operation('dash writes current',name='workspaces/-',title='Current')
    operation('REST title',rest=True,title='First')
    # Rust must still require workspace permission when a caller substitutes
    # a project name whose scoped role lists a workspace permission.
    mutate("""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','limited','Limited');
        INSERT INTO role(workspace,resource_id,name,description,permissions) VALUES
        ('ws-a','scope-test','Scoped','','{"permissions":["bb.workspaces.getIamPolicy"]}');
        INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
        ('ws-a','PROJECT','projects/limited','IAM','{"bindings":[{"role":"roles/scope-test","members":["serviceAccounts/robot@service.bytebase.com"]}]}')""")
    denied=call(ports[1],dict(resource='projects/limited'),'','/bytebase.v1.WorkspaceService/GetIamPolicy',
                {'Authorization':'Bearer '+jwt(robot)})
    assert denied['status']==403 and denied['body']['code']=='permission_denied',denied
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
    with tempfile.TemporaryDirectory(prefix='bb-workspace-read-') as tmp:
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
            with servers(data,go,args.binary.resolve(),prefix='workspace-read-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas))
                results=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/workspace-read.mjs',
                    f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
                assert snapshot(urls[0])==snapshot(urls[1])
                web.extend(dict(saas=saas,**result) for result in results)
    summary=dict(rust_scope_checks=2,web_calls=len(web)*4,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/workspace-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
