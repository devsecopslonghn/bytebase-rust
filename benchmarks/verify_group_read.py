#!/usr/bin/env python3
"""Read groups by email and legacy ID with membership and CEL filters."""
import argparse
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import quote,urlencode

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor


def verify(urls,ports,saas):
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    mutate("""INSERT INTO user_group(id,workspace,name,email,payload) VALUES
        ('team','ws-a','Team',NULL,'{"members":[{"member":"users/b@example.com","role":"MEMBER"}]}'),
        ('named','ws-a','Named','group@example.com','{"members":[{"member":"users/a@example.com","role":"OWNER"}]}'),
        ('legacy@example.com','ws-a','Legacy',NULL,'{"source":"SCIM"}'),
        ('escape','ws-a','A%_','literal@example.com','{}'),
        ('hidden','old','hidden-fixture',NULL,'{}');
        INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','test','T');
        INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
        ('ws-a','PROJECT','projects/test','IAM','{"bindings":[{"role":"roles/projectOwner","members":["groups/team","groups/group@example.com"]}]}');
        DELETE FROM audit_log""")
    def compare(label,status=200,*,name=None,names=None,auth='a@example.com',rest=False,**options):
        headers={}
        if auth:
            headers['Authorization']=auth if auth in ('invalid','Bearer bad') else 'Bearer '+jwt(auth)
        if names is not None:
            method,req,path='BatchGetGroups',dict(names=names),'/v1/groups:batchGet?'+urlencode([('names',v) for v in names])
        elif name is not None:
            method,req,path='GetGroup',dict(name=name),'/v1/'+quote(name)
        else:
            method,req,path='ListGroups',options,'/v1/groups?'+urlencode(options)
        results=[]
        for port in ports:
            if rest:
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
                try:
                    conn.request('GET',path,headers=headers)
                    r=conn.getresponse()
                    reply=dict(status=r.status,body=json.loads(r.read()),cookies=r.headers.get_all('Set-Cookie',[]))
                finally:
                    conn.close()
            else:
                reply=call(port,req,'','/bytebase.v1.GroupService/'+method,headers)
            assert 'hidden-fixture' not in json.dumps(reply) and 'password' not in json.dumps(reply)
            results.append(reply)
        assert results[0]==results[1] and results[0]['status']==status,(label,results)
        records.append(dict(saas=saas,method=method,label=label,rest=rest,status=status))
        return results[0]['body']
    team='groups/team'
    named='groups/group@example.com'
    missing='groups/missing'
    robot='robot@service.bytebase.com'
    compare('anonymous',401,name=team,auth='')
    compare('anonymous batch',401,names=[],auth='')
    compare('list denied',403,auth=robot)
    compare('not member',403,name=team,auth=robot)
    compare('batch forbidden',404,names=[team],auth=robot)
    compare('unknown',404,name=missing)
    compare('foreign workspace',404,name='groups/hidden')
    compare('id',name=team)
    compare('outside workspace',401,name=team,auth='b@example.com')
    mutate("""UPDATE policy SET payload=jsonb_set(payload,'{bindings,1}',
        '{"role":"roles/workspaceMember","members":["users/b@example.com"]}')
        WHERE resource_type='WORKSPACE' AND type='IAM'""")
    compare('member',name=team,auth='b@example.com')
    compare('bare id',name='team')
    compare('bare email',name='group@example.com')
    assert compare('id resolved',name='groups/named')['name']==named
    compare('email',name=named,rest=True)
    compare('legacy',name='groups/legacy@example.com')
    compare('empty batch',names=[])
    compare('missing batch',404,names=[team,missing])
    names=[team,named,team]
    batch=compare('ordered batch',names=names)
    assert [g['name'] for g in batch['groups']]==names
    assert compare('REST batch',names=names,rest=True)==batch
    full=compare('list',rest=True)
    first=compare('first',pageSize=2)
    second=compare('second',pageToken=first['nextPageToken'],pageSize=2,rest=True)
    assert first['groups']+second['groups']==full['groups']
    compare('bad token',400,pageToken='bad')
    assert compare('negative size',pageSize=-1)==full
    compare('project bad',400,filter='project == "test"')
    compare('project',filter='project == "projects/test"')
    compare('project missing',filter='project == "projects/unknown"')
    compare('title',filter='title == "Team"')
    compare('email',filter='email == "group@example.com"')
    compare('title substring',filter='title.contains("AM")')
    compare('literal wildcards',filter='title.contains("%_")',rest=True)
    compare('multiple',filter='title.contains("AM") || email.contains("literal")')
    compare('empty',400,filter='title.contains("")')
    compare('wrong field',400,filter='name == "Team"')
    compare('unsupported contains',400,filter='name.contains("Team")')
    mutate("""UPDATE policy SET payload='{"bindings":[{"role":"roles/projectViewer","members":["allUsers"]}]}' WHERE resource_type='PROJECT'""")
    assert compare('all users',filter='project == "projects/test"')==full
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
    with tempfile.TemporaryDirectory(prefix='bb-group-read-') as tmp:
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
            with servers(data,go,args.binary.resolve(),prefix='group-read-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas))
                runs=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/group-read.mjs',
                    f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
                web.extend(dict(saas=saas,**result) for result in runs)
                assert all(sql(url,'SELECT count(*) FROM audit_log')=='0' for url in urls)
    summary=dict(web_calls=len(web)*3,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/group-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
