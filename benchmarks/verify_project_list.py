#!/usr/bin/env python3
"""Compare Rust project query and projection with the authorized Go ListProjects RPC."""
import argparse
import base64
import hashlib
import http.client
from verify_logout import auth_descriptor
import json
import os
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN, call, jwt, servers, sql

METHOD='/bytebase.v1.ProjectService/ListProjects'


def verify(urls,port,rust,probe):
    for url in urls:
        sql(url, """INSERT INTO workspace(resource_id) VALUES ('ws-b');
           INSERT INTO project(workspace,resource_id,name,deleted,setting) VALUES
           ('ws-a','default','Legacy',false,'{}'),
           ('ws-a','default-ws-a','Default',false,'{}'),
           ('ws-a','alpha','Alpha mixed_%',false,'{"labels":{"env":"prod","cost-center":"finance"},"enforceSqlReview":true,
           "executionRetryPolicy":{"maximumRetries":2},"forceIssueLabels":true,"issueLabels":[{"value":"a","group":"Team","color":{"red":0.5,"blue":1,"alpha":0.25}}],
           "allowRequestRole":true,"exportSetting":{"sharepoint":{"url":"https://sharepoint.example.invalid"}}}'),
           ('ws-a','beta','Shared',false,'{"labels":{"env":"test"}}'),
           ('ws-a','gamma','Shared',false,'{}'),
           ('ws-a','archive','Hidden',true,'{}'),
           ('ws-b','outside','Outside',false,'{}');
           INSERT INTO project_webhook(resource_id,project,payload) VALUES
           ('hook-a','alpha','{"type":"TEAMS","title":"workflow","url":"https://portal.powerplatform.com/hidden-fixture","activities":["ISSUE_APPROVED"]}'),
           ('hook-b','beta','{"type":"SLACK","title":"room","url":"https://hooks.example.invalid/hidden-fixture","directMessage":true}');
           INSERT INTO project(workspace,resource_id,name)
           SELECT 'ws-a','p-'||lpad(i::text,4,'0'),'Repeated' FROM generate_series(1,1001) AS i;""")
    records=[]
    def compare(name,**req):
        headers={'Authorization':'Bearer '+jwt()}
        actual=call(rust,req,'',METHOD,headers)
        oracle=call(port,req,'',METHOD,headers)
        left=oracle['body']
        assert actual['status']==oracle['status'] and actual['cookies']==oracle['cookies'],name
        probe.stdin.write(json.dumps(req)+'\n')
        probe.stdin.flush()
        right=json.loads(probe.stdout.readline())
        assert actual['body']==right,(name,str(actual['body'])[:530],str(right)[:530])
        assert 'hidden-fixture' not in json.dumps([left,right])
        assert 'projects/outside' not in json.dumps([left,right])
        diagnostics = {}
        if name in ('bad-base64','bad-wire','negative-offset'):
            diagnostics=dict(go=left['message'],rust=right['message'])
        if name in ('bad-base64','bad-wire'):
            for body in (left,right):
                assert body['code']=='invalid_argument' and body['message'].startswith('invalid page token: ')
                body['message']=': '.join(body['message'].split(': ',2)[:2])
        assert left==right,(name,str(left)[:680],str(right)[:680])
        encoded=json.dumps(left,sort_keys=True).encode()
        item=dict(name=name,rows=len(left.get('projects',[])),sha256=hashlib.sha256(encoded).hexdigest())
        if len(encoded)<2500:item['matched']=left
        if diagnostics:item['diagnostics']=diagnostics
        records.append(item)
        return left
    first=compare('default')
    assert len(first['projects'])==10
    compare('changed-size',pageToken=first['nextPageToken'],pageSize=3)
    compare('negative-size',pageSize=-1)
    cap=compare('cap',pageSize=3000)
    assert len(cap['projects'])==1000
    last=compare('last',pageToken=cap['nextPageToken'])
    assert 'nextPageToken' not in last
    compare('archived',showDeleted=True)
    compare('upper-bound',pageToken='CAIQBBoCCAE=',pageSize=3)
    compare('bad-base64',pageToken='?')
    compare('bad-wire',pageToken='/w==')
    compare('negative-limit',pageToken=base64.b64encode(b'\x08'+b'\xff'*9+b'\x01').decode())
    compare('repeated-offset',pageToken='EAEQAg==')
    compare('unknown-field',pageToken='EAJgAQ==')
    compare('negative-offset',pageToken=base64.b64encode(b'\x10'+b'\xff'*9+b'\x01').decode())
    for order in ['title','title asc','title desc',' title  desc ','title DESC','title, name','id',' , ']:
        compare('order-'+order,orderBy=order)
    for expr in ['name == "Shared"','"Shared" == name','resource_id == "alpha"','exclude_default == true',
                 'exclude_default == false','state == "ACTIVE"','state == "STATE_DELETED"',
                 'state == "DELETED"','state == "UNKNOWN"','state == 1','name.contains("MiXed")',
                 'name.contains("_%")','resource_id.contains("ALP")','labels.env == "prod"',
                 'labels["cost-center"] == "finance"','labels.env in ["prod","test"]',
                 'labels.env in []','labels.env in [1]','name in ["Shared"]','name != "a"',
                 '(name == "Shared" || resource_id == "alpha") && exclude_default == true',
                 'invalid syntax {{','unsupported == "foo"','name.matches("abc")','name.contains("a%")','labels.env == "test"',
                 'name == "O\'Connor"']:
        compare('filter-'+expr,filter=expr,showDeleted=True)
    return records

def access_tests(urls,ports,saas=False):
    records=[]
    def compare(name,status,workspace='ws-a',query=None,subject='a@example.com',request=None):
        headers={'Authorization':'Bearer '+jwt(subject,workspace)} if subject else {}
        results=[]
        for port in ports:
            if query is None:
                result=call(port,request or {},'',METHOD,headers)
            else:
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
                try:
                    conn.request('GET','/v1/projects'+query,headers=headers)
                    res=conn.getresponse()
                    result=dict(status=res.status,body=json.loads(res.read()),cookies=res.headers.get_all('Set-Cookie',[]))
                finally:
                    conn.close()
            results.append(result)
        if name=='other-workspace':
            assert results[0]['status']==200 and results[1]['status']==403,results
            assert results[1]['body']['code']=='permission_denied'
            records.append(dict(name=name,saas=saas,reviewed='custom role restricted to owning workspace',
                                go=results[0],rust=results[1]))
            return
        assert results[0]==results[1] and results[0]['status']==status,(name,*(str(r)[:510] for r in results))
        records.append(dict(name=name,status=status,saas=saas,matched=results[0]['body']))

    if not saas:
        compare('anonymous',401,subject=None)
        compare('service-no-grant',403,subject='robot@service.bytebase.com')
        compare('non-member',401,subject='b@example.com')
        compare('rest-page',200,query='?pageSize=2&orderBy=title+asc')
        compare('rest-filter',200,query='?show_deleted=true&filter=state+%3D%3D+%22DELETED%22')
        compare('rest-snake',200,query='?page_size=1&page_token=EAE%3D')
        for suffix in ['pageSize=wrong','showDeleted=maybe','pageSize=2147483648','filter=x&filter=y']:
            compare('rest-'+suffix,400,query='?'+suffix)
    member='users/a@example.com'
    for index,(name,role,target,condition,status) in enumerate([
        ('member','workspaceMember',member,'',403),
        ('dba','workspaceDBA',member,'',200),
        ('project-owner','projectOwner',member,'',403),
        ('missing','missing',member,'',403),
        ('expired','workspaceAdmin',member,'request.time < timestamp("2000-01-01T00:00:00Z")',403),
        ('future','workspaceAdmin',member,'request.time < timestamp("2100-01-01T00:00:00Z")',200),
        ('invalid','workspaceAdmin',member,'bad(',403),
        ('all','workspaceAdmin','allUsers','',403 if saas else 200),
        ('group-id','workspaceAdmin','groups/g8','',200),
        ('group-email','workspaceAdmin','groups/team@example.com','',200),
        ('custom','custom',member,'',200),
        ('other-workspace','custom',member,'',403),
    ]):
        ws='acl-'+str(index)
        bindings=[dict(role='roles/workspaceMember',members=[member]),
                  dict(role='roles/'+role,members=[target],condition=dict(expression=condition))]
        payload=json.dumps(dict(bindings=bindings))
        for url in urls:
            sql(url,f"""INSERT INTO workspace(resource_id) VALUES ('{ws}');
                INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
                ('{ws}','WORKSPACE','workspaces/{ws}','IAM','{payload}');
                INSERT INTO project(workspace,resource_id,name) VALUES ('{ws}','p-{ws}','Fixture');""")
            if name.startswith('group'):
                sql(url,f"""INSERT INTO user_group(id,workspace,email,name,payload) VALUES
                     ('g{index}','{ws}','team@example.com','Team','{{"members":[{{"member":"{member}"}}]}}')""")
            if name=='custom':
                sql(url,f"""INSERT INTO role(workspace,resource_id,name,description,permissions) VALUES
                     ('{ws}','custom','Custom','','{{"permissions":["bb.projects.list"]}}')""")
        compare(name,status,ws)
        if name=='member':
            compare('denied-rest',403,ws,query='')
            compare('acl-before-page-token',403,ws,request={'pageToken':'?'})
    return records


def search_tests(urls,ports,saas):
    records=[]
    ws='search-ws'
    for url in urls:
        sql(url,"""INSERT INTO workspace(resource_id) VALUES ('search-ws');
            INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
            ('search-ws','WORKSPACE','workspaces/search-ws','IAM','{"bindings":[{"role":"roles/workspaceMember","members":["users/a@example.com","users/b@example.com"]}]}'),
            ('search-ws','PROJECT','projects/pr-b','IAM','{"bindings":[{"role":"roles/projectViewer","members":["users/a@example.com"]}]}'),
            ('search-ws','PROJECT','projects/pr-c','IAM','{"bindings":[{"role":"roles/projectDeveloper","members":["allUsers"]}]}'),
            ('search-ws','PROJECT','projects/pr-d','IAM','{"bindings":[{"role":"roles/projectViewer","members":["users/a@example.com"],"condition":{"expression":"false"}}]}'),
            ('search-ws','PROJECT','projects/pr-e','IAM','{"bindings":[{"role":"roles/projectViewer","members":["groups/search-team"]}]}');
            INSERT INTO user_group(id,workspace,email,name,payload) VALUES
            ('search-team','search-ws','search@example.com','Team','{"members":[{"member":"users/b@example.com"}]}');
            INSERT INTO project(workspace,resource_id,name,deleted) VALUES
            ('search-ws','pr-a','A',false),('search-ws','pr-b','B',false),
            ('search-ws','pr-c','C',false),('search-ws','pr-d','D',false),('search-ws','pr-e','E',true);""")
    def compare(name,expected=None,*,rest=False,user='a@example.com',workspace=ws,status=200,**req):
        headers={'Authorization':'Bearer '+jwt(user,workspace)} if user else {}
        path='/v1/projects:search' if rest else '/bytebase.v1.ProjectService/SearchProjects'
        results=[call(port,req,'',path,headers) for port in ports]
        assert results[0]==results[1] and results[0]['status']==status,(name,*(str(v)[:510] for v in results))
        body=results[0]['body']
        if expected is not None:
            assert [p['name'].removeprefix('projects/') for p in body.get('projects',[])]==expected,(name,body)
        records.append(dict(name=name,saas=saas,rest=rest,status=status,matched=body))
        return body.get('nextPageToken')
    compare('anonymous',user='',status=401)
    compare('all-visible',['pr-b','pr-c'])
    token=compare('empty-first',[],pageSize=1)
    assert token
    token=compare('visible-second',['pr-b'],pageToken=token,pageSize=1)
    assert token
    compare('last',['pr-c'],pageToken=token,pageSize=2)
    compare('group-and-all',['pr-c','pr-e'],showDeleted=True,user='b@example.com')
    compare('rest-order',['pr-c','pr-b'],rest=True,orderBy='title desc',pageSize=4)
    compare('rest-filter',['pr-b'],rest=True,filter='name == "B"',page_size='2')
    compare('rest-hidden',[],rest=True,filter='resource_id == "pr-d"')
    compare('bad-filter',status=400,filter='unsupported == "bad"')
    if not saas:
        compare('admin',['alpha','beta'],workspace='ws-a',pageSize=2)
    return records


def get_tests(ports):
    records=[]
    def compare(name,req,status=200,*,member=False,rest=None):
        workspace='search-ws' if member else 'ws-a'
        headers={'Authorization':'Bearer '+jwt(workspace=workspace)}
        method='BatchGetProjects' if 'names' in req else 'GetProject'
        results=[]
        for port in ports:
            if rest is None:
                result=call(port,req,'','/bytebase.v1.ProjectService/'+method,headers)
            else:
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
                try:
                    conn.request('GET','/v1/'+rest,headers=headers)
                    res=conn.getresponse()
                    result=dict(status=res.status,body=json.loads(res.read()),cookies=res.headers.get_all('Set-Cookie',[]))
                finally:
                    conn.close()
            results.append(result)
        if name=='mixed-grants':
            # Go iterates a map. Compare both denied resource sets before normalizing order.
            for response in results:
                body=response['body']
                resources=body['details'][0]['resources']
                assert sorted(resources)==['projects/pr-a','projects/pr-b']
                assert body['message'].endswith('extra ['+' '.join(resources)+']')
                body['message']=body['message'].split('extra [')[0]+'extra [projects/pr-a projects/pr-b]'
                resources.sort()
        assert results[0]==results[1] and results[0]['status']==status,(name,*(str(v)[:580] for v in results))
        body=results[0]['body']
        assert 'hidden-fixture' not in json.dumps(body)
        records.append(dict(name=name,status=status,matched=body))
        return body
    for i,(name,status) in enumerate([
        ('projects/alpha',200),('projects/archive',200),('projects/outside',404),('projects/missing',404),
        ('projects/',400),('projects',400),('projects/-',404),('foo/alpha',400),
        ('projects/alpha/invalid',400),('',400)]):
        compare('single-'+str(i),dict(name=name),status)
    compare('rest-single',{},rest='projects/alpha')
    compare('rest-missing',{},404,rest='projects/missing')
    compare('batch-empty',dict(names=[]))
    ids=['projects/alpha','projects/archive','projects/alpha']
    result=compare('batch-order',dict(names=ids))
    assert [p['name'] for p in result['projects']]==ids
    compare('rest-batch',dict(names=ids),rest='projects:batchGet?names='+'&names='.join(ids))
    compare('batch-bad',dict(names=ids+['bad']),400)
    compare('batch-missing',dict(names=ids+['projects/outside']),404)
    compare('member-empty',dict(names=[]),403,member=True)
    compare('member-allowed',dict(name='projects/pr-b'),member=True)
    compare('member-denied',dict(name='projects/pr-a'),403,member=True)
    compare('rest-member-denied',{},403,member=True,rest='projects/pr-a')
    compare('member-malformed',dict(name='bad'),403,member=True)
    compare('member-missing',dict(name='projects/unknown'),404,member=True)
    compare('member-batch-allowed',dict(names=['projects/pr-b','projects/pr-c']),member=True)
    compare('mixed-grants',{},403,member=True,rest='projects:batchGet?names=projects/pr-b&names=projects/pr-a')
    compare('member-batch-denied',dict(names=['projects/pr-d','projects/pr-d']),403,member=True)
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go',default='go')
    parser.add_argument('--go-binary',type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/bytebase-rust'))
    parser.add_argument('--probe',type=Path,default=Path('target/release/examples/project_probe'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    records=[]
    with tempfile.TemporaryDirectory(prefix='bb-project-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='project-list') as (urls,port,rust):
            with subprocess.Popen([args.probe],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
                                  env=dict(os.environ,TEST_METADATA_URL=urls[1])) as probe:
                try:records=verify(urls,port,rust,probe)
                finally:probe.stdin.close()
                assert probe.wait(timeout=10)==0
            access=access_tests(urls,[port,rust])
            search=search_tests(urls,[port,rust],False)
            gets=get_tests([port,rust])
            desc=auth_descriptor(source,args.go,root)
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/projects.mjs',
                f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
        with tempfile.TemporaryDirectory(prefix='bb-project-saas-') as other:
            with servers(Path(other),go,args.binary.resolve(),prefix='project-saas',saas=True) as (urls,port,rust):
                access+=access_tests(urls,[port,rust],True)
                search+=search_tests(urls,[port,rust],True)
    Path('benchmarks/results/project-list-get.json').write_text(json.dumps(gets,indent=2)+'\n')
    Path('benchmarks/results/project-list-search.json').write_text(json.dumps(search,indent=2)+'\n')
    Path('benchmarks/results/project-list-access.json').write_text(json.dumps(access,indent=2)+'\n')
    Path('benchmarks/results/project-list-web.json').write_text(json.dumps(web,indent=2)+'\n')
    Path('benchmarks/results/project-list-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    summary=json.dumps(dict(source=PIN,cases=len(records),oracle='Go HA ProjectService reads',
        rust='project query probe and four ProjectService RPCs',access=len(access),search=len(search),get=len(gets),reviewed_role_differences=sum("reviewed" in a for a in access),web_calls=len(web)*4,services_cleaned=True,status='passed'),indent=2)
    Path('benchmarks/results/project-list-summary.json').write_text(summary+'\n')
    print(summary)


if __name__=='__main__':
    main()
