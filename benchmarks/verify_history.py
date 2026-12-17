#!/usr/bin/env python3
"""Exercise query history on isolated Go and Rust metadata, including audit records."""
import argparse
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
from verify_project_create import snapshot
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor

ROBOT = 'robot@service.bytebase.com'



def verify(urls,ports):
    records=[]
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    mutate("""INSERT INTO workspace(resource_id) VALUES ('ws-b');
        INSERT INTO project(resource_id,name,workspace,deleted) VALUES
        ('alpha','Title','ws-a',false),('archive','Archived','ws-a',true),
        ('outside','Other','ws-b',false),('beta','Other','ws-a',false)""")
    parent='projects/alpha'
    mutate("""INSERT INTO query_history(resource_id,project,creator,database,statement,type,payload,created_at) VALUES
        ('a1','alpha','a@example.com','instances/my_db/databases/d',E'SELECT\\n  * FROM t','QUERY','{"duration":"1.500s"}','2026-01-01 00:00:01.123456Z'),
        ('a2','alpha','a@example.com','instances/myxdb/databases/d','SELECT 10%','EXPORT','{"error":"fixture","duration":"0.000001s"}','2026-01-01 00:00:02Z'),
        ('a3','alpha','b@example.com','instances/my_db/databases/d','SELECT 3','QUERY','{}','2026-01-01 00:00:02Z'),
        ('a4','alpha','a@example.com','projects/alpha/instances/i/databases/d','SELECT 4','QUERY','{"error":""}','2026-01-01 00:00:02Z'),
        ('b1','beta','a@example.com','instances/my_db/databases/d','SELECT 5','QUERY','{}','2026-01-01 00:00:03Z'),
        ('o1','outside','a@example.com','instances/my_db/databases/d','SELECT 6','QUERY','{}','2026-01-01 00:00:04Z'),
        ('sa','alpha','robot@service.bytebase.com','instances/my_db/databases/d','SELECT 7','QUERY','{}','2026-01-01 00:00:05Z')""")
    snapshot_sql="SELECT jsonb_agg(to_jsonb(h) ORDER BY resource_id) FROM query_history h"
    histories=[sql(url,snapshot_sql) for url in urls]
    get,search,listing='GetQueryHistory','SearchQueryHistories','ListQueryHistories'
    def named(key,scope=parent):
        return dict(name=scope+'/queryHistories/'+key)
    path='/bytebase.v1.QueryHistoryService/'
    legacy='/bytebase.v1.SQLService/'
    def check(label,method,req,status=200,subject='a@example.com',rest=None):
        current=compare(path,label,method,req,status,subject,rest)
        if not rest:
            alias=compare(legacy,'SQLService '+label,method,req,status,subject,None)
            if status==200:
                assert current==alias,(label,current,alias)
        return current
    def compare(route,label,method,req,status,subject,rest):
        responses=[]
        for port in ports:
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            if rest:
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=15)
                try:
                    conn.request('POST' if method==search else 'GET','/v1/'+rest,
                        body=json.dumps(req) if method==search else None,
                        headers={**headers,'Content-Type':'application/json'})
                    res=conn.getresponse()
                    reply=dict(status=res.status,body=json.loads(res.read()),cookies=res.headers.get_all('Set-Cookie',[]))
                finally:
                    conn.close()
            else:
                reply=call(port,req,'',route+method,headers)
            responses.append(reply)
        a,b=responses
        assert a==b and a['status']==status,(label,a,b)
        records.append(dict(name=label,status=status,response=a['body']))
        return a['body']
    check('anonymous',get,named('a1'),401,subject='')
    check('own',get,named('a1'))
    check('other creator',get,named('a3'),404)
    check('wrong parent',get,named('a1','projects/beta'),404)
    check('absent',get,named('missing'),404)
    check('malformed',get,dict(name='invalid'),400)
    check('machine',get,named('sa'),subject=ROBOT)
    check('rest get',get,{},rest=named('a2')['name'])
    check('self',search,dict(parent=parent))
    editor_filter='type == "QUERY" && database == "instances/my_db/databases/d" && statement.contains("select *")'
    editor=check('SQL editor history',search,dict(parent=parent,pageSize=5,filter=editor_filter))
    assert [item['name'] for item in editor['queryHistories']]==[named('a1')['name']]
    check('machine self',search,dict(parent=parent),subject=ROBOT)
    check('wildcard search',search,dict(parent='projects/-'),400)
    check('foreign search',search,dict(parent='projects/outside'),404)
    check('rest search',search,dict(filter='type == "QUERY"'),rest=parent+'/queryHistories:search')
    for value in ['statement.contains("select * from")','statement.contains("%")',
        'instance == "instances/my_db"','instance == "projects/alpha/instances/i"',
        'database == "instances/my_db/databases/d"','project == "projects/beta"',
        'type == "EXPORT" || (statement == "SELECT 4" && project == "projects/alpha")']:
        check(value,search,dict(parent=parent,filter=value))
    for value in ['type == 1','project == "x"','instance == "x"','creator == "x"','type.contains("x")','type != "QUERY"']:
        check(value,search,dict(parent=parent,filter=value),400)
    check('anonymous list',listing,dict(parent=parent),401,subject='')
    check('anonymous search',search,dict(parent=parent),401,subject='')
    check('denied',listing,dict(parent=parent),403,ROBOT)
    check('wildcard denied',listing,dict(parent='projects/-'),403,ROBOT)
    workspace=check('workspace list',listing,dict(parent='projects/-'))
    assert {row['name'] for row in workspace['queryHistories']}=={
        named(key)['name'] for key in ['a1','a2','a3','a4','sa']}|{named('b1','projects/beta')['name']}
    check('rest list',listing,{},rest=parent+'/queryHistories?pageSize=2')
    check('foreign list',listing,dict(parent='projects/outside'),404)
    check('filter creator',listing,dict(parent=parent,filter='creator == "users/b@example.com"'))
    for value in ['creator == "x"','creator == 4','project == "projects/alpha"','creator != "x"']:
        check(value,listing,dict(parent=parent,filter=value),400)
    for method in [search,listing]:
        page=check(method+' first',method,dict(parent=parent,pageSize=2))
        check(method+' next',method,dict(parent=parent,pageToken=page['nextPageToken']))
        check(method+' invalid token',method,dict(parent=parent,pageToken='?'),400)
    for path_to_get in (path,legacy):
        assert call(ports[1],named('o1','projects/outside'),'',path_to_get+get,{'Authorization':'Bearer '+jwt()})['status']==404
    mutate("""INSERT INTO role(workspace,resource_id,name,description,permissions) VALUES
        ('ws-a','history-reader','History','','{"permissions":["bb.queryHistories.list"]}');
        INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
        ('ws-a','PROJECT','projects/alpha','IAM','{"bindings":[{"role":"roles/history-reader","members":["serviceAccounts/robot@service.bytebase.com"]}]}')""")
    check('project grant',listing,dict(parent=parent),subject=ROBOT)
    check('grant does not authorize wildcard',listing,dict(parent='projects/-'),403,ROBOT)
    check('grant does not authorize sibling',listing,dict(parent='projects/beta'),403,ROBOT)
    own=check('grant keeps search private',search,dict(parent=parent),subject=ROBOT)
    assert [row['name'] for row in own['queryHistories']]==[named('sa')['name']]
    check('grant does not authorize get',get,named('a1'),404,ROBOT)
    check('archived',search,dict(parent='projects/archive'))
    check('reverse creator',listing,dict(parent=parent,filter='"users/b@example.com" == creator'))
    check('reverse type',search,dict(parent=parent,filter='"EXPORT" == type'))
    check('unknown creator',listing,dict(parent=parent,filter='creator == "users/unknown@example.com"'))
    mutate("""INSERT INTO query_history(resource_id,project,creator,database,statement,type,created_at) VALUES
        ('absent','beta','missing@example.com','instances/i/databases/d','SELECT 0','QUERY','2026-01-02Z')""")
    check('missing principal',listing,dict(parent='projects/beta'),500)
    mutate("DELETE FROM query_history WHERE resource_id='absent'")
    return records,snapshot_sql,histories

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
    with tempfile.TemporaryDirectory(prefix='bb-history-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='history') as (urls,port,rust):
            records,snapshot_sql,histories=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/history.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(), text=True))
            assert len(web)==8
            assert [sql(url,snapshot_sql) for url in urls]==histories
            for url in urls:
                assert sql(url,"SELECT count(*) FROM audit_log")=="0"
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(rust_only_checks=2,web_calls=len(web)*3,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/history-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
