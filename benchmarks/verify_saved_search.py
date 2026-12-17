#!/usr/bin/env python3
"""Compare saved query discovery, previews and folder trees."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_saved_read import USER, OWNER, seed
import base64

def verify(urls,ports):
    seed(urls)
    records=[]
    for url in urls:
        sql(url,"""INSERT INTO role(workspace,resource_id,name,description,permissions) VALUES
            ('ws-a','finder','Finder','','{"permissions":["bb.savedQueries.search"]}');
            INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
            ('ws-a','PROJECT','projects/alpha','IAM','{"bindings":[{"role":"roles/finder","members":["users/b@example.com"]}]}');
            UPDATE role SET permissions='{"permissions":["bb.savedQueries.search","bb.savedQueries.get"]}' WHERE resource_id='reader';
            UPDATE saved_query SET folder=CASE resource_id WHEN 'hidden' THEN 'hidden/branch'
              WHEN 'direct' THEN 'team/child/leaf' WHEN 'own' THEN 'mine' WHEN 'shared' THEN '' ELSE folder END;
            UPDATE saved_query SET name='test%_abc' WHERE resource_id='direct';
            INSERT INTO saved_query_star(saved_query,principal) VALUES ('direct','a@example.com'),('own','b@example.com')""")
    def check(label,status=200,*,subject=USER,project='alpha',rest=False,folders=False,**opts):
        parent='projects/'+project
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        method='SearchSavedQueryFolders' if folders else 'SearchSavedQueries'
        def request(port):
            if rest:
                return rest_call(port,'POST','/v1/'+parent+'/savedQueries:'+('searchFolders' if folders else 'search'),dict(parent='projects/ignored',**opts),headers)
            return call(port,dict(parent=parent,**opts),'','/bytebase.v1.SavedQueryService/'+method,headers)
        a,b=map(request,ports)
        assert a==b and a['status']==status,(label,str(a)[:650],str(b)[:650])
        body=a['body']
        result=dict(name=label,status=status)
        if status!=200:
            result.update(error=body)
        elif folders:
            result.update(paths=body.get('folders',[]))
        else:
            rows=body.get('savedQueries',[])
            result.update(names=[r['name'].split('/')[-1] for r in rows],starred=[r['name'] for r in rows if r.get('starred')],
                          sizes=[len(base64.b64decode(r['content'])) for r in rows],token=body.get('nextPageToken',''))
        records.append(result)
        return result
    for folders in [False,True]:
        def both(label,status=200,**kw):
            return check(('folders ' if folders else 'rows ')+label,status,folders=folders,**kw)
        both('anonymous',401,subject='')
        both('wildcard',400,project='-')
        both('missing',404,project='missing')
        both('foreign',404,project='outside')
        both('archived',subject=OWNER,project='archived')
        both('database scope',403,project='narrow')
        both('only member',403,project='archived')
        both('timed grant',project='timed')
        both('project get',project='grant')
        both('only shared',filter='shared == true')
        both('starred',filter='starred == true',rest=True)
        both('not shared',filter='shared == false')
        both('unstarred',filter='starred == false')
        both('creator',filter='creator == "users/b@example.com"')
        both('except',filter='creator != "a@example.com"')
        both('unknown',400,filter='creator == "missing"')
        both('exact',filter='folder == "/team/child/leaf/"')
        both('root',filter='folder == "/"')
        both('invalid folder',400,filter='folder == "a//b"')
        both('contains',400 if folders else 200,filter='title.contains("TEST%_")')
        both('admin',subject=OWNER)
        both('admin shared',subject=OWNER,filter='shared == true')
    visible=check('visible',rest=True)
    assert visible['names']==['ext','own','shared','direct']
    paths=check('visible paths',folders=True,rest=True)
    assert paths['paths']==['dir','dir/sub','mine','team','team/child','team/child/leaf']
    first=check('first',pageSize=2)
    assert first['names']+check('second',pageToken=first['token'])['names']==visible['names']
    check('negative',400,pageSize=-1)
    check('token',400,pageToken='!')
    check('foreign name prefix',filter='name == "projects/grant/savedQueries/own"')
    check('name',filter='name == "projects/alpha/savedQueries/own"')
    check('names',filter='name in ["projects/alpha/savedQueries/direct","projects/alpha/savedQueries/hidden"]')
    check('combined',filter='(shared == true && folder == "dir/sub") || creator == "b@example.com"')
    for expr in ['name == "bad"','title.contains("")','shared == "yes"','starred == 2','foo == "no"',
                 'name in []','creator in ["a"]','name != "bad"','creator == "users/"','creator == false']:
        check(expr,400,filter=expr)
    for url in urls:
        sql(url,"UPDATE saved_query SET statement=repeat('x',2097153) WHERE resource_id='own'")
    assert check('preview',filter='creator == "b@example.com"')['sizes']==[2097152]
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
    with tempfile.TemporaryDirectory(prefix='bb-saved-search-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='saved-search') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/saved-search.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(USER), text=True))
            for url in urls:
                sql(url,"DELETE FROM audit_log")
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=len(web)*2,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/saved-search-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
