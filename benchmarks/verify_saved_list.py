#!/usr/bin/env python3
"""Compare saved query governance reads and pagination."""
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
from urllib.parse import urlencode
import base64


def verify(urls,ports):
    seed(urls)
    records=[]
    for url in urls:
        sql(url,"""UPDATE role SET permissions='{"permissions":["bb.savedQueries.list"]}' WHERE resource_id='reader';
            UPDATE saved_query SET name='tie' WHERE resource_id IN ('direct','hidden');
            INSERT INTO saved_query_star(saved_query,principal) VALUES ('direct','a@example.com'),('own','b@example.com')""")
    def check(label,status=200,*,subject=OWNER,project='alpha',rest=False,**opts):
        parent='projects/'+project
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        def request(port):
            if rest:
                return rest_call(port,'GET','/v1/'+parent+'/savedQueries?'+urlencode(opts),None,headers)
            return call(port,dict(parent=parent,**opts),'','/bytebase.v1.SavedQueryService/ListSavedQueries',headers)
        a,b=map(request,ports)
        assert a==b and a['status']==status,(label,str(a)[:600],str(b)[:600])
        body=a['body']
        result=dict(name=label,status=status)
        if status==200:
            rows=body.get('savedQueries',[])
            result.update(names=[r['name'] for r in rows],starred=[r['name'] for r in rows if r.get('starred')],
                          sizes=[len(base64.b64decode(r['content'])) for r in rows],token=body.get('nextPageToken',''))
        else:
            result.update(error=body)
        records.append(result)
        return result
    check('anonymous',401,subject='')
    check('own insufficient',403,subject=USER)
    check('project wide',subject=USER,project='grant')
    check('time condition',subject=USER,project='timed')
    check('database scope',403,subject=USER,project='narrow')
    check('no workspace grant',403,subject=USER,project='-')
    check('archived',project='archived')
    check('missing',404,project='missing')
    check('foreign',404,project='outside')
    all_rows=check('workspace',project='-',pageSize=5000)
    assert len(all_rows['names'])==11
    default=check('default')
    assert len(default['names'])==8 and default['starred']==['projects/alpha/savedQueries/direct']
    first=check('first',pageSize=3)
    second=check('second',pageToken=first['token'],pageSize=5,rest=True)
    assert first['names']+second['names']==default['names'] and not second['token']
    check('reverse ties',orderBy='update_time desc')
    check('multiple keys',orderBy='create_time asc, title desc',rest=True)
    check('unknown creator',filter='creator == "unknown"')
    check('bare email',filter='creator == "b@example.com"')
    check('combined',filter='creator != "users/a@example.com" && (creator == "b@example.com" || creator == "robot@service.bytebase.com")',rest=True)
    for label,opts in [
        ('empty creator',dict(filter='creator == "users/"')),('title',dict(filter='title == "a"')),
        ('contains',dict(filter='title.contains("a")')),('negative',dict(pageSize=-1)),
        ('token',dict(pageToken='!')),('unsupported',dict(orderBy='name')),
        ('duplicate',dict(orderBy='title asc,title desc')),('dangling',dict(orderBy='title,')),
        ('direction',dict(orderBy='title DESC')),('too many',dict(orderBy='title asc desc')),
        ('bool',dict(filter='creator == true')),('literal',dict(filter='true'))]:
        check(label,400,**opts)
    for url in urls:
        sql(url,"UPDATE saved_query SET statement=repeat('x',2097153) WHERE resource_id='project'")
    assert check('list only full content',subject=USER,project='grant')['sizes']==[2097153]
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
    with tempfile.TemporaryDirectory(prefix='bb-saved-list-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='saved-list') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/saved-list.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            for url in urls:
                sql(url,"DELETE FROM audit_log")
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=len(web)*2,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/saved-list-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
