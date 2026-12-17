#!/usr/bin/env python3
"""Compare database changelog filters, history and views."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_org_read import OWNER,USER


def verify(urls,ports):
    from verify_database_catalog import seed
    seed(urls)
    for url in urls:
        sql(url,"""INSERT INTO sync_history(resource_id,instance,db_name,raw_dump)
            VALUES ('h1','shared','demo','CREATE TABLE mẫu(id INT);'),('h2','local','demo','CREATE TABLE t(i INT);');
            INSERT INTO plan(project,id,creator,name,description) VALUES ('alpha',1,'users/a@example.com','Demo plan','fixture');
            INSERT INTO task(project,id,plan_id,instance,db_name,type) VALUES ('alpha',2,1,'shared','demo','DATABASE_MIGRATE');
            INSERT INTO changelog(resource_id,created_at,instance,db_name,status,sync_history,payload) VALUES
            ('a','2024-01-01 00:00:00+00','shared','demo','DONE','h1','{"taskRun":"projects/alpha/rollouts/1/stages/prod/tasks/2/taskRuns/3"}'),
            ('b','2024-01-02 00:00:00+00','shared','demo','PENDING',NULL,'{}'),
            ('c','2024-01-02 00:00:00+00','shared','demo','FAILED',NULL,'{}'),
            ('d','2024-01-03 00:00:00+00','local','demo','DONE','h2','{}'),
            ('e','2024-01-04 00:00:00+00','shared','gone','DONE',NULL,'{}')""")
    records=[]
    shared='instances/shared/databases/demo'
    local='projects/alpha/instances/local/databases/demo'
    full='CHANGELOG_VIEW_FULL'
    def check(label,status=200,*,parent=shared,subject=OWNER,key=None,rest=False,**opts):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        method='GetChangelog' if key else 'ListChangelogs'
        name=parent+'/changelogs'+('/'+key if key else '')
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            if rest:
                from urllib.parse import urlencode
                reply=rest_call(port,'GET','/v1/'+name+'?'+urlencode(opts),None,headers)
            else:
                req=dict(name=name,**opts) if key else dict(parent=parent,**opts)
                reply=call(port,req,'','/bytebase.v1.ChangelogService/'+method,headers)
            assert not snapshot(url)['audit']
            answers.append(reply)
        a,b=answers
        assert a==b and a['status']==status,(label,a,b)
        records.append(dict(name=label,status=status,body=a['body']))
        return a['body']
    check('anonymous',401,subject='')
    check('default')
    check('full',view=full)
    check('basic single',key='a')
    check('full single',key='a',view=full,rest=True)
    check('member',subject=USER)
    check('archived project denied',403,parent=shared.replace('demo','denied'),subject=USER)
    check('deleted',parent=shared.replace('demo','gone'))
    check('project instance',parent=local,view=full,rest=True)
    check('project single',parent=local,key='d',view=full)
    check('wrong database',404,key='d')
    check('wrong instance path',404,parent=local.removeprefix('projects/alpha/'))
    check('missing database',404,parent=shared.replace('demo','unknown'))
    check('foreign',404,parent='instances/foreign/databases/other')
    check('empty',parent=shared.replace('demo','empty'))
    check('page invalid',400,pageToken='?')
    check('negative',pageSize=-1)
    first=check('first page',pageSize=2)
    check('second page',pageToken=first['nextPageToken'],pageSize=2,rest=True)
    for f in ['status == "DONE"','status == "FAILED"','status == "PENDING"','status == "unknown"',
              'has_schema_snapshot == true','status == "DONE" && has_schema_snapshot == true',
              'create_time >= "2024-01-01T00:00:00Z" && create_time < "2024-01-02T00:00:00Z"',
              'create_time <= "2024-01-02T00:00:00Z"']:
        check(f,filter=f,view=full)
    for f in ['has_schema_snapshot == false','unknown == "value"','status != "DONE"','status < "DONE"',
              'create_time > "2024-01-01T00:00:00Z"','create_time >= 1','status == 1','has_schema_snapshot == "true"','true']:
        check(f,400,filter=f)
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
    with tempfile.TemporaryDirectory(prefix='bb-changelog-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='changelog') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/changelog.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/changelog-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
