#!/usr/bin/env python3
"""Compare database listing and permission-scoped search on disposable metadata databases."""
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

def verify(urls,ports):
    from urllib.parse import urlencode
    seed(urls)
    for url in urls:
        sql(url,"""UPDATE instance SET environment='prod' WHERE resource_id='shared';
        UPDATE db SET metadata='{"labels":{"env":"blue"}}', environment='dev' WHERE instance='shared' AND name='demo';
        UPDATE db_schema SET metadata='{"schemas":[{"tables":[{"name":"user_log"}]}]}' WHERE instance='shared' AND db_name='demo'""")
    records=[]
    workspace='workspaces/ws-a'
    def check(label,parent=workspace,subject=OWNER,rest=False,**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        method='ListDatabases' if parent is not None else 'SearchDatabases'
        path='/bytebase.v1.DatabaseService/'+method
        req=dict(parent=parent,**fields) if parent is not None else fields
        route='/v1/'+parent+'/databases?'+urlencode(fields) if parent is not None else '/v1/databases:search'
        answers=[]
        for url,port in zip(urls,ports):
            reply=rest_call(port,'GET' if parent is not None else 'POST',route,None if parent is not None else fields,headers) if rest else call(port,req,'',path,headers)
            answers.append(reply)
        reply=answers[0]
        body=reply['body']
        assert answers[0]==answers[1],(label,answers)
        if label=='member '+workspace:assert reply['status']==403
        if label in ('owner None','member None'):
            assert len(body['databases'])==3 and all(d['project']=='projects/alpha' for d in body['databases'])
        if label=='first':assert body.get('nextPageToken')
        records.append(dict(name=label,reply=reply))
        return body.get('nextPageToken','')
    check('anonymous',subject=None)
    for parent in [workspace,'workspaces/old','projects/alpha','projects/archived','projects/missing','instances/shared','instances/local','projects/alpha/instances/local','projects/archived/instances/owned-archive','instances/retired','instances/foreign','bad',None]:
        check('owner '+str(parent),parent)
        check('member '+str(parent),parent,USER)
    token=check('first',pageSize=2)
    check('second',pageSize=2,pageToken=token)
    check('invalid',pageToken='!')
    check('deleted',showDeleted=True,orderBy='name desc, instance')
    check('bad order',orderBy='environment')
    for f in ['name.contains("DE")','name == "demo"','environment == "environments/prod"','environment == ""','project == "projects/alpha"','instance == "instances/shared"','instance == "projects/alpha/instances/local"','engine == "MYSQL"','!(engine in ["MYSQL"])','engine in []','engine == "bad"','labels.env == "blue"','labels["env"] in ["blue"]','exclude_unassigned == true','table == "user_log"','table.contains("_log")','name.contains("de") && (engine == "MYSQL" || table.contains("user"))','other == "bad"','other.contains("x")','name != "demo"','instance == "bad"']:
        check(f,filter=f)
    for p in [workspace,'projects/alpha','instances/shared','projects/alpha/instances/local',None]:
        check('rest '+str(p),p,rest=True,pageSize=1)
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
    with tempfile.TemporaryDirectory(prefix='bb-database-list-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='database-list') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/database-list.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/database-list-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
