#!/usr/bin/env python3
"""Compare instance reads, role redaction, filters and pagination on disposable metadata databases."""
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
    metadata=dict(title='Shared PG',engine='POSTGRES',version='16.4',externalLink='https://example.invalid',
        syncInterval='300s',labels={'stage':'prod'},syncDatabases={'databases':['demo']},
        roles=[dict(name='postgres',attribute='LOGIN'),dict(name='reader',attribute="GRANT SELECT IDENTIFIED BY PASSWORD 'private-fixture'"),dict(name='test',attribute="IDENTIFIED VIA plugin USING 'private-fixture'")],
        dataSources=[dict(type='ADMIN',id='main',host='pg_one',port='5432',username='tester',password='private-fixture')])
    for url in urls:
        sql(url,"UPDATE instance SET environment='prod',metadata=$fixture$"+json.dumps(metadata)+"$fixture$ WHERE resource_id='shared'; UPDATE instance SET metadata=metadata || '{\"title\":\"Local\",\"activation\":true}'::jsonb WHERE resource_id='local'")
    records=[]
    shared='instances/shared'
    local='projects/alpha/instances/local'
    def check(label,name=None,subject=OWNER,rest=False,**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        answers=[]
        path='/bytebase.v1.InstanceService/'+('GetInstance' if name else 'ListInstances')
        req=dict(name=name) if name else fields
        route='/v1/'+(name or ((fields['parent']+'/' if 'parent' in fields else '')+'instances?'+urlencode({k:v for k,v in fields.items() if k!='parent'})))
        for url,port in zip(urls,ports):
            reply=rest_call(port,'GET',route,None,headers) if rest else call(port,req,'',path,headers)
            assert 'private-fixture' not in json.dumps(reply)
            answers.append(reply)
        a=answers[0]
        if label in ('host == "pg_one"','port == "5432"'):
            assert a['status']==500 and 'SQLSTATE 42P18' in a['body']['message']
            assert answers[1]['status']==200 and [row['name'] for row in answers[1]['body']['instances']]==[shared]
            records.append(dict(name=label,go=a,rust=answers[1]))
            return ''
        assert answers[0]==answers[1],(label,answers)
        if label==shared:
            assert a['body']['roles'][1]['attribute'].endswith("'<redacted>'")
            assert a['body']['roles'][2]['attribute'].endswith("'<redacted>'")
        if label=='first':assert a['body'].get('nextPageToken')
        records.append(dict(name=label,reply=a))
        return a['body'].get('nextPageToken','')
    check('anon',shared,subject='')
    for name in [shared,local,'instances/local','instances/foreign','instances/retired','projects/archived/instances/owned-archive','projects/alpha/instances/shared','instances/missing','invalid']:
        check(name,name)
        check('member '+name,name,USER)
    check('REST',shared,rest=True)
    check('local REST',local,rest=True)
    check('list')
    check('member list',subject=USER)
    check('REST list',rest=True)
    check('project REST',rest=True,parent='projects/alpha')
    for p in ['projects/alpha','projects/missing','projects/archived','projects/default','projects/-','invalid','']:
        check('project '+p,parent=p)
        check('member project '+p,parent=p,subject=USER)
    token=check('first',pageSize=1,showDeleted=True)
    check('second',pageSize=1,showDeleted=True,pageToken=token)
    check('invalid token',pageToken='!')
    check('bad order',orderBy='name')
    check('order',orderBy='title desc, environment',showDeleted=True)
    check('project filter',parent='projects/alpha',filter='project == "projects/other"')
    for f in ['name.contains("PG")','name == "Shared PG"','resource_id == "shared"','resource_id.contains("sha")','environment == "environments/prod"','environment == ""','project == "projects/alpha"','engine == "POSTGRES"','!(engine in ["MYSQL"])','engine in []','engine == "bad"','labels.stage == "prod"','labels["stage"] in ["prod"]','state == "DELETED"','state == "BAD"','host == "pg_one"','port == "5432"','host.contains("_one")','port.contains("43")','other == "bad"','other.contains("x")','name != "demo"']:
        check(f,filter=f,showDeleted=True)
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
    with tempfile.TemporaryDirectory(prefix='bb-instance-read-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='instance-read') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/instance-read.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(reviewed_sql_differences=2,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/instance-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
