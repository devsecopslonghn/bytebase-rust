#!/usr/bin/env python3
"""Compare stored database metadata, filters and limits on disposable metadata databases."""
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
    column=dict(name="id",type="integer",position=1,default="1",comment="PK",nullable=False)
    calc=dict(name="twice",type="integer",position=2,generation=dict(type="TYPE_STORED",expression="id * 2"),nullable=True)
    table=dict(name="users",columns=[column,calc],indexes=[dict(name="pk",unique=True,primary=True,expressions=["id"])],rowCount="42",dataSize="100",comment="User table")
    sch=dict(name="public",owner="tester",tables=[table,dict(name="User_Log")],views=[dict(name="active",definition="SELECT id FROM users",columns=[column])],functions=[dict(name="f",definition="select 1")],externalTables=[dict(name="remote")])
    payload=dict(name="demo",characterSet="utf8",owner="tester",collation="C",schemas=[sch,dict(name="other",tables=[dict(name="one"),dict(name="two")])])
    for url in urls:
        sql(url,"UPDATE db_schema SET metadata='"+json.dumps(payload)+"' WHERE instance='shared' AND db_name='demo'")
    records=[]
    shared='instances/shared/databases/demo/metadata'
    local='projects/alpha/instances/local/databases/demo/metadata'
    def check(label,name=shared,subject=OWNER,rest=False,**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        answers=[]
        for url,port in zip(urls,ports):
            reply=rest_call(port,'GET','/v1/'+name+'?'+urlencode(fields),None,headers) if rest else call(port,dict(name=name,**fields),'','/bytebase.v1.DatabaseService/GetDatabaseMetadata',headers)
            answers.append(reply)
        a=answers[0]
        assert answers[0]==answers[1],(label,answers)
        if label=='shared':
            item=a['body']['schemas'][0]['tables'][0]
            assert item['columns'][0]['hasDefault']
            assert item['columns'][1]['generation']['type']=='STORED'
        if label=='limit':
            assert [len(s['tables']) for s in a['body']['schemas']]==[1,1]
        if label=='REST':
            assert 'views' not in a['body']['schemas'][0]
        records.append(dict(name=label,reply=a))
    check('anon',subject='')
    check('shared')
    check('local',local)
    check('local REST',local,rest=True)
    check('REST',rest=True,limit=1,filter='table.contains("user")')
    check('member',subject=USER)
    check('denied',shared.replace('demo','denied'),USER)
    check('bad','bad')
    check('suffix',shared.replace('/metadata','/meta'))
    check('missing',shared.replace('demo','missing'))
    check('foreign','instances/foreign/databases/other/metadata')
    check('gone',shared.replace('demo','gone'))
    check('retired',shared.replace('shared','retired'))
    check('archive','projects/archived/instances/owned-archive/databases/demo/metadata')
    check('empty',shared.replace('demo','empty'))
    for f in ['schema == "PUBLIC"','schema == "absent"','table == "USERS"','table == "User_Log"','table.contains("USER")','schema == "public" && table.contains("Log")','other == "x"','other.contains("x")','table != "x"','schema == "x" || table == "users"','table == 1','table.contains(1)','true','foo']:
        check(f,filter=f)
    check('limit',limit=1)
    check('negative',limit=-1)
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
    with tempfile.TemporaryDirectory(prefix='bb-database-metadata-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='database-metadata') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/database-metadata.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/database-metadata-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
