#!/usr/bin/env python3
"""Compare stored database schema reads on disposable metadata databases."""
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
    seed(urls)
    ddl="CREATE TABLE demo(id INT);\n-- 東京\n"
    for url in urls:
        sql(url,"UPDATE db_schema SET raw_dump='"+ddl+"' WHERE db_name='demo'")
    records=[]
    shared='instances/shared/databases/demo/schema'
    local='projects/alpha/instances/local/databases/demo/schema'
    def check(label,name=shared,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        answers=[]
        for url,port in zip(urls,ports):
            reply=rest_call(port,'GET','/v1/'+name,None,headers) if rest else call(port,dict(name=name),'','/bytebase.v1.DatabaseService/GetDatabaseSchema',headers)
            answers.append(reply)
        a=answers[0]
        assert answers[0]==answers[1],(label,answers)
        if label in ('shared','local','member','REST','local REST'):
            assert a['body']['schema']==ddl
        records.append(dict(name=label,reply=a))
    check('anon',subject='')
    check('shared')
    check('local',local)
    check('local REST',local,rest=True)
    check('REST',rest=True)
    check('member',subject=USER)
    check('denied',shared.replace('demo','denied'),USER)
    check('bad','bad')
    check('suffix',shared.replace('/schema','/meta'))
    check('missing',shared.replace('demo','missing'))
    check('foreign','instances/foreign/databases/other/schema')
    check('gone',shared.replace('demo','gone'))
    check('retired',shared.replace('shared','retired'))
    check('archive','projects/archived/instances/owned-archive/databases/demo/schema')
    check('empty',shared.replace('demo','empty'))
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
    with tempfile.TemporaryDirectory(prefix='bb-database-schema-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='database-schema') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/database-schema.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/database-schema-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
