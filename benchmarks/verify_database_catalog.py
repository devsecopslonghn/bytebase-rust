#!/usr/bin/env python3
"""Compare database catalog lookup, semantic type validation, storage and audits."""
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


def seed(urls):
    from verify_org_read import seed as seed_project
    seed_project(urls)
    for url in urls:
        sql(url,"""INSERT INTO instance(resource_id,workspace,project,metadata) VALUES
            ('owned-archive','ws-a','archived','{}'),('retired','ws-a',NULL,'{}'),('shared','ws-a',NULL,'{"engine":"POSTGRES"}'),('local','ws-a','alpha','{"engine":"MYSQL"}'),('foreign','old',NULL,'{"engine":"POSTGRES"}');
            UPDATE instance SET deleted=true WHERE resource_id='retired';
            INSERT INTO db(instance,name,project,deleted) VALUES
            ('owned-archive','demo','archived',false),('retired','demo','alpha',false),('shared','demo','alpha',false),('shared','empty','alpha',false),
            ('shared','gone','alpha',true),('local','demo','alpha',false),
            ('shared','denied','archived',false),('foreign','other','outside',false);
            INSERT INTO db_schema(instance,db_name,metadata,config) VALUES
            ('shared','demo','{"schemas":[{"name":"public"}]}','{"schemas":[{"name":"public","tables":[{"name":"users","columns":[{"name":"email","semanticType":"bb.email","classification":"2-3"}]},{"name":"empty"}]}]}'),
            ('local','demo','{"schemas":[{}]}','{}'),
            ('shared','gone','{}','{"schemas":[{"name":"old"}]}'),
            ('shared','denied','{}','{}'),
            ('foreign','other','{}','{}');
            INSERT INTO setting(workspace,name,value) VALUES ('ws-a','SEMANTIC_TYPES','{"types":[{"id":"local-data","title":"Local"}]}')""")

def state(url):
    return json.loads(sql(url,"SELECT json_agg(s ORDER BY instance,db_name) FROM db_schema s"))

def verify(urls,ports):
    seed(urls)
    records=[]
    shared='instances/shared/databases/demo/catalog'
    local='projects/alpha/instances/local/databases/demo/catalog'
    def check(label,status=200,*,name=shared,subject=OWNER,rest=False,schemas=None):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        update=schemas is not None
        method='UpdateDatabaseCatalog' if update else 'GetDatabaseCatalog'
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                reply=rest_call(port,'PATCH' if update else 'GET','/v1/'+name,dict(schemas=schemas) if update else None,headers)
            else:
                req=dict(catalog=dict(name=name,schemas=schemas)) if update else dict(name=name)
                reply=call(port,req,'','/bytebase.v1.DatabaseCatalogService/'+method,headers)
            after=state(url)
            if status!=200 or not update:
                assert before==after,label
            answers.append((reply,snapshot(url)['audit'],after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert one==two,(label,one,two)
        records.append(dict(name=label,status=status,body=a['body'],audit=left))
    check('anonymous',401,subject='')
    check('malformed',400,name='bad')
    check('shared')
    check('local',name=local,rest=True)
    check('member',subject=USER)
    check('unassigned',403,name=shared.replace('demo','denied'),subject=USER)
    check('outside',404,name='instances/foreign/databases/other/catalog')
    check('missing instance',404,name=shared.replace('shared','missing'))
    check('missing database',404,name=shared.replace('demo','unknown'))
    check('missing schema',name=shared.replace('demo','empty'))
    check('archived owner',404,name='projects/archived/instances/owned-archive/databases/demo/catalog')
    check('retired read',name=shared.replace('shared','retired'))
    check('retired write',404,name=shared.replace('shared','retired'),schemas=[])
    check('deleted',name=shared.replace('demo','gone'))
    check('unqualified',404,name=local.removeprefix('projects/alpha/'))
    check('qualified',404,name='projects/alpha/'+shared)
    check('other project',404,name=local.replace('alpha','archived'))
    check('no schema',400,name=shared.replace('demo','empty'),schemas=[])
    check('deleted write',404,name=shared.replace('demo','gone'),schemas=[])
    check('denied',403,name=shared.replace('demo','denied'),schemas=[],subject=USER)
    check('blank',400,schemas=[{}])
    def columns(**opts):
        return [dict(name='public',tables=[dict(name='users',columns=dict(columns=[dict(name='value',**opts)]))])]
    def obj(semantic):
        return dict(type='OBJECT',structKind=dict(properties={'names':dict(type='ARRAY',arrayKind=dict(kind=dict(type='STRING',semanticType=semantic)))}))
    check('bad semantic',400,schemas=columns(semanticType='oops'))
    check('bad nested',400,schemas=columns(objectSchema=obj('oops')))
    check('nested',schemas=columns(objectSchema=obj('bb.email'),classification='2-3'),subject=USER)
    check('read nested',rest=True)
    check('custom',schemas=columns(semanticType='local-data'),rest=True)
    check('object table',name=local,schemas=[dict(tables=[dict(name='events',objectSchema=obj('bb.default'))])],rest=True)
    check('read object',name=local)
    for url in urls:
        sql(url,"""CREATE FUNCTION reject_catalog() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'catalog fixture failure'; END $$;
            CREATE TRIGGER reject_catalog BEFORE UPDATE OF config ON db_schema
            FOR EACH ROW EXECUTE FUNCTION reject_catalog()""")
    check('rollback',500,schemas=[])
    for url in urls:
        sql(url,"DROP TRIGGER reject_catalog ON db_schema; DROP FUNCTION reject_catalog()")
    check('read after rollback')
    check('clear',schemas=[])
    check('cleared')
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
    with tempfile.TemporaryDirectory(prefix='bb-database-catalog-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='database-catalog') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/database-catalog.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert state(urls[0])==state(urls[1])

    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/database-catalog-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
