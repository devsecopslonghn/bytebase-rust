#!/usr/bin/env python3
"""Compare PostgreSQL and MySQL definitions and SDL downloads on disposable metadata databases."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_database_catalog import seed
from verify_database_catalog import state
from base64 import b64decode
from io import BytesIO
from urllib.parse import urlencode
from zipfile import ZipFile


def prepare(urls):
    seed(urls)
    key=dict(name="item_pk",expressions=["tenant","id"],primary=True,unique=True,
             isConstraint=True,type="btree",descending=[False,False])
    table=dict(name="item",owner="alice",comment="O'Brien 東京",columns=[
        dict(name="id",type="integer",position=1),
        dict(name="tenant",type="uuid",position=2,comment="Owner's ID"),
        dict(name="label",type="text",position=3,nullable=True,default="'O''Brien'::text")],indexes=[
             dict(name="by_name",expressions=["label","tenant"],type="btree",descending=[True,False],
                  definition="CREATE INDEX by_name ON public.item USING btree (label DESC NULLS LAST, tenant NULLS FIRST);"),
             dict(name="item_label",expressions=["tenant","label"],type="btree",unique=True,
                  isConstraint=True,deferrable=True,initiallyDeferred=True),
             key,
             dict(name="tenant_label",expressions=["label","id"],type="btree",unique=True)])
    meta=dict(name="demo",schemas=[
        dict(name="public",owner="pg_database_owner",comment="standard public schema",
             tables=[table],views=[dict(name="listed",definition="SELECT id FROM public.item;")]),
        dict(name="extra",owner="alice",comment="l'été 東京",tables=[
            dict(name="events",columns=[dict(name="seq",type="bigint")])])])
    for url in urls:
        sql(url,"""UPDATE instance SET metadata='{"engine":"POSTGRES"}' WHERE resource_id='local';
            UPDATE db_schema SET metadata=$doc$"""+json.dumps(meta)+"""$doc$,
            raw_dump='not the definition' WHERE db_name='demo';
            DELETE FROM audit_log""")


        sql(url,"""INSERT INTO instance(resource_id,workspace,metadata) VALUES ('inno','ws-a','{"engine":"MYSQL"}');
            INSERT INTO db(instance,name,project) VALUES ('inno','demo','alpha'),('inno','hidden','archived');
            INSERT INTO db_schema(instance,db_name,metadata,raw_dump)
            SELECT 'inno',name,$mysql$"""+json.dumps(mysql_metadata())+"""$mysql$,'not the definition'
            FROM db WHERE instance='inno'""")


def mysql_metadata():
    ledger=dict(name='ledger',engine='InnoDB',charset='utf8mb4',collation='utf8mb4_0900_ai_ci',comment='Hà Nội',
        columns=[dict(name='id',position=1,type='bigint',default='AUTO_INCREMENT'),
                 dict(name='amount',position=2,type='int',default='0'),
                 dict(name='title',position=3,type='varchar(64)',nullable=True,default='NULL',
                      characterSet='utf8mb4',collation='utf8mb4_0900_ai_ci',comment='Title'),
                 dict(name='doubled',position=4,type='bigint',nullable=True,default='NULL',
                      generation=dict(type='TYPE_STORED',expression='(`amount` * 2)'))],
        indexes=[dict(name='z_name',type='BTREE',expressions=['title'],keyLength=['12'],visible=True),
                 dict(name='PRIMARY',type='BTREE',primary=True,unique=True,visible=True,expressions=['id']),
                 dict(name='a_amount',type='BTREE',visible=True,expressions=['amount','title'],descending=[True,False])])
    def simple(name):
        return dict(name=name,engine='InnoDB',columns=[dict(name='k',type='int',position=1)])
    return dict(name='demo',schemas=[dict(tables=[ledger,simple('A B'),simple('a.b'),simple('東京')])])


def mysql_cases():
    base='instances/inno/databases/demo'
    preview=dict(schemas=[dict(tables=[dict(name='draft',engine='InnoDB',columns=[
        dict(name='id',position=1,type='int'),dict(name='cost',position=2,type='bigint',default='5')])])])
    for label,params,opts in [
            ('database',dict(type='DATABASE'),{}),('database rest',dict(type='DATABASE'),dict(rest=True)),
            ('table',dict(type='TABLE',object='ledger'),{}),('no primary key',dict(type='TABLE',object='A B'),dict(rest=True)),
            ('missing table',dict(type='TABLE',object='bad'),{}),('schema',dict(type='SCHEMA'),{}),
            ('wrong schema',dict(type='TABLE',schema='public',object='ledger'),{}),
            ('missing view',dict(type='VIEW',object='absent'),{}),('draft',dict(metadata=preview),{}),
            ('anonymous',dict(type='DATABASE'),dict(subject='')),('member',dict(type='DATABASE'),dict(subject=USER)),
            ('draft denied',dict(metadata=preview),dict(subject=USER,name=base.replace('demo','hidden'))),
            ('sdl',{},dict(sdl=True)),('zip',dict(format='MULTI_FILE'),dict(sdl=True)),
            ('zip rest',dict(format=2),dict(sdl=True,rest=True)),
            ('sdl denied',{},dict(sdl=True,subject=USER,name=base.replace('demo','hidden'))),
            ('bad format',dict(format=9),dict(sdl=True))]:
        yield label,dict(params=params,**{'name':base,**opts})



def draft(table='pending'):
    return dict(name='instances/foreign/databases/other',characterSet='UTF8',
        schemas=[dict(name='public', tables=[dict(name=table,columns=[
            dict(name='id',type='bigint',position=1),
            dict(name='score',type='integer',position=2,default='3',comment="Owner's score"),
            dict(name='note',type='text',position=3,nullable=True)],
            indexes=[dict(name='proposed_pk',primary=True,unique=True,isConstraint=True,expressions=['id']),
                     dict(name='by_score',expressions=['score'],descending=[True])])])])


def cases():
    shared='instances/shared/databases/demo'
    local='projects/alpha/instances/local/databases/demo'
    for sdl in (False,True):
        base=dict(sdl=sdl,params={} if sdl else dict(type='DATABASE'))
        for label,opts in [
            ('anonymous',dict(subject='')),('member',dict(subject=USER)),
            ('denied',dict(name=shared.replace('demo','denied'),subject=USER)),
            ('local',dict(name=local)),('malformed',dict(name='bad')),
            ('missing',dict(name=shared.replace('demo','unknown'))),
            ('outside',dict(name='instances/foreign/databases/other')),
            ('shared',{}),('REST',dict(rest=True))]:
            yield ('sdl ' if sdl else 'definition ')+label,dict(**base,**opts)
    yield 'zip',dict(sdl=True,params=dict(format='MULTI_FILE'))
    yield 'local zip',dict(sdl=True,params=dict(format=2),name=local,rest=True)
    yield 'single',dict(sdl=True,params=dict(format='SINGLE_FILE'))
    yield 'unknown format',dict(sdl=True,params=dict(format=9))
    yield 'missing metadata',dict(params={})
    for label,opts in [
            ('draft',{}),('draft scoped',dict(name=local)),
            ('draft member',dict(subject=USER)),('draft anonymous',dict(subject='')),
            ('draft denied',dict(name=shared.replace('demo','denied'),subject=USER)),
            ('draft outside',dict(name='instances/foreign/databases/other')),
            ('draft missing',dict(name=shared.replace('demo','missing')))]:
        yield label,dict(params=dict(metadata=draft()),**opts)
    yield 'empty draft',dict(params=dict(metadata={}))
    yield 'explicit object',dict(params=dict(type='TABLE',schema='public',object='item',metadata=draft()))
    yield 'explicit database',dict(params=dict(type='DATABASE',metadata=draft()))
    yield 'quoted draft',dict(params=dict(metadata=draft('new"item')))
    for kind,schema,obj in [('TABLE','public','item'),('VIEW','public','listed'),
                            ('SCHEMA','extra',''),('SCHEMA','missing',''),
                            ('TABLE','public','missing'),('VIEW','public','missing')]:
        yield f'{kind} {schema} {obj}'.strip(),dict(params=dict(type=kind,schema=schema,object=obj))
    yield 'REST table',dict(params=dict(type='TABLE',schema='public',object='item'),name=local,rest=True)


def invoke(port,params,name='instances/shared/databases/demo',subject=OWNER,sdl=False,rest=False):
    headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
    name+='/sdlSchema' if sdl else '/schemaString'
    method='GetDatabaseSDLSchema' if sdl else 'GetSchemaString'
    if rest:
        reply=rest_call(port,'GET','/v1/'+name+'?'+urlencode(params),None,headers)
    else:
        reply=call(port,dict(name=name,**params),'','/bytebase.v1.DatabaseService/'+method,headers)
    body=reply['body']
    if sdl and reply['status']==200:
        raw=b64decode(body.pop('schema',''),validate=True)
        if body['contentType']=='application/zip':
            with ZipFile(BytesIO(raw)) as z:
                assert z.testzip() is None and len(set(z.namelist()))==len(z.namelist())
                body['files']={path:z.read(path).decode() for path in z.namelist()}
        else:
            body['text']=raw.decode()
    return reply


def verify(urls,ports):
    prepare(urls)
    before=[state(url) for url in urls]
    records=[]
    for label,opts in cases():
        a,b=[invoke(port,**opts) for port in ports]
        assert a==b,(label,a,b)
        if label in ('zip','local zip'):
            assert 'schemas/public/tables/item.sql' in a['body']['files']
        if label in ('definition shared','sdl shared','TABLE public item'):
            text = a['body']['text' if opts.get('sdl') else 'schemaString']
            assert 'PRIMARY KEY (tenant, id)' in text
            assert 'UNIQUE (tenant, label) DEFERRABLE INITIALLY DEFERRED' in text
            assert 'label DESC NULLS LAST, tenant NULLS FIRST' in text
            assert "DEFAULT 'O''Brien'::text" in text
        if label in ('draft','draft scoped','quoted draft'):
            assert a['status']==200,a
            text=a['body']['schemaString']
            assert 'DEFAULT 3 NOT NULL' in text and 'by_score' in text and 'item_pk' not in text
        if label in ('explicit object','explicit database'):
            assert 'item_pk' in a['body']['schemaString'] and 'by_score' not in a['body']['schemaString']
        if label in ('draft denied','draft outside','draft anonymous','draft missing'):
            assert a['status']!=200 and 'by_score' not in str(a)
        records.append(dict(name=label,reply=a))
    for label,opts in mysql_cases():
        a,b=[invoke(port,**opts) for port in ports]
        assert a==b,(label,a,b)
        if label in ('database','database rest','table','no primary key','draft','sdl','zip','zip rest'):
            assert a['status']==200 and 'not the definition' not in str(a),a
        if label in ('draft denied','sdl denied','anonymous'):
            assert a['status']!=200 and 'CREATE TABLE' not in str(a),a
        if label=='draft':
            assert 'draft' in a['body']['schemaString'] and 'ledger' not in a['body']['schemaString']
        if label=='sdl':
            single=a['body']['text']
            assert single.index('a_amount')<single.index('z_name')
        if label.startswith('zip'):
            files=a['body']['files']
            assert set(files)=={'tables/A_B.sql','tables/a_b_1.sql','tables/ledger.sql','tables/_.sql'},files
            assert all(text in single for text in files.values()),files
        records.append(dict(name='mysql '+label,reply=a))
    with ThreadPoolExecutor(max_workers=2) as pool:
        def preview(port):
            def request(table):
                reply=invoke(port,params=dict(metadata=draft(table)))
                ddl=reply['body']['schemaString']
                assert f'"public"."{table}"' in ddl
                return reply
            return list(pool.map(request,['draft_one','draft_two']))
        left,right=map(preview,ports)
        assert left==right
        records.extend(dict(name=f'parallel draft {i}',reply=value) for i,value in enumerate(left))
    for url,original in zip(urls,before):
        assert state(url)==original
        assert sql(url,'SELECT count(*) FROM audit_log').strip()=='0'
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
    with tempfile.TemporaryDirectory(prefix='bb-schema-export-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=1','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='schema-export') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/schema-export.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/schema-export-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
