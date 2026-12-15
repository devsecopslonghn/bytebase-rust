#!/usr/bin/env python3
"""Compare PostgreSQL definitions and SDL downloads on disposable metadata databases."""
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
from verify_database_catalog import state
from base64 import b64decode
from io import BytesIO
from urllib.parse import urlencode
from zipfile import ZipFile


def prepare(urls):
    seed(urls)
    key=dict(name="item_pk",expressions=["tenant","id"],primary=True,unique=True,
             isConstraint=True,type="btree",descending=[False,False])
    table=dict(name="item",owner="alice",columns=[
        dict(name="id",type="integer",position=1),
        dict(name="tenant",type="uuid",position=2),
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
        records.append(dict(name=label,reply=a))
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
