#!/usr/bin/env python3
"""Compare stored database metadata, filters and limits on disposable metadata databases."""
import argparse
import json
import subprocess
import tempfile
from copy import deepcopy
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


DIFF='instances/shared/databases/current'
SCOPED='projects/alpha/instances/owned/databases/current'
BEFORE=DIFF+'/changelogs/before'
AFTER=DIFF+'/changelogs/after'


def model(*columns,table='reports'):
    schema=dict(name='public')
    if columns:
        schema['tables']=[dict(name=table,columns=[
            dict(name=name,type=kind,position=i,nullable=nullable)
            for i,(name,kind,nullable) in enumerate(columns,1)])]
    return dict(schemas=[schema])


ID=('id','integer',False)
NOTE=('note','text',True)
BASE=model(ID)
NEXT=model(ID,NOTE)
TYPED_COLUMNS=(('price','numeric(12,2)',True),('sku','character varying(24)',True),
               ('sold','timestamp(3) with time zone',True),('updated','timestamp without time zone',True))
TYPED=model(ID,*TYPED_COLUMNS)
PREVIEW_CREATE=('CREATE TABLE "public"."reports" (\n'
                        '    "id" integer NOT NULL,\n    "price" numeric(12,2)\n)')
PREVIEW_EDIT=("ALTER TABLE public.reports ADD COLUMN active boolean NOT NULL DEFAULT true;\n"
                           "ALTER TABLE public.reports ALTER COLUMN id TYPE bigint;\n"
                           "ALTER TABLE public.reports ADD COLUMN note text DEFAULT 'O''Brien'::text;\n"
                           "ALTER TABLE public.reports ADD COLUMN sku character varying(24);\n"
                           "ALTER TABLE public.reports ADD COLUMN sold timestamp(3) with time zone;\n"
                           "ALTER TABLE public.reports ADD COLUMN updated timestamp without time zone")
TYPED_SDL='id integer NOT NULL, price decimal(12, 2), sku varchar(24), sold timestamptz(3), updated timestamp'
TYPED_LOG=DIFF+'/changelogs/typed'


def defaults(meta,**values):
    result=deepcopy(meta)
    for column in result['schemas'][0]['tables'][0]['columns']:
        if column['name'] in values:
            column['default']=values[column['name']]
    return result


PRESET=defaults(NEXT,id='3',note="'O''Brien'::text")
DEFAULT_CASES={
    'set default':(DIFF,BASE,defaults(BASE,id='3')),
    'default and add':(DIFF,BASE,PRESET),
    'required default':(SCOPED,BASE,defaults(model(ID,('active','boolean',False)),active='true')),
    'create defaults':(DIFF.replace('current','blank'),model(),PRESET),
    'drop defaults':(DIFF.replace('current','preset'),PRESET,NEXT),
    'change defaults':(DIFF.replace('current','preset'),PRESET,defaults(NEXT,id='5',note="'abc'::text")),
    'drop column and default':(DIFF.replace('current','preset'),PRESET,BASE),
}


SYNCED=deepcopy(BASE)
SYNCED.update(owner='preview',characterSet='UTF8',collation='C',searchPath='"$user", public')
SYNCED['schemas'][0].update(owner='pg_database_owner',comment='standard public schema')
SYNCED['schemas'][0]['tables'][0].update(owner='preview',dataSize='8192')
SYNCED['schemas'][0]['tables'][0]['columns'][0]['notNullConstraintName']='reports_id_not_null'
SYNCED_NAME=DIFF.replace('current','synced')


def seed_diff(urls):
    for url in urls:
        sql(url,f"""INSERT INTO instance(resource_id,workspace,project,metadata) VALUES
                ('owned','ws-a','alpha','{{"engine":"POSTGRES"}}');
            INSERT INTO db(instance,name,project) VALUES
                ('shared','current','alpha'),('owned','current','alpha'),('shared','blank','alpha'),('shared','preset','alpha'),('shared','synced','alpha');
            INSERT INTO db_schema(instance,db_name,metadata) VALUES
                ('shared','current','{json.dumps(BASE)}'),('owned','current','{json.dumps(BASE)}'),
                ('shared','blank','{json.dumps(model())}'),
                ('shared','synced','{json.dumps(SYNCED)}'),
                ('shared','preset',$doc${json.dumps(PRESET)}$doc$);
            INSERT INTO sync_history(resource_id,instance,db_name,metadata) VALUES
                ('past','shared','current','{json.dumps(model())}'),
                ('future','shared','current','{json.dumps(NEXT)}'),
                ('amounts','shared','current','{json.dumps(TYPED)}');
            INSERT INTO changelog(resource_id,instance,db_name,status,sync_history) VALUES
                ('typed','shared','current','DONE','amounts'),
                ('before','shared','current','DONE','past'),
                ('after','shared','current','DONE','future'),
                ('fallback','shared','current','DONE',NULL),
                ('private','shared','denied','DONE',NULL)""")


def diff_cases():
    for op in ('DiffMetadata','DiffSchema'):
        body=dict(targetMetadata=NEXT) if op=='DiffMetadata' else dict(changelog=AFTER)
        for label,name,actor in [('anonymous',DIFF,None),('malformed','bad',OWNER),
                ('member',DIFF,USER),('foreign','instances/foreign/databases/other',OWNER),
                ('missing',DIFF.replace('/current','/missing'),OWNER),
                ('denied',DIFF.replace('/current','/denied'),USER),
                ('unsynced',DIFF.replace('/current','/empty'),OWNER)]:
            yield op+' '+label,op,name,body,actor,False
        yield op+' no target',op,DIFF,{},OWNER,False
    for label,(name,_,target) in DEFAULT_CASES.items():
        yield label,'DiffMetadata',name,dict(targetMetadata=target),OWNER,name==SCOPED
    yield 'unchanged defaults','DiffMetadata',DIFF.replace('current','preset'),dict(targetMetadata=PRESET),OWNER,False
    for label,name,target,rest in [
        ('typed add',SCOPED,TYPED,True),
        ('typed create',DIFF.replace('current','blank'),TYPED,False),
        ('equal',DIFF,BASE,False),('add nullable',DIFF,NEXT,False),
        ('add required',SCOPED,model(ID,('active','boolean',False)),True),
        ('relax',DIFF,model(('id','integer',True)),True),
        ('change type',DIFF,model(('id','bigint',False)),False),
        ('drop table',DIFF,model(),False),('create table',DIFF.replace('current','blank'),NEXT,False),
        ('add two',DIFF,model(ID,NOTE,('flag','boolean',False)),False),
        ('scoped',SCOPED,NEXT,False)]:
        yield label,'DiffMetadata',name,dict(targetMetadata=target),OWNER,rest
    for label,name,target,rest in [
        ('typed history',DIFF,TYPED_LOG,False),('typed reverse',TYPED_LOG,DIFF+'/changelogs/fallback',True),
        ('same project',DIFF,AFTER,False),('same history',AFTER,AFTER,True),
        ('history to history',BEFORE,AFTER,False),('reverse',AFTER,DIFF+'/changelogs/fallback',False),
        ('fallback',DIFF,DIFF+'/changelogs/fallback',True),
        ('missing changelog',DIFF,DIFF+'/changelogs/absent',False),
        ('unknown db',DIFF,'instances/shared/databases/absent/changelogs/private',False),
        ('other project',DIFF,'instances/shared/databases/denied/changelogs/private',False),
        ('other workspace',DIFF,'instances/foreign/databases/other/changelogs/private',False)]:
        yield label,'DiffSchema',name,dict(changelog=target),OWNER,rest
    for label,name,columns,rest in [
        ('synced typed',SYNCED_NAME,TYPED_SDL,False),
        ('synced comment',SYNCED_NAME,'id integer NOT NULL',True),
        ('typed raw',DIFF,TYPED_SDL,False),('typed raw create',BEFORE,TYPED_SDL,True),
        ('typed raw unchanged',TYPED_LOG,TYPED_SDL,False),
        ('raw equal',DIFF,'id integer NOT NULL',False),
        ('raw add',SCOPED,'id integer NOT NULL, note text',True),
        ('raw history',BEFORE,'id integer NOT NULL, note text',True),
        ('raw no schema',DIFF.replace('current','empty'),'id integer',False)]:
        yield label,'DiffSchema',name,dict(schema=f'CREATE TABLE public.reports ({columns});'),OWNER,rest


def diff_call(port,op,name,body,actor,rest):
    headers={'Authorization':'Bearer '+jwt(actor)} if actor else {}
    if rest:
        return rest_call(port,'POST','/v1/'+name+':'+op[0].lower()+op[1:],body,headers)
    return call(port,dict(name=name,**body),'','/bytebase.v1.DatabaseService/'+op,headers)


def diff_state(url):
    return sql(url,"""SELECT (SELECT json_agg(s ORDER BY instance,db_name) FROM db_schema s),
        (SELECT json_agg(h ORDER BY resource_id) FROM sync_history h),
        (SELECT json_agg(c ORDER BY resource_id) FROM changelog c),
        (SELECT count(*) FROM audit_log WHERE payload->>'method' LIKE '%DatabaseService/Diff%')""")



def apply_diffs(records):
    from verify_pg_preview import target
    # Only execute statements from paired, explicitly successful synthetic
    # previews. Roll each one back before trying the next source snapshot.
    examples={
        'typed add':(BASE,TYPED),'typed create':(model(),TYPED),
        'typed raw':(BASE,TYPED),'typed raw create':(model(),TYPED),
        'synced typed':(BASE,TYPED),'synced comment':(BASE,BASE),
        'typed history':(BASE,TYPED),'typed reverse':(TYPED,BASE),
        'add nullable':(BASE,NEXT),
        'add required':(BASE,model(ID,('active','boolean',False))),
        'relax':(BASE,model(('id','integer',True))),
        'change type':(BASE,model(('id','bigint',False))),
        'drop table':(BASE,model()),
        'create table':(model(),NEXT),
        'add two':(BASE,model(ID,NOTE,('flag','boolean',False))),
        'same project':(BASE,NEXT),
        'history to history':(model(),NEXT),
        'reverse':(NEXT,BASE),
        'raw add':(BASE,NEXT),
        'raw history':(model(),NEXT),
    }
    examples.update({key:(old,new) for key,(_,old,new) in DEFAULT_CASES.items()})
    def columns(meta):
        tables=meta['schemas'][0].get('tables',[])
        return tables[0]['columns'] if tables else []
    found=set()
    with tempfile.TemporaryDirectory(prefix='bb-preview-') as tmp,target(Path(tmp)) as port:
        managed=f'postgresql://preview@/alpha?host={tmp}&port={port}'
        for record in records:
            label=record['name']
            if label not in examples:
                continue
            found.add(label)
            old,new=examples[label]
            cols=[c['name']+' '+c['type']+('' if c['nullable'] else ' NOT NULL')+
                  (' DEFAULT '+c['default'] if 'default' in c else '') for c in columns(old)]
            setup=('CREATE TABLE public.reports ('+', '.join(cols)+');') if cols else ''
            assert record['reply']['status']==200,record
            preview=record['reply']['body']['diff']
            result=sql(managed,f"""BEGIN; {setup} {preview};
                SELECT COALESCE(json_agg(json_build_array(column_name,format_type(a.atttypid,a.atttypmod),
                    is_nullable='YES',column_default)
                    ORDER BY ordinal_position),'[]') FROM information_schema.columns
                    JOIN pg_attribute a ON a.attrelid=to_regclass('public.reports') AND a.attname=column_name
                    WHERE table_schema='public' AND table_name='reports'; ROLLBACK;""")
            expected=[[c['name'],c['type'],c['nullable'],c.get('default')] for c in columns(new)]
            assert json.loads(result)==expected,(label,preview,result,expected)
            record['applied']=expected
            assert sql(managed,"SELECT to_regclass('public.reports') IS NULL")=='t'
    assert found==set(examples)


def verify_diff(urls,ports):
    seed_diff(urls)
    before=list(map(diff_state,urls))
    records=[]
    for label,*args in diff_cases():
        a,b=[diff_call(port,*args) for port in ports]
        assert a==b,(label,a,b)
        if label in ('synced typed','synced comment'):
            assert a['status']==200 and a['body']['diff'].endswith('COMMENT ON SCHEMA "public" IS NULL'),a
        if label=='typed raw unchanged':
            assert a['status']==200 and not a['body'].get('diff'),a
        records.append(dict(name=label,reply=a))
    for op,body in [
            ('DiffMetadata',dict(targetMetadata=model(ID,('val','numeric(8,3) UNIQUE',True)))),
            ('DiffSchema',dict(schema='CREATE TABLE public.reports (id integer, amount numeric(12,2) CHECK (amount))')),
            ('DiffMetadata',dict(targetMetadata=defaults(BASE,id='now()'))),
            ('DiffMetadata',dict(targetMetadata=dict(schemas=[dict(name="public",views=[dict(name="summary",definition="SELECT 1")])]))),
            ('DiffSchema',dict(schema='CREATE TABLE public.reports (id integer); SELECT 1'))]:
        denied=diff_call(ports[1],op,DIFF,body,OWNER,False)
        assert denied['body']['code']=='unimplemented',denied
    assert before==list(map(diff_state,urls))
    apply_diffs(records)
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
            records.extend(verify_diff(urls,[port,rust]))
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/database-metadata.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(rust_guards=5,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/database-metadata-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
