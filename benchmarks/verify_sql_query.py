#!/usr/bin/env python3
"""Run the SQL editor against isolated PostgreSQL and metadata stores."""
import argparse
from contextlib import ExitStack
import json
import re
from pathlib import Path
import subprocess
import tempfile

from verify_database_catalog import seed
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor
from verify_org_read import OWNER, USER
from verify_pg_preview import target
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_task_pg import admin_metadata

METHOD = '/bytebase.v1.SQLService/Query'
NAME = 'instances/shared/databases/alpha'
SCOPED = 'projects/alpha/instances/local/databases/alpha'


def prepare(urls, numbers):
    seed(urls)
    for url, number in zip(urls, numbers):
        metadata = admin_metadata(number)
        source = json.loads(metadata)['dataSources'][0]
        readers = [dict(source,id=f'reader-{index}',type='READ_ONLY') for index in (1,2)]
        multi = json.dumps(dict(engine='POSTGRES',activation=True,dataSources=[source,*readers]))
        reader = json.dumps(dict(engine='POSTGRES',activation=True,dataSources=[source,readers[0]]))
        sql(url, f"""DELETE FROM policy WHERE type IN ('QUERY_DATA','MASKING_EXEMPTION','MASKING_RULE');
            INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','other','Other');
            INSERT INTO instance(workspace,resource_id,metadata) VALUES
              ('ws-a','unconfigured','{{"engine":"POSTGRES"}}'),
              ('ws-a','multiple',$src${multi}$src$),
              ('ws-a','reader',$src${reader}$src$);
            INSERT INTO db(instance,project,name) VALUES ('unconfigured','alpha','alpha'),
              ('reader','alpha','alpha'),('multiple','alpha','alpha'),('shared','other','zulu');
            UPDATE instance SET metadata=$meta${metadata}$meta$ WHERE resource_id IN ('shared','local');
            INSERT INTO db(instance,project,name) VALUES ('shared','alpha','alpha'),('local','alpha','alpha');
            INSERT INTO db_schema(instance,db_name,metadata)
              SELECT id,'alpha','{{"schemas":[{{"name":"public"}}]}}'
              FROM unnest(ARRAY['shared','local','reader','multiple']) id""")


def explain_cases():
    yield 'explain default',dict(explain=True)
    yield 'explain limit',dict(explain=True,limit=1,statement='SELECT 42 AS result')
    yield 'explain member',dict(explain=True,subject=USER)
    yield 'explain batch',dict(explain=True,statement="SELECT 1; SELECT 'a;b';")
    for fmt in ['TEXT','JSON','XML','YAML',99]:
        yield 'explain '+str(fmt),dict(explain=True,queryOption=dict(explainFormat=fmt))
    yield 'REST explain',dict(explain=True,rest=True,name=SCOPED,queryOption=dict(explainFormat='JSON'))


def cases():
    yield from explain_cases()
    yield 'anonymous', dict(subject=None)
    yield 'invalid', dict(name='bad')
    yield 'missing instance', dict(name='instances/missing/databases/demo')
    yield 'missing database', dict(name='instances/shared/databases/unknown')
    yield 'foreign', dict(name='instances/foreign/databases/other')
    yield 'deleted', dict(name='instances/shared/databases/gone')
    yield 'archived project', dict(name='projects/archived/instances/owned-archive/databases/demo')
    yield 'shared mismatch', dict(name='projects/alpha/'+NAME)
    yield 'scoped mismatch', dict(name='instances/local/databases/alpha')
    yield 'forbidden project', dict(name='instances/shared/databases/zulu',subject=USER)
    yield 'no admin', dict(name='instances/unconfigured/databases/alpha')
    yield 'ambiguous readers', dict(name='instances/multiple/databases/alpha')
    yield 'default reader', dict(name='instances/reader/databases/alpha')
    yield 'explicit reader', dict(name='instances/multiple/databases/alpha',dataSourceId='reader-2')
    yield 'explicit admin with reader', dict(name='instances/reader/databases/alpha',dataSourceId='admin')
    yield 'unknown source', dict(dataSourceId='absent')
    yield 'shared', dict()
    yield 'scoped', dict(name=SCOPED, dataSourceId='admin')
    yield 'member', dict(subject=USER)
    yield 'editor', dict(schema='public', limit=100, queryOption={})
    yield 'REST', dict(rest=True)
    yield 'scoped REST', dict(name=SCOPED, rest=True)
    yield 'types', dict(statement="SELECT 12, -3, TRUE, NULL, 'Hà Nội';")
    yield 'batch', dict(statement="SELECT 42; SELECT 'a;b', FALSE;")
    yield 'aliases', dict(statement='SELECT 1 AS id, FALSE AS "Is live", NULL AS "n";')
    yield 'quoted alias', dict(statement='SELECT 42 AS "a;""b";')
    yield 'large integer', dict(statement='SELECT 9007199254740993;')
    yield 'decimal', dict(statement='SELECT -1.25;')
    yield 'limit without terminator', dict(statement='SELECT 9', limit=5)
    yield 'limit batch', dict(statement='SELECT 99; SELECT 10;', limit=2)
    yield 'escaped string', dict(statement="SELECT 'it''s Friday', 'x;y';")


def invoke(url, port, *, name=NAME, subject=OWNER, rest=False, statement='SELECT 42;', **opts):
    headers = {'Authorization':'Bearer '+jwt(subject)} if subject else {}
    sql(url, 'DELETE FROM audit_log; DELETE FROM query_history')
    request = dict(statement=statement, **opts)
    if rest:
        reply = rest_call(port,'POST','/v1/'+name+':query',request,headers)
    else:
        reply = call(port,dict(name=name, **request),'',METHOD,headers)
    history = json.loads(sql(url, """SELECT coalesce(json_agg(json_build_array(creator,project,database,
        statement,type,payload) ORDER BY created_at),'[]') FROM query_history"""))
    return dict(reply=reply, history=history, audit=snapshot(url)['audit'] or [])


def checked(observation):
    reply = observation['reply']
    history = observation['history']
    audit = observation['audit']
    if reply['status'] != 200:
        assert history == [], observation
        return observation
    assert len(audit)==len(history)==1,observation
    logged = audit[0]['response']['results']
    results = reply['body']['results']
    assert len(results)==len(logged)>0
    for entry, result in zip(logged,results):
        assert 'rows' not in entry and len(result['rows']) == 1
        latency=result.pop('latency')
        assert latency==entry.pop('latency') and re.fullmatch(r'\d+(?:\.\d{1,9})?s',latency)
    assert re.fullmatch(r'\d+(?:\.\d{1,9})?s',history[0][-1].pop('duration'))
    return observation


def exercise(root, go, rust, source):
    with ExitStack() as stack:
        numbers = []
        for side in ('reference', 'candidate'):
            path = root / side
            path.mkdir()
            numbers.append(stack.enter_context(target(path)))
        urls, g, r = stack.enter_context(servers(root, go, rust, prefix='sql-query'))
        prepare(urls,numbers)
        records = []
        for label, options in cases():
            answers = [checked(invoke(url, port, **options)) for url, port in zip(urls, [g,r])]
            assert answers[0] == answers[1], (label, answers)
            if options.get('explain') and answers[0]['reply']['status']==200:
                for result in answers[0]['reply']['body']['results']:
                    assert result['queryPlan']['format'] in ('TEXT','JSON','XML','YAML')
                    assert not result['queryPlan'].get('executed') and 'masked' not in result
            records.append(dict(label=label, **answers[0]))
        for label, statement in [('relation', 'SELECT * FROM accounts;'),
                                 ('partial batch', 'SELECT 42; UPDATE accounts SET x=2;'),
                                 ('oversized batch', 'SELECT 1;'*33)]:
            blocked = invoke(urls[1],r,statement=statement)
            assert blocked['reply']['body'].get('code')=='unimplemented', (label,blocked)
            assert not blocked['history'] and len(blocked['audit'])==1
        web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/sql-query.mjs',
            f'http://127.0.0.1:{g}', f'http://127.0.0.1:{r}', auth_descriptor(source,'go',root)],
            input=jwt(OWNER), text=True))
        assert len(web)==12
        return records,web


def licensed_routes(root, source):
    from verify_workspace_rotate import licensed_pair
    go,rust,key,plans=licensed_pair(source,root,plans=True)
    records=[]
    with ExitStack() as stack:
        numbers=[]
        for side in ('reference','candidate'):
            path=root/side
            path.mkdir()
            numbers.append(stack.enter_context(target(path)))
        for plan in ('TEAM','ENTERPRISE'):
            path=root/plan
            path.mkdir()
            with servers(path,go,rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},
                         prefix='sql-reader-'+plan) as (urls,g,r):
                prepare(urls,numbers)
                for url in urls:
                    # Break the admin credentials. A successful read must use the chosen reader.
                    sql(url,"""UPDATE setting SET value=jsonb_build_object('license','"""+plans[plan]+"""')
                        WHERE workspace='ws-a' AND name='SYSTEM';
                        UPDATE instance SET metadata=jsonb_set(metadata,'{dataSources,0,username}','"unused_admin"')
                        WHERE resource_id IN ('reader','multiple');
                        UPDATE instance SET metadata=jsonb_set(metadata,'{dataSources,1,username}','"unused_reader"')
                        WHERE resource_id='multiple'""")
                for label,instance,opts,status in [
                    ('automatic','reader',{},200),
                    ('explain','reader',dict(explain=True,queryOption=dict(explainFormat='JSON')),200),
                    ('columns','reader',dict(statement='SELECT 1 AS id, TRUE, NULL;'),200),
                    ('explicit','reader',dict(dataSourceId='reader-1',rest=True),200),
                    ('multiple','multiple',dict(dataSourceId='reader-2'),200),
                    ('ambiguous','multiple',{},400),
                    ('admin','reader',dict(dataSourceId='admin'),403),
                    ('unknown','multiple',dict(dataSourceId='unknown'),404)]:
                    name=f'instances/{instance}/databases/alpha'
                    answers=[checked(invoke(url,port,name=name,**opts)) for url,port in zip(urls,[g,r])]
                    assert answers[0]==answers[1] and answers[0]['reply']['status']==status,(label,plan,answers)
                    records.append(dict(label=plan+' '+label,**answers[0]))
    return records


def main():
    parser = argparse.ArgumentParser()
    for key in ('source','binary','go-binary'):
        parser.add_argument('--'+key, type=Path, required=True)
    args = parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=args.source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-query-') as tmp:
        cases_run,web = exercise(Path(tmp), args.go_binary.resolve(), args.binary.resolve(),args.source.resolve())
        licensed = Path(tmp)/'licensed'
        licensed.mkdir()
        cases_run.extend(licensed_routes(licensed,args.source.resolve()))
    summary = dict(source=PIN,cases=len(cases_run),web_calls=len(web),rust_guards=3,status='passed',services_cleaned=True)
    Path('benchmarks/results/sql-query-cases.json').write_text(
        json.dumps(dict(summary=summary,cases=cases_run,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
