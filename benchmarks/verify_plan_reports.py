#!/usr/bin/env python3
"""Compare live plan check worker transitions and persisted reports."""
import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
import time
from verify_plan_create import change
from verify_org_read import OWNER
from verify_plan_read import seed_plans


def verify(urls,ports,number,managed_url):
    from verify_task_pg import admin_metadata
    seed_plans(urls)
    small=hashlib.sha256(b'SELECT 1').hexdigest()
    large=hashlib.sha256(b' '*(2*1024*1024)+b'SELECT 1').hexdigest()
    batch=hashlib.sha256(b'SELECT NULL, TRUE, -1.25; SELECT 42;').hexdigest()
    text="SELECT 'Đà Nẵng, x;y', 'it''s', ''; SELECT 42;"
    quoted=hashlib.sha256(text.encode()).hexdigest()
    cases=[
        ('missing instance','instances/absent/databases/db',small),
        ('deleted instance','instances/deleted/databases/db',small),
        ('missing database','instances/local/databases/absent',small),
        ('deleted database','instances/local/databases/retired',small),
        ('owner prefix required','instances/scoped/databases/db',small),
        ('unexpected owner','projects/alpha/instances/local/databases/a',small),
        ('ClickHouse','instances/columnar/databases/db',small),
        ('Redis','instances/cache/databases/db',small),
        ('Snowflake','instances/warehouse/databases/db',small),
        ('large report','instances/local/databases/a',large),
        ('large missing target','instances/local/databases/absent',large),
        ('large project target','projects/alpha/instances/scoped/databases/db',large),
        ('postgres unsynced','instances/local/databases/a',small),
        ('postgres scoped unsynced','projects/alpha/instances/scoped/databases/db',batch),
        ('postgres no admin','instances/local/databases/synced',batch),
        ('mysql unsynced','instances/mysql/databases/db',batch),
        ('postgres constants','instances/ready/databases/alpha',small),
        ('postgres multi','instances/ready/databases/alpha',batch),
        ('mysql no admin','instances/mysql/databases/synced',small),
        ('postgres quoted','instances/ready/databases/alpha',quoted),
        ('mysql quoted unsynced','instances/mysql/databases/db',quoted),
    ]
    engines=['mariadb','mssql','tidb','oceanbase','oracle']
    for engine in engines:
        cases.extend([(engine+' unsynced',f'instances/{engine}/databases/db',small),
                      (engine+' no admin',f'instances/{engine}/databases/synced',batch)])
    no_checks=['cassandra','cosmosdb','databricks','doris','elasticsearch',
               'hive','mongodb','spanner','starrocks','trino']
    cases.extend((name,f'instances/{name}/databases/db',small) for name in no_checks)
    legacy=['bigquery','dynamodb','cockroachdb','redshift']
    cases.extend((name+' legacy',f'instances/{name}/databases/db',small) for name in legacy)
    for url in urls:
        for engine in engines+no_checks+legacy:
            sql(url,f"""INSERT INTO instance(workspace,resource_id,metadata)
                VALUES ('ws-a','{engine}',jsonb_build_object('engine',upper('{engine}')));
                INSERT INTO db(instance,project,name) VALUES ('{engine}','alpha','db'),('{engine}','alpha','synced');
                INSERT INTO db_schema(instance,db_name) VALUES ('{engine}','synced')""")
        sql(url,f"""INSERT INTO sheet_blob(sha256,content) VALUES
            (decode('{quoted}','hex'),$stmt${text}$stmt$),
            (decode('{batch}','hex'),'SELECT NULL, TRUE, -1.25; SELECT 42;'),
            (decode('{small}','hex'),'SELECT 1'),
            (decode('{large}','hex'),repeat(' ',2097152)||'SELECT 1');
            INSERT INTO sheet_blob_ref(project,sha256) SELECT 'alpha',sha256 FROM sheet_blob;
            INSERT INTO instance(workspace,resource_id,project,deleted,metadata) VALUES
            ('ws-a','ready',NULL,false,'{admin_metadata(number)}'),
            ('ws-a','mysql',NULL,false,'{{"engine":"MYSQL"}}'),
            ('ws-a','deleted',NULL,true,'{{"engine":"POSTGRES"}}'),
            ('ws-a','scoped','alpha',false,'{{"engine":"POSTGRES"}}'),
            ('ws-a','columnar',NULL,false,'{{"engine":"CLICKHOUSE"}}'),
            ('ws-a','cache',NULL,false,'{{"engine":"REDIS"}}'),
            ('ws-a','warehouse',NULL,false,'{{"engine":"SNOWFLAKE"}}');
            INSERT INTO db(instance,project,name,deleted) VALUES
            ('mysql','alpha','db',false),('mysql','alpha','synced',false),('local','alpha','synced',false),
            ('local','alpha','a',false),('local','alpha','retired',true),('scoped','alpha','db',false),
            ('columnar','alpha','db',false),('cache','alpha','db',false),('warehouse','alpha','db',false);
            INSERT INTO db(instance,project,name) VALUES('ready','alpha','alpha');
            INSERT INTO db_schema(instance,db_name) VALUES ('local','synced'),('mysql','synced'),('ready','alpha')""")
        seed=[]
        for i,(label,target,sha) in enumerate(cases,30):
            cfg=json.dumps(dict(specs=[change(targets=[target],sheetSha256=sha)]))
            seed.append(f"""INSERT INTO plan(project,id,name,description,creator,config)
                VALUES ('alpha',{i},'{label}','','a@example.com','{cfg}');
                INSERT INTO plan_check_run(project,id,plan_id,status,created_at,updated_at)
                VALUES ('alpha',{i},{i},'AVAILABLE','2025-01-01','2025-01-01')""")
        sql(url,';'.join(seed))
    for url in urls:
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            waiting=sql(url,"SELECT id FROM plan_check_run WHERE project='alpha' AND id>=30 AND status IN ('AVAILABLE','RUNNING')")
            if not waiting:
                break
            time.sleep(.2)
        assert not waiting,waiting
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    records=[]
    for i,(label,_,sha) in enumerate(cases,30):
        answers=[]
        for url,port in zip(urls,ports):
            state=json.loads(sql(url,f"""SELECT json_build_array(status,result,updated_at>created_at)
                FROM plan_check_run WHERE project='alpha' AND id={i}"""))
            name=f'projects/alpha/plans/{i}/planCheckRun'
            reply=call(port,dict(name=name),'','/bytebase.v1.PlanService/GetPlanCheckRun',headers)
            answers.append(dict(state=state,reply=reply))
        assert answers[0]==answers[1],(label,answers)
        state=answers[0]['state']
        assert state[0]=='DONE' and state[2]
        assert answers[0]['reply']['status']==200
        items=state[1]['results']
        assert all(item['sheetSha256']==sha for item in items)
        assert items[-1]['status']==('WARNING' if sha==large else 'SUCCESS' if label in no_checks+['bigquery legacy','dynamodb legacy','Redis','ClickHouse','Snowflake','postgres constants','postgres multi','postgres quoted'] else 'ERROR')
        if label.endswith(' legacy'):
            assert len(items)==2 and items[0]['status']=='ERROR',items
            assert items[0]['content'].startswith('database schema '),items
            if label.split()[0] in ['cockroachdb','redshift']:
                assert items[1]['content']==items[0]['content'],items
        if label in no_checks:
            assert [item['title'] for item in items]==[
                f'Statement {kind} is not supported for {label.upper()}' for kind in ['advise','report']],items
            assert all(item['status']=='SUCCESS' and 'sqlSummaryReport' not in item for item in items),items
        if label in ('postgres constants','postgres multi','postgres quoted'):
            assert len(items)==1 and items[0]['sqlSummaryReport']=={'changedResources':{}},items
        if label.endswith(('unsynced','no admin')):
            assert len(items)==1 and items[0]['code']==1 and items[0]['title']=='Check failed',items
            assert items[0]['content'].startswith('database schema ' if label.endswith('unsynced') else 'admin data source not found'),items
        records.append(dict(name=label,**answers[0]))
    sql(managed_url,"""CREATE ROLE report_owner; ALTER DATABASE alpha OWNER TO report_owner;
        CREATE ROLE report_login LOGIN NOINHERIT PASSWORD 'synthetic-pg-fixture'""")
    for url in urls:
        sql(url,"""UPDATE project SET setting=setting||'{"postgresDatabaseTenantMode":true}' WHERE resource_id='alpha';
            UPDATE instance SET metadata=jsonb_set(metadata,'{dataSources,0,username}','"report_login"') WHERE resource_id='ready'""")
    from verify_task_pg import wait_for
    for i in (91,92):
        if i==92:
            sql(managed_url,'GRANT report_owner TO report_login')
        answers=[]
        for url in urls:
            sql(url,f"""INSERT INTO plan(project,id,name,description,creator,config)
                SELECT project,{i},'tenant report','','a@example.com',config FROM plan
                WHERE project='alpha' AND name='postgres constants';
                INSERT INTO plan_check_run(project,id,plan_id,status,created_at,updated_at)
                VALUES ('alpha',{i},{i},'AVAILABLE','2025-01-01','2025-01-01')""")
        for url,port in zip(urls,ports):
            wait_for(url,f"SELECT status FROM plan_check_run WHERE project='alpha' AND id={i}",'DONE')
            result=json.loads(sql(url,f"SELECT result FROM plan_check_run WHERE project='alpha' AND id={i}"))
            reply=call(port,dict(name=f'projects/alpha/plans/{i}/planCheckRun'),'','/bytebase.v1.PlanService/GetPlanCheckRun',headers)
            answers.append(dict(result=result,reply=reply))
        assert answers[0]==answers[1],answers
        item,=answers[0]['result']['results']
        if i==91:
            assert item['status']=='ERROR' and '42501' in item['content'],item
        else:
            assert item['status']=='SUCCESS' and item['sqlSummaryReport']=={'changedResources':{}},item
        records.append(dict(name='tenant report '+str(i),**answers[0]))
    for url in urls:
        sql(url,"""UPDATE project SET setting=setting-'postgresDatabaseTenantMode' WHERE resource_id='alpha';
            UPDATE instance SET metadata=jsonb_set(metadata,'{dataSources,0,username}','"preview"') WHERE resource_id='ready'""")
    sql(managed_url,'CREATE TABLE public.accounts(id integer PRIMARY KEY, amount integer, label text)')
    metadata=dict(name='alpha',schemas=[dict(name='public',tables=[dict(name='accounts',rowCount='123')])])
    for url in urls:
        sql(url,f"UPDATE db_schema SET metadata='{json.dumps(metadata)}' WHERE instance='ready' AND db_name='alpha'")
    records.extend(insert_reports(urls,ports,'instances/ready/databases/alpha',postgres=True))
    assert sql(managed_url,'SELECT count(*) FROM public.accounts')=='0'
    return records

def insert_reports(urls,ports,target,postgres=False):
    """Verify the stored resource tree, public projection and release totals."""
    import base64
    from verify_task_pg import wait_for

    table='public.accounts' if postgres else 'accounts'
    first=f'INSERT INTO {table} (id, amount) VALUES (1, 7),(2, 9);'
    second=f'INSERT INTO {table} (id, amount) VALUES (3, -1);'
    if postgres:
        first="INSERT INTO public.accounts (id, amount, label) VALUES (1, 7, 'a),('),(2, 9, 'O''Brien; x');"
        second="INSERT INTO public.accounts (id, amount) VALUES (3, -1);"
    statement=first.replace('accounts','ledger')+'\n'+second+'\n'+second.replace('(3, -1)','(4, 0)')
    digest=hashlib.sha256(statement.encode()).hexdigest()
    cfg=json.dumps(dict(specs=[change(targets=[target],sheetSha256=digest)]))
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    for url in urls:
        sql(url,f"""INSERT INTO sheet_blob(sha256,content) VALUES (decode('{digest}','hex'),$sheet${statement}$sheet$) ON CONFLICT DO NOTHING;
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{digest}','hex')) ON CONFLICT DO NOTHING;
            INSERT INTO plan(project,id,name,description,creator,config)
            VALUES ('alpha',941,'Insert report','','a@example.com','{cfg}');
            INSERT INTO plan_check_run(project,id,plan_id,status,created_at,updated_at)
            VALUES ('alpha',941,941,'AVAILABLE','2025-01-01','2025-01-01')""")
    reports=[]
    for url,port in zip(urls,ports):
        wait_for(url,"SELECT status FROM plan_check_run WHERE project='alpha' AND id=941",'DONE')
        result=json.loads(sql(url,"SELECT result FROM plan_check_run WHERE project='alpha' AND id=941"))
        item,=result['results']
        table_info=dict(name='accounts')
        schema=dict(tables=[table_info,dict(name='ledger')])
        if postgres:
            schema['name']='public'
            table_info['tableRows']='123'
        public=dict(affectedRows='4',statementTypes=['INSERT'])
        expected=dict(public,changedResources=dict(databases=[dict(name='alpha',schemas=[schema])]))
        assert item['status']=='SUCCESS' and item['sqlSummaryReport']==expected,item
        req=dict(name='projects/alpha/plans/941/planCheckRun')
        reply=call(port,req,'','/bytebase.v1.PlanService/GetPlanCheckRun',headers)
        assert reply['status']==200 and reply['body']['results'][0]['sqlSummaryReport']==public,reply
        reports.append(dict(name='Insert report',result=result,reply=reply))
    assert reports[0]==reports[1],reports
    records=[reports[0]]
    release=dict(type='VERSIONED',files=[
        dict(version='31',path='first.sql',statement=base64.b64encode(first.encode()).decode()),
        dict(version='32',path='batch.sql',sheet='projects/alpha/sheets/'+digest)])
    records.extend(check_files(urls,ports,target,release,'Insert',[2,4]))
    from verify_releases import insert_limit
    instance=target.split('/')[-3]
    engine=sql(urls[0],f"SELECT metadata->>'engine' FROM instance WHERE resource_id='{instance}'")
    assert engine in ('POSTGRES','MYSQL','MARIADB'),engine
    for level,limit in [('WARNING',1),('ERROR',1),('WARNING',2)]:
        with insert_limit(urls,engine,level,limit):
            checks=check_files(urls,ports,target,release,f'Insert {level} {limit}',[2,4])
            for check in checks[1:]:
                for item in check['reply']['body']['results']:
                    findings=[(a['status'],a['code'],a['startPosition']['line']) for a in item.get('advices',[])]
                    assert findings==([(level,1101,1)] if limit==1 else []),item
            records.extend(checks)
    return records


def check_files(urls,ports,target,release,label,counts):
    from verify_project_create import snapshot
    from verify_releases import state as release_state
    from verify_roles import rest_call
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    records=[]
    for mode in ['anonymous','connect','rest']:
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=release_state(url)
            body=dict(release=release,targets=[target])
            if mode=='rest':
                reply=rest_call(port,'POST','/v1/projects/alpha/releases:check',body,headers)
            else:
                reply=call(port,dict(parent='projects/alpha',**body),'','/bytebase.v1.ReleaseService/CheckRelease',
                           {} if mode=='anonymous' else headers)
            assert reply['status']==(401 if mode=='anonymous' else 200),reply
            if mode!='anonymous':
                assert reply['body'].get('riskLevel')=='LOW',reply
                assert int(reply['body'].get('affectedRows','0'))==sum(counts),reply
                assert [int(item.get('affectedRows','0')) for item in reply['body']['results']]==counts,reply
            assert release_state(url)==before
            answers.append(dict(name=label+' release '+mode,reply=reply,audit=snapshot(url)['audit']))
        assert answers[0]==answers[1],answers
        records.append(answers[0])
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
    with tempfile.TemporaryDirectory(prefix='bb-plan-reports-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-reports') as (urls,port,rust):
            from verify_pg_preview import target
            managed=root/'managed'
            managed.mkdir()
            with target(managed) as number:
                records=verify(urls,[port,rust],number,f'postgresql://preview@/alpha?host={managed}&port={number}')
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-reports.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-reports-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
