#!/usr/bin/env python3
"""Compare rollback previews and apply generated statements to isolated PostgreSQL fixtures."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_plan_read import seed_plans
from verify_task_run_read import NAME
from verify_pg_preview import target

METHOD='/bytebase.v1.RolloutService/PreviewTaskRunRollback'
DATABASE='instances/local/databases/demo'


def verify(urls,ports,managed,web_check):
    seed_plans(urls)
    def both(stmt):
        for url in urls:
            sql(url,stmt)
    both("""UPDATE task SET type='DATABASE_MIGRATE' WHERE project='alpha';
        INSERT INTO db(instance,name,project) VALUES ('local','demo','alpha');
        INSERT INTO db_schema(instance,db_name,metadata) VALUES ('local','demo',
            '{"schemas":[{"name":"public","tables":[{"name":"users","columns":[{"name":"id"},{"name":"balance"}],
              "indexes":[{"name":"users_pkey","primary":true,"unique":true,"expressions":["id"]}]}]}]}')""")
    records=[]
    def check(label,name=NAME,subject=OWNER,rest=False):
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            reply=rest_call(port,'POST','/v1/'+name+':previewRollback',{},headers) if rest else call(port,dict(name=name),'',METHOD,headers)
            assert sql(url,'SELECT count(*) FROM audit_log')=='0'
            answers.append(reply)
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,reply=answers[0]))
        if label in ('restore delete','restore update'):
            return [v['body']['statement'] for v in answers]
        return answers[0]

    assert check('anonymous',subject=None)['status']==401
    check('outside',NAME.replace('alpha','hidden'),USER)
    check('malformed',NAME[:-1]+'bad')
    check('missing plan',NAME.replace('plans/5','plans/91'))
    check('missing run',NAME[:-1]+'301')
    check('failed',NAME[:-1]+'1')
    check('no backup')
    both("""UPDATE task_run SET result='{"hasPriorBackup":true}' WHERE project='alpha' AND id=2""")
    check('no log')

    def log(items):
        payload=dict(type='PRIOR_BACKUP_END',priorBackupEnd=dict(priorBackupDetail=dict(items=items)))
        both(f"""DELETE FROM task_run_log WHERE project='alpha' AND task_run_id=2;
            INSERT INTO task_run_log(project,task_run_id,payload) VALUES ('alpha',2,$p${json.dumps(payload)}$p$)""")

    def sheet(content):
        sha=hashlib.sha256(content.encode()).hexdigest()
        both(f"""INSERT INTO sheet_blob(sha256,content) VALUES (decode('{sha}','hex'),$s${content}$s$) ON CONFLICT DO NOTHING;
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{sha}','hex')) ON CONFLICT DO NOTHING;
            UPDATE task SET payload=jsonb_build_object('sheetSha256','{sha}'::text) WHERE project='alpha' AND id=1""")
    item=dict(sourceTable=dict(database=DATABASE,schema='public',table='users'),
              targetTable=dict(database=DATABASE,schema='backup',table='copied'),
              startPosition=dict(line=1,column=0),endPosition=dict(line=2,column=0))
    log([item])
    check('missing task',NAME.replace('tasks/1','tasks/99'))
    check('no sheet')
    both("""UPDATE task SET payload=jsonb_build_object('sheetSha256',repeat('a',64)) WHERE project='alpha' AND id=1""")
    check('missing sheet')
    sheet('DELETE FROM public.users WHERE id=1;')
    log([])
    check('empty backup')
    log([dict(item,sourceTable=None)])
    check('missing source')
    # Engines without a backup generator fail before reading the backup table.
    unsupported=('BIGQUERY CASSANDRA CLICKHOUSE COCKROACHDB COSMOSDB DATABRICKS DORIS '
                 'DYNAMODB ELASTICSEARCH HIVE MONGODB OCEANBASE REDIS REDSHIFT SNOWFLAKE '
                 'SPANNER STARROCKS TRINO').split()
    for engine in unsupported+['MSSQL','ORACLE','TIDB']:
        both(f"UPDATE instance SET metadata=jsonb_set(metadata,'{{engine}}',to_jsonb('{engine}'::text)) WHERE resource_id='local'")
        result=check(engine+' backup capability',rest=engine=='REDIS')
        expected='engine '+engine+' is not supported' if engine in unsupported else 'backup item source table is nil'
        assert result['status']==500 and expected in result['body']['message'],result
    both("UPDATE instance SET metadata=jsonb_set(metadata,'{engine}',to_jsonb('POSTGRES'::text)) WHERE resource_id='local'")
    log([dict(item,targetTable=None)])
    check('missing target')
    log([dict(item,endPosition=dict(line=1,column=3))])
    check('out of range')
    log([item])
    for attr,value in [('schema','absent'),('table','absent')]:
        log([dict(item,sourceTable=dict(item['sourceTable'],**{attr:value}))])
        check('missing '+attr)
    log([item])
    sheet('DELETE FROM public.other WHERE id=1;')
    check('different table in log')
    sheet('DELETE FROM public.users WHERE id=1;')
    delete=check('restore delete')
    sheet('UPDATE public.users SET balance=0 WHERE id=1;')
    update=check('restore update',rest=True)
    for url,remove,restore in zip(managed,delete,update):
        sql(url,"""CREATE TABLE users(id integer PRIMARY KEY,balance integer);
            CREATE SCHEMA backup; CREATE TABLE backup.copied (LIKE users);
            INSERT INTO backup.copied VALUES (1,42);""")
        sql(url,remove)
        assert sql(url,'SELECT balance FROM users WHERE id=1')=='42'
        sql(url,'UPDATE users SET balance=0 WHERE id=1')
        sql(url,restore)
        assert sql(url,'SELECT balance FROM users WHERE id=1')=='42'
    sheet('UPDATE public.users SET id=2 WHERE id=1;')
    check('changed unique key')
    both("""UPDATE db_schema SET metadata=jsonb_set(metadata::jsonb,'{schemas,0,tables,0,columns,0,identityGeneration}','"ALWAYS"')
        WHERE instance='local' AND db_name='demo'""")
    check('cannot update identity')
    sheet('DELETE FROM users WHERE id=1;')
    assert 'OVERRIDING SYSTEM VALUE' in check('restore identity')['body']['statement']
    both("""UPDATE db_schema SET metadata=metadata::jsonb #- '{schemas,0,tables,0,columns,0,identityGeneration}'
        WHERE instance='local' AND db_name='demo'""")
    sheet('DELETE FROM public.users WHERE id=1;')
    log([item,dict(item,targetTable=dict(item['targetTable'],table='copy"two'))])
    check('quoted backup names and item order')
    # A single backup can cover several changes to the same table. The
    # preview quotes every selected DML but only restores matching fields.
    both("""UPDATE db_schema SET metadata=jsonb_set(metadata::jsonb,'{schemas,0,tables,0,columns}',
          '[{"name":"id"},{"name":"balance"},{"name":"Display;Name"},{"name":"untouched"}]')
          WHERE instance='local' AND db_name='demo'""")
    for url in managed:
        sql(url,"""ALTER TABLE users ADD COLUMN "Display;Name" text, ADD COLUMN untouched text;
            ALTER TABLE backup.copied ADD COLUMN "Display;Name" text, ADD COLUMN untouched text;
            UPDATE backup.copied SET "Display;Name"='Bình',untouched='backup';
            INSERT INTO backup.copied VALUES(2,18,'second','original');
            UPDATE users SET balance=3,"Display;Name"='changed',untouched='newer'""")
    first="""UPDATE "public"."users" SET "Display;Name"='Hà Nội; O''Brien',balance=-2.50 WHERE id=1;"""
    second='UPDATE public.users SET balance=3 WHERE id=1 AND balance=-2.50;'
    third='DELETE FROM public.users WHERE id=2;'
    wide=dict(item,endPosition=dict(line=5,column=0))
    log([wide])
    sheet('\r\n'.join([first,second,third]))
    restore=check('restore several changes',rest=True)
    assert restore['status']==200,restore
    statement=restore['body']['statement']
    assert statement.count('EXCLUDED."balance"')==1 and 'EXCLUDED."untouched"' not in statement
    for url in managed:
        sql(url,statement)
        actual=json.loads(sql(url,'SELECT json_agg(json_build_array(id,balance,"Display;Name",untouched) ORDER BY id) FROM users'))
        assert actual==[[1,42,'Bình','newer'],[2,18,'second','original']],actual
    log([dict(item,startPosition=dict(line=2,column=0),endPosition=dict(line=3,column=0))])
    selected=check('select middle command')['body']['statement']
    assert second[:-1] in selected and 'EXCLUDED."Display;Name"' not in selected and third[:-1] not in selected
    log([dict(item,endPosition=dict(line=1,column=len(first)))])
    assert check('unicode end column')['status']==200
    log([dict(item,endPosition=dict(line=1,column=len(first)-1))])
    assert check('partial first command')['status']==500
    log([wide])
    condition = "id IN (1,2) AND balance>=0 AND id IS NOT NULL"
    sheet(f'UPDATE public.users SET balance=0 WHERE {condition};')
    comparison=check('predicate fields are not assignments')['body']['statement']
    assert condition in comparison and 'EXCLUDED."balance"' in comparison and 'EXCLUDED."id"' not in comparison
    sheet("DELETE FROM public.users WHERE id NOT IN (2,3) AND balance IS NULL;")
    assert check('nullable delete condition')['status']==200
    grouped = "(id BETWEEN 1 AND 3 OR balance IS NOT DISTINCT FROM NULL) AND id NOT IN (7,8)"
    sheet(f'UPDATE public.users SET balance=id + 11 WHERE {grouped};')
    restored=check('grouped conditions retain original SQL')['body']['statement']
    assert grouped in restored and 'EXCLUDED."balance"' in restored and 'EXCLUDED."id"' not in restored
    pattern = """UPDATE public.users SET "Display;Name"="Display;Name" || ';a,b' WHERE "Display;Name" NOT ILIKE 'X!_%' ESCAPE '!' AND balance>0;"""
    negated = "NOT (id BETWEEN 2 AND 4 OR NOT balance IS NOT NULL)"
    sheet(f'UPDATE public.users SET balance=11 WHERE {negated};')
    restored=check('negated grouping retains original SQL')['body']['statement']
    assert negated in restored and 'EXCLUDED."balance"' in restored
    for value in ['DEFAULT','COALESCE(balance, 42)','NULLIF(balance, 0)']:
        sheet(f'UPDATE public.users SET balance={value} WHERE id=1;')
        restored=check('nullable assignment '+value)['body']['statement']
        assert value in restored and 'EXCLUDED."balance"' in restored and 'EXCLUDED."id"' not in restored
    sheet("""UPDATE public.users SET "Display;Name"=COALESCE("Display;Name",'a,b;'),balance=NULLIF(balance,0) WHERE id=1;""")
    restored=check('assignment commas preserve rollback fields')['body']['statement']
    assert 'EXCLUDED."Display;Name"' in restored and 'EXCLUDED."balance"' in restored
    sheet(pattern)
    restored=check('concatenation and escaped pattern')['body']['statement']
    assert 'EXCLUDED."Display;Name"' in restored and 'EXCLUDED."balance"' not in restored
    sheet('UPDATE public.other SET id=3 WHERE id=2; '+second)
    assert check('only matching table contributes fields')['status']==200
    sheet(second+' UPDATE public.users SET id=9 WHERE id=2;')
    assert check('second update changes key')['status']==500
    sheet("""UPDATE public.users SET "Display;Name"='/*/ */' WHERE id=1;""")
    escaped=check('comment delimiters')['body']['statement']
    assert escaped.count('/*')==escaped.count('*/')==1
    sheet("""UPDATE public.users SET "Display;Name"='"""+'đ'*1050+"""' WHERE id=1;""")
    assert '...\n*/' in check('truncate at character boundary')['body']['statement']
    # A relation in the first schema can hide the backup table.
    def catalog(path,extra):
        both(f"""UPDATE db_schema SET metadata=jsonb_set(jsonb_set(metadata::jsonb,
            '{{searchPath}}',$p$ {json.dumps(path)} $p$),
            '{{schemas,1}}',$p$ {json.dumps(extra)} $p$) WHERE instance='local' AND db_name='demo'""")
    sheet('UPDATE users SET balance=1 WHERE id=2;')
    shadow=dict(name='Region,East',views=[dict(name='users')])
    catalog('"$user", pg_catalog, "Region,East", PUBLIC',shadow)
    assert check('view shadows public')['status']==500
    catalog('missing, PUBLIC',shadow)
    assert check('catalog path fallback')['status']==200
    catalog('missing',shadow)
    assert check('configured path misses relation')['status']==500
    sheet('UPDATE public.users SET balance=1 WHERE id=2;')
    assert check('explicit schema overrides path')['status']==200
    both("""UPDATE db_schema SET metadata=metadata::jsonb-'searchPath' WHERE instance='local' AND db_name='demo'""")
    sheet('UPDATE public.users SET balance=0,id=3 WHERE id=1;')
    def index(value):
        both(f"""UPDATE db_schema SET metadata=jsonb_set(metadata::jsonb,
            '{{schemas,0,tables,0,indexes,1}}',$p$ {json.dumps(value)} $p$)
            WHERE instance='local' AND db_name='demo'""")
    alternative=dict(name='other_key',unique=True,expressions=['untouched'],isConstraint=True)
    index(alternative)
    assert 'ON CONSTRAINT "other_key"' in check('alternate unique constraint')['body']['statement']
    definition='CREATE UNIQUE INDEX ux ON public.users (untouched)'
    index(dict(alternative,isConstraint=False,definition=definition))
    assert 'ON CONFLICT ("untouched")' in check('unique index inference')['body']['statement']
    index(dict(alternative,isConstraint=False,definition=definition+' WHERE balance > 0'))
    assert check('skip partial index')['status']==500
    sheet(first+'\n'+second+'\n'+third)
    log([wide])
    web_check('postgres')
    both("""UPDATE instance SET metadata='{"engine":"MYSQL"}' WHERE resource_id='local'""")
    mysql_item=dict(item,sourceTable=dict(database=DATABASE,table='users'),
                    targetTable=dict(database='instances/local/databases/archive',table='copied'))
    log([mysql_item])
    def catalog(*indexes):
        table=dict(name='users',columns=[dict(name='id'),dict(name='balance'),dict(name='memo',nullable=True),
                    dict(name='modified',onUpdate='CURRENT_TIMESTAMP'),
                    dict(name='twice',generation=dict(type='TYPE_STORED',expression='balance * 2'))],
                   indexes=list(indexes))
        metadata=dict(schemas=[dict(tables=[table])])
        both(f"""UPDATE db_schema SET metadata=$doc${json.dumps(metadata)}$doc$
            WHERE instance='local' AND db_name='demo'""")
    primary=dict(name='PRIMARY',primary=True,unique=True,expressions=['id'])
    catalog(primary)
    sheet('DELETE FROM demo.users WHERE id=1;')
    assert check('mysql anonymous',subject=None)['status']==401
    check('mysql denied',NAME.replace('alpha','hidden'),USER)
    delete=check('mysql delete',rest=True)['body']['statement']
    assert 'INSERT INTO `demo`.`users`' in delete and 'FROM `archive`.`copied`;' in delete
    assert 'twice' not in delete and 'DUPLICATE' not in delete
    log([mysql_item,mysql_item])
    assert check('mysql repeated backups')['body']['statement']==delete+'\n'+delete
    log([mysql_item])
    sheet('DELETE FROM demo.missing WHERE id=1;')
    assert check('mysql unrelated table')['status']==500
    sheet('DELETE FROM demo.USERS WHERE id=1;')
    assert check('mysql case mismatch')['status']==500
    both("""UPDATE instance SET metadata='{"engine":"MYSQL","mysqlLowerCaseTableNames":1}'
        WHERE resource_id='local'""")
    assert check('mysql case folded')['status']==200
    sheet("UPDATE users SET id=2 WHERE id=1;")
    assert check('mysql changed primary')['status']==500
    sheet("UPDATE users SET balance=1 WHERE id=1;")
    catalog()
    assert check('mysql no key')['status']==500
    catalog(dict(name='memo_key',unique=True,expressions=['memo']))
    assert check('mysql nullable unique')['status']==500
    catalog(dict(name='identity',unique=True,expressions=['id']))
    assert check('mysql unique')['status']==200
    catalog(primary)
    first='UPDATE `demo`.`users` SET `balance`=1 WHERE id=1;'
    last="UPDATE users SET memo='paid, ok',balance=2.50 WHERE id=2;"
    for predicate in ['id BETWEEN -2 AND 4','id >= 2 AND id <= 5']:
        statement=f'UPDATE users SET balance=1 WHERE {predicate};'
        sheet(statement)
        restore=check('mysql range '+predicate,rest=True)['body']['statement']
        assert statement in restore and '`balance` = VALUES(`balance`)' in restore,restore
    reset='UPDATE users SET balance=DEFAULT WHERE id=1;'
    sheet('INSERT INTO users (balance, id) VALUES (DEFAULT,5);'+reset)
    restored=check('mysql default update',rest=True)['body']['statement']
    assert reset in restored and 'INSERT INTO users' not in restored and '`balance` = VALUES(`balance`)' in restored,restored
    sheet(first+'UPDATE audit SET balance=1;'+last)
    preview=check('mysql grouped updates')['body']['statement']
    assert 'UPDATE audit' not in preview and first in preview and last in preview
    assert preview.endswith('ON DUPLICATE KEY UPDATE `balance` = VALUES(`balance`), `memo` = VALUES(`memo`), `modified` = VALUES(`modified`);')
    log([dict(mysql_item,startPosition=dict(line=1,column=len(first+'UPDATE audit SET balance=1;')+1))])
    selected=check('mysql start column')['body']['statement']
    assert first not in selected and last in selected
    log([mysql_item])
    web_check('mysql')
    for bad in ['UPDATE users SET memo=concat(memo,memo);', first+'DELETE FROM users;',first+'SELECT 1;']:
        sheet(bad)
        denied=call(ports[1],dict(name=NAME),'',METHOD,{'Authorization':'Bearer '+jwt(OWNER)})
        assert denied['body']['code']=='unimplemented',denied
    return records


def main():
    parser=argparse.ArgumentParser()
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key,required=True,type=Path)
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-restore-') as tmp:
        root=Path(tmp)
        (root/'a').mkdir()
        (root/'b').mkdir()
        with target(root/'a') as a,target(root/'b') as b,servers(root,args.go_binary.resolve(),args.binary.resolve(),prefix='task-rollback') as (urls,port,rust):
            targets=[f'postgresql://preview@/postgres?host={root}/{k}&port={n}' for k,n in [('a',a),('b',b)]]
            desc=auth_descriptor(source,'go',root)
            web=[]
            def web_check(engine):
                web.extend(json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/task-rollback.mjs',
                    f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc,engine],input=jwt(OWNER),text=True)))
            records=verify(urls,[port,rust],targets,web_check)
    summary=dict(rust_guards=3,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/task-rollback-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
