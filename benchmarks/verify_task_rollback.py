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


def verify(urls,ports,managed):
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
    log([item])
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
            records=verify(urls,[port,rust],targets)
            desc=auth_descriptor(source,'go',root)
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/task-rollback.mjs',
                f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(OWNER),text=True))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/task-rollback-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
