#!/usr/bin/env python3
"""Compare create-database rollout tasks and the exact persisted creation sheets."""
import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER
from verify_plan_read import seed_plans
from verify_project_create import snapshot
from verify_rollout_create import METHOD,PARENT

ENGINES='POSTGRES COCKROACHDB MYSQL TIDB MARIADB OCEANBASE MSSQL REDSHIFT MONGODB CLICKHOUSE SNOWFLAKE STARROCKS DORIS HIVE'.split()


def verify(urls,ports):
    seed_plans(urls)
    def both(query):
        for url in urls:
            sql(url,query)
    both("""CREATE FUNCTION hold_pending() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RETURN NULL; END $$;
            CREATE TRIGGER hold_pending BEFORE UPDATE ON task_run
            FOR EACH ROW WHEN (OLD.status='PENDING') EXECUTE FUNCTION hold_pending();
            INSERT INTO plan(project,id,creator,name,description,created_at,updated_at)
            SELECT 'alpha',i,'a@example.com','Example','','2025-01-01','2025-01-02'
            FROM generate_series(201,270) i""")
    for engine in ENGINES+['SPANNER','scoped','bare']:
        meta=dict(engine='POSTGRES' if engine in ('scoped','bare') else engine,
                  mysqlLowerCaseTableNames=1,
                  dataSources=[dict(type='ADMIN',id='main',username='operator',host='127.0.0.1',port='1')])
        if engine=='bare':
            meta.pop('dataSources')
        project="'alpha'" if engine=='scoped' else 'NULL'
        both(f"""INSERT INTO instance(workspace,project,resource_id,environment,metadata)
            VALUES ('ws-a',{project},'create-{engine.lower()}','test','{json.dumps(meta)}')""")
    records=[]
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    def check(label,engine='POSTGRES',*,stage=None,rest=False,expect=200,repeat=None,
              issue=False,**opts):
        i=repeat or 201+len(records)
        cfg=dict(target='instances/create-'+engine.lower(),database='App_'+engine,
                 characterSet='UTF8',collation='en_US',owner='db"owner')
        if engine in ('CLICKHOUSE','SNOWFLAKE'):
            cfg.update(characterSet='',collation='')
        if engine in ('MYSQL','MARIADB','OCEANBASE','TIDB','STARROCKS','CLICKHOUSE'):
            cfg.update(database='My`App_'+engine,cluster='cluster`one')
        if engine=='MONGODB':
            cfg.update(table='my"collection\\name\n')
        cfg.update(opts)
        config=dict(specs=[dict(id='new',createDatabaseConfig=cfg)])
        req=dict(parent=PARENT+str(i))
        if stage is not None:
            req['target']=stage
        if not repeat:
            both(f"""UPDATE plan SET config='{json.dumps(config)}' WHERE project='alpha' AND id={i}""")
        if issue:
            both(f"""INSERT INTO issue(project,id,plan_id,creator,name,type,status,payload)
                VALUES ('alpha',{i},{i},'a@example.com','linked','DATABASE_CHANGE','OPEN','{{}}')""")
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            reply=rest_call(port,'POST','/v1/'+req['parent']+'/rollout',req,headers) if rest else call(port,req,'',METHOD,headers)
            state=json.loads(sql(url,f"""SELECT json_build_object(
                'rollout',(SELECT config->'hasRollout' FROM plan WHERE project='alpha' AND id={i}),
                'tasks',(SELECT json_agg(json_build_array(id,instance,db_name,environment,type,payload) ORDER BY id)
                    FROM task WHERE project='alpha' AND plan_id={i}),
                'runs',(SELECT json_agg(json_build_array(r.task_id,r.creator,r.attempt,r.status,r.payload) ORDER BY r.task_id)
                    FROM task_run r JOIN task t ON r.task_id=t.id AND r.project=t.project WHERE r.project='alpha' AND t.plan_id={i}),
                'issue',(SELECT status FROM issue WHERE project='alpha' AND plan_id={i}),
                'sheets',(SELECT json_object_agg(encode(sha256,'hex'),content)
                    FROM sheet_blob JOIN sheet_blob_ref USING(sha256) WHERE project='alpha'),
                'blobs',(SELECT count(*) FROM sheet_blob))"""))
            audit=snapshot(url)['audit']
            if reply['status']==200:
                for entry in audit or []:
                    assert entry['response']==reply['body']
                for data in [reply['body']]+[entry['response'] for entry in audit or []]:
                    for group in data.get('stages',[]):
                        for task in group.get('tasks',[]):
                            if task.get('status')=='PENDING':
                                assert task['updateTime'].endswith('Z')
                                task['updateTime']='<pending>'
                    if 'updateTime' in data:
                        data['updateTime']='<updated>'
            answers.append(dict(reply=reply,state=state,audit=audit))
        assert answers[0]==answers[1],(label,answers)
        answer=answers[0]
        assert answer['reply']['status']==expect,(label,answer['reply'])
        state=answer['state']
        sheets=state.pop('sheets') or {}
        state['refs']=len(sheets)
        if expect==200:
            assert state['rollout'] and len(state['tasks'])==1
            task=state['tasks'][0]
            assert task[4]=='DATABASE_CREATE' and task[5]['specId']=='new'
            sha=task[5]['sheetSha256']
            state['statement']=sheets[sha]
            assert hashlib.sha256(sheets[sha].encode()).hexdigest()==sha
        else:
            assert not state['rollout'] and not state['tasks']
        records.append(dict(name=label,**answer))
        return state

    for engine in ENGINES:
        check(engine,engine)
    check('repeat',repeat=201)
    check('override environment',environment='environments/prod',stage='environments/test',issue=True)
    check('project scoped',target='projects/alpha/instances/create-scoped',rest=True)
    check('quoted name',database='App"DB',collation='')
    check('redshift connected owner','REDSHIFT',owner='operator')
    check('unsupported','SPANNER',expect=400)
    check('no admin',target='instances/create-bare',expect=400)
    check('invalid instance',target='bad',expect=400)
    check('missing instance',target='instances/missing',expect=400)
    check('wrong scope',target='instances/create-scoped',expect=400)
    check('missing name',database='',expect=400)
    check('missing owner',owner='',expect=400)
    check('missing charset','MYSQL',characterSet='',expect=400)
    check('missing collation','TIDB',collation='',expect=400)
    check('collection required','MONGODB',table='',expect=400)
    check('collation unsupported','CLICKHOUSE',collation='en_US',expect=400)
    check('charset unsupported','SNOWFLAKE',characterSet='abc',expect=400)
    both("""CREATE FUNCTION reject_write() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'synthetic failure'; END $$;
        CREATE TRIGGER reject_write BEFORE INSERT ON sheet_blob_ref
            FOR EACH ROW EXECUTE FUNCTION reject_write()""")
    before=records[-1]['state']['blobs']
    assert check('sheet rollback',database='FailRef',expect=400)['blobs']==before
    both("""DROP TRIGGER reject_write ON sheet_blob_ref;
        CREATE TRIGGER reject_write BEFORE INSERT ON task
            FOR EACH ROW EXECUTE FUNCTION reject_write()""")
    assert check('sheet survives task rollback',database='FailTask',expect=500)['blobs']==before+1
    both("DROP TRIGGER reject_write ON task")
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
    with tempfile.TemporaryDirectory(prefix='bb-rollout-database-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='rollout-database') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/rollout-database.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/rollout-database-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
