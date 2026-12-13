#!/usr/bin/env python3
"""Compare plan allocation, project references, validation and audit."""
import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_plan_read import seed_plans
from verify_project_create import snapshot
from verify_sessions import pg_tool
from concurrent.futures import ThreadPoolExecutor
import time

METHOD='/bytebase.v1.PlanService/CreatePlan'
PARENT='projects/alpha'


def create(target='instances/local',id='first'):
    return dict(id=id,createDatabaseConfig=dict(target=target,database='demo',characterSet='UTF8'))


def change(id='change',**config):
    return dict(id=id,changeDatabaseConfig=config)


def contention(url,port):
    headers={'Authorization':'Bearer '+jwt(OWNER)}

    def submit(title):
        return call(port,dict(parent=PARENT,plan=dict(title=title,specs=[create()])),'',METHOD,headers)

    with ThreadPoolExecutor(2) as pool, subprocess.Popen(
        [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
    ) as writer:
        try:
            writer.stdin.write("BEGIN; SELECT pg_backend_pid() FROM project WHERE resource_id='alpha' FOR NO KEY UPDATE;\n")
            writer.stdin.flush()
            pid=int(writer.stdout.readline())
            futures=[pool.submit(submit,title) for title in ['one','two']]
            deadline=time.monotonic()+8
            while time.monotonic()<deadline:
                n=sql(url,f"WITH RECURSIVE waiters AS (SELECT {pid} AS blocker UNION SELECT a.pid FROM pg_stat_activity a JOIN waiters w ON w.blocker=ANY(pg_blocking_pids(a.pid))) SELECT count(*)-1 FROM waiters")
                if n=='2':
                    break
                time.sleep(.02)
            assert n=='2',n
            writer.stdin.write("COMMIT;\n")
            writer.stdin.flush()
            replies=[f.result(timeout=10) for f in futures]
        finally:
            writer.stdin.close()
            writer.wait(timeout=5)
    assert all(r['status']==200 for r in replies),replies
    ids=sorted(int(r['body']['name'].split('/')[-1]) for r in replies)
    assert ids[1]==ids[0]+1,ids
    assert sql(url,"SELECT count(*) FROM plan WHERE project='alpha' AND name IN ('one','two')")=='2'
    return ids


def verify(urls,ports):
    seed_plans(urls)
    for url in urls:
        sql(url,"""INSERT INTO instance(workspace,project,resource_id,deleted,metadata) VALUES
           ('ws-a','alpha','scoped',false,'{"engine":"POSTGRES"}'),
           ('ws-a',NULL,'gone',true,'{"engine":"POSTGRES"}');
           INSERT INTO db(instance,project,name) VALUES ('local','alpha','demo'),('local','hidden','other');
           INSERT INTO release(project,release_id,creator) VALUES ('alpha','test','a@example.com')""")
    records=[]

    def check(label,*,specs=None,subject=OWNER,parent=PARENT,rest=False,upsert=False,title='  Example  ',enforce=False,queued=False,**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        plan=dict(title=title,description='demo',specs=[create()] if specs is None else specs,**fields)
        method=METHOD
        req=dict(parent=parent,plan=plan)
        if upsert:
            method='/bytebase.v1.PlanService/UpdatePlan'
            req=dict(plan=dict(plan,name=parent+'/plans/999'),allowMissing=True,updateMask='title')
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,f"""DELETE FROM audit_log;
                UPDATE project SET setting=setting||'{{"enforceIssueTitle":{json.dumps(enforce)}}}' WHERE resource_id='alpha'""")
            before=sql(url,'SELECT count(*) FROM plan')
            queue_before=int(sql(url,'SELECT count(*) FROM plan_check_run'))
            reply=rest_call(port,'POST','/v1/'+parent+'/plans',plan,headers) if rest else call(port,req,'',method,headers)
            audit=snapshot(url)['audit']
            if reply['status']==200:
                result=reply['body']
                assert result['createTime']==result['updateTime']
                for entry in audit or []:
                    assert entry['response']==result
                for r in [result]+[e['response'] for e in audit or []]:
                    r.update(createTime='<time>',updateTime='<time>')
                assert int(sql(url,'SELECT count(*) FROM plan'))==int(before)+1
            else:
                assert sql(url,'SELECT count(*) FROM plan')==before
            row=json.loads(sql(url,"""SELECT json_build_array(project,id,name,description,creator,last_plan_editor,deleted,config)
            FROM plan WHERE project='alpha' ORDER BY id DESC LIMIT 1"""))
            assert int(sql(url,'SELECT count(*) FROM plan_check_run'))==queue_before+int(queued)
            answers.append(dict(reply=reply,audit=audit,row=row))
        assert answers[0]==answers[1],(label,[str(x)[:1250] for x in answers])
        records.append(dict(name=label,**answers[0]))
        return answers[0]['reply']['status']

    assert check('create')==200
    assert records[0]['row'][1]==101
    check('REST',rest=True)
    check('scoped',specs=[create('projects/alpha/instances/scoped')])
    check('allow missing',upsert=True)
    check('member',subject=USER)
    check('anonymous',subject=None)
    check('hidden',subject=USER,parent='projects/hidden')
    check('foreign',parent='projects/outside')
    check('enforced title',title=' ',enforce=True)
    check('title limit',title='é'*201)
    check('empty',specs=[])
    check('empty id',specs=[create(id='')])
    check('repeated',specs=[create(),create()])
    check('unknown',specs=[dict(id='missing')])
    check('mixed',specs=[create(),change()])
    check('multiple create',specs=[create(),create(id='second')])
    check('empty target',specs=[create('')])
    check('unscoped',specs=[create('instances/scoped')])
    check('wrong project',specs=[create('projects/hidden/instances/scoped')])
    check('invalid instance',specs=[create('bad')])
    check('missing instance',specs=[create('instances/missing')])
    check('deleted instance',specs=[create('instances/gone')])
    check('empty change',specs=[change()])
    release='projects/alpha/releases/test'
    target='instances/local/databases/demo'
    group='projects/alpha/databaseGroups/test'
    sheet='projects/alpha/sheets/'+'a'*64
    check('release',specs=[change(release=release,targets=[target])])
    check('missing release',specs=[change(release=release+'2')])
    check('foreign release',specs=[change(release='projects/hidden/releases/test')])
    check('bad release',specs=[change(release='missing')])
    check('two releases',specs=[change(release=release),change(id='two',release=release)])
    check('mixed source',specs=[change(release=release,sheet=sheet)])
    check('missing sheet',specs=[change(sheet=sheet)])
    digest=hashlib.sha256(b'SELECT 1').hexdigest()
    for url in urls:
        sql(url,f"""INSERT INTO sheet_blob(sha256,content) VALUES (decode('{digest}','hex'),'SELECT 1');
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('hidden',decode('{digest}','hex'))""")
    path=PARENT+'/sheets/'+digest.upper()
    assert check('other project sheet only',specs=[change(sheet=path)])==400
    for url in urls:
        sql(url,f"INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{digest}','hex'))")
    assert check('canonical sheet',specs=[change(sheet=path)])==200
    assert records[-1]['row'][-1]['specs'][0]['changeDatabaseConfig']['sheetSha256']==digest
    check('bad target',specs=[change(targets=['bad'])])
    check('missing database',specs=[change(targets=[target+'2'])])
    check('wrong database',specs=[change(targets=['instances/local/databases/other'])])
    check('mixed target',specs=[change(targets=[target,group])])
    check('mixed specs',specs=[change(targets=[target]),change(id='two',targets=[group])])
    check('multiple groups',specs=[change(targets=[group,group+'2'])])
    check('missing group',specs=[change(targets=[group])])
    races=[contention(url,port) for url,port in zip(urls,ports)]
    assert races[0]==races[1]
    from verify_plan_queue import hold_queue
    for url in urls:
        hold_queue(url)
    assert check('direct SQL target',queued=True,specs=[change(targets=[target],sheet=path)])==200
    allocated=records[-1]['row'][1]
    for url in urls:
        row=json.loads(sql(url,f"""SELECT json_build_array(id,status,result)
            FROM plan_check_run WHERE project='alpha' AND plan_id={allocated}"""))
        assert row==[101,'AVAILABLE',{}],row
    records[-1]['queue']=row
    for url in urls:
        sql(url,"""INSERT INTO db_group(project,resource_id,name,expression) VALUES
           ('alpha','test','Selection','{"expression":"resource.database_name == ''other''"}')""")
    assert check('empty group',specs=[change(targets=[group],sheet=path)])==200
    for url in urls:
        sql(url,"""UPDATE db_group SET expression='{"expression":"resource.database_name == ''demo''"}'
            WHERE project='alpha' AND resource_id='test'""")
    assert check('matched group',queued=True,specs=[change(targets=[group],sheet=path)])==200
    return records,races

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
    with tempfile.TemporaryDirectory(prefix='bb-plan-create-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-create') as (urls,port,rust):
            records,races=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-create.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(sql_target='AVAILABLE with worker claims held',contention=races,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-create-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
