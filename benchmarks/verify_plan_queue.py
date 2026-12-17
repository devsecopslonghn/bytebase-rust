#!/usr/bin/env python3
"""Compare plan check queue, audit and concurrent approval version changes."""
import argparse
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
from verify_refresh import blocked
from concurrent.futures import ThreadPoolExecutor
METHOD='/bytebase.v1.PlanService/RunPlanChecks'
NAME='projects/alpha/plans/1'


def hold_queue(url):
    # Keep either scheduler from consuming a newly queued run while
    # comparing the API transaction. Other transitions remain enabled.
    sql(url,"""CREATE FUNCTION hold_available() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RETURN NULL; END $$;
        CREATE TRIGGER hold_available BEFORE UPDATE ON plan_check_run
        FOR EACH ROW WHEN (OLD.status='AVAILABLE' AND NEW.status='RUNNING')
        EXECUTE FUNCTION hold_available()""")


def verify(urls,ports):
    from verify_plan_create import change
    seed_plans(urls)
    for url in urls:
        hold_queue(url)
        sql(url,"""INSERT INTO db(instance,project,name) VALUES ('local','alpha','demo');
            UPDATE plan SET config='{"specs":[{"id":"s","changeDatabaseConfig":{
              "targets":["instances/local/databases/demo"]}}],"approvalInputVersion":"7"}'
              WHERE project='alpha' AND id IN (1,2);
            INSERT INTO plan(project,id,name,description,creator,config)
              SELECT 'archived',1,'archived','',creator,config FROM plan WHERE project='alpha' AND id=1""")
    records=[]

    def check(label,*,name=NAME,subject=OWNER,rest=False,edit=False,race=False,**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        req=dict(name=name,**fields)
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            if race:
                with ThreadPoolExecutor(1) as pool,subprocess.Popen(
                    [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
                ) as writer:
                    writer.stdin.write("""BEGIN; UPDATE plan SET config=config||'{"approvalInputVersion":"9"}'
                        WHERE project='alpha' AND id=1; SELECT pg_backend_pid();\n""")
                    writer.stdin.flush()
                    pid=int(writer.stdout.readline())
                    future=pool.submit(call,port,req,'',METHOD,headers)
                    blocked(url,pid)
                    writer.communicate("COMMIT;\n",timeout=5)
                    assert writer.returncode==0
                    reply=future.result(timeout=10)
            elif edit:
                body=dict(name=NAME,specs=[change('new',targets=['instances/local/databases/demo'])])
                reply=call(port,dict(plan=body,updateMask='specs'),'','/bytebase.v1.PlanService/UpdatePlan',headers)
            elif rest:
                reply=rest_call(port,'POST','/v1/'+name+':runPlanChecks',fields,headers)
            else:
                reply=call(port,req,'',METHOD,headers)
            audit=snapshot(url)['audit']
            if edit and reply['status']==200:
                for entry in audit:
                    assert entry['response']==reply['body']
                    entry['response']['updateTime']='<time>'
                reply['body']['updateTime']='<time>'
            runs=json.loads(sql(url,"""SELECT json_agg(json_build_array(project,plan_id,id,status,result)
                ORDER BY project,id) FROM plan_check_run WHERE plan_id IN (1,2)"""))
            answers.append(dict(reply=reply,audit=audit,runs=runs))
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,**answers[0]))
        return answers[0]

    assert check('enqueue')['runs']==[['alpha',1,101,'AVAILABLE',{'approvalInputVersion':'7'}]]
    check('REST duplicate',rest=True,specId='s')
    check('empty spec id',specId='')
    check('unused spec selector',specId='other')
    check('archived',name=NAME.replace('alpha','archived'))
    check('project member',subject=USER)
    check('anonymous',subject=None)
    check('denied',subject=USER,name=NAME.replace('alpha','hidden'))
    check('outside',name=NAME.replace('alpha','outside'))
    check('invalid ID',name=NAME[:-1]+'bad')
    check('missing',name=NAME[:-1]+'77')
    check('release',name=NAME[:-1]+'3')
    check('create database only',name=NAME[:-1]+'4')
    check('frozen',name=NAME[:-1]+'5')
    assert check('deleted plan',name=NAME[:-1]+'2')['runs'][-1][2]==102
    for url in urls:
        sql(url,"""UPDATE plan_check_run SET status='DONE' WHERE plan_id=1;
            UPDATE plan_check_run SET status='RUNNING',result=result||'{"error":"keep"}' WHERE plan_id=1""")
    assert check('active')['runs'][0][4]['error']=='keep'
    assert check('spec edit',edit=True)['runs'][0][2:]==[101,'AVAILABLE',dict(approvalInputVersion='8')]
    for url in urls:
        sql(url,"UPDATE plan_check_run SET status='FAILED' WHERE plan_id=1")
    assert check('concurrent edit',race=True)['runs'][0][3]=='FAILED'
    assert check('retry')['runs'][0][2:]==[101,'AVAILABLE',dict(approvalInputVersion='9')]
    for url in urls:
        sql(url,"""UPDATE plan_check_run SET status='DONE' WHERE plan_id=1;
            UPDATE plan SET config='{"approvalInputVersion":"10","specs":[{"id":"group",
                "changeDatabaseConfig":{"targets":["projects/alpha/databaseGroups/set"]}}]}'
                WHERE project='alpha' AND id=1""")
    assert check('missing group')['reply']['status']==500
    for url in urls:
        sql(url,"""INSERT INTO db_group(project,resource_id,name,expression) VALUES
            ('alpha','set','Project subset','{"expression":"resource.database_name.startsWith(''prod'')"}'),
            ('hidden','set','Other project','{"expression":"true"}');
            UPDATE project SET setting=setting||'{"ciSamplingSize":1}' WHERE resource_id='alpha';
            INSERT INTO db(instance,project,name,deleted) VALUES
            ('local','alpha','prod-archive',true),('local','hidden','prod-private',false)""")
    assert check('empty group')['runs'][0][3]=='DONE'
    for url in urls:
        sql(url,"""INSERT INTO db(instance,project,name) VALUES
            ('local','alpha','prod-east'),('local','alpha','prod-west')""")
    assert check('sampled group',rest=True)['runs'][0][2:]==[101,'AVAILABLE',dict(approvalInputVersion='10')]
    for url in urls:
        sql(url,"""UPDATE plan_check_run SET status='FAILED' WHERE plan_id=1;
            UPDATE db SET deleted=true WHERE project='alpha' AND name LIKE 'prod-%'""")
    assert check('group membership changed')['runs'][0][3]=='FAILED'
    for url in urls:
        sql(url,"""UPDATE db_group SET expression='{"expression":"true"}'
            WHERE project='alpha' AND resource_id='set'""")
    assert check('re-evaluated group')['runs'][0][3]=='AVAILABLE'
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
    with tempfile.TemporaryDirectory(prefix='bb-plan-queue-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-queue') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-queue.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-queue-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
