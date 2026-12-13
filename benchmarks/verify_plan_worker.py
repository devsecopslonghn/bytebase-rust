#!/usr/bin/env python3
"""Compare live plan check worker transitions and persisted reports."""
import argparse
from contextlib import ExitStack
from verify_sessions import pg_tool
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


def wait_done(url,i):
    deadline=time.monotonic()+20
    while time.monotonic()<deadline:
        if sql(url,f"SELECT status FROM plan_check_run WHERE project='delayed' AND id={i}")=='DONE':
            return
        time.sleep(.2)
    raise AssertionError(f"worker timed out for delayed plan {i}")


def verify(urls,ports):
    seed_plans(urls)
    plans={
        11:('stale',{'approvalInputVersion':'8'},'CANCELED'),
        12:('empty',{},'DONE'),
        13:('create only',{'specs':[{'id':'a','createDatabaseConfig':{'database':'demo'}}]},'DONE'),
        14:('release',{'specs':[change(release='projects/alpha/releases/rev')]},'DONE'),
        15:('missing group',{'specs':[change(targets=['projects/alpha/databaseGroups/gone'])]},'FAILED'),
        16:('no matches',{'specs':[change(targets=['projects/alpha/databaseGroups/empty'])]},'DONE'),
        17:('group sampling',{'specs':[change(targets=['projects/alpha/databaseGroups/all'])]},'DONE'),
        18:('direct sampling',{'specs':[change(targets=['instances/local/databases/b','instances/local/databases/a'])]},'DONE'),
        19:('missing sheet',{'specs':[change(targets=['instances/local/databases/a'],sheetSha256='a'*64)]},'DONE'),
        21:('missing database',{'specs':[change(targets=['instances/local/databases/missing'])]},'DONE'),
        20:('multiple specs',{'specs':[change(id=k,targets=['instances/local/databases/'+k]) for k in ['a','b']]},'DONE'),
    }
    for url in urls:
        sql(url,"""UPDATE project SET setting=setting||'{"ciSamplingSize":1}' WHERE resource_id='alpha';
            INSERT INTO db(instance,project,name) VALUES ('local','alpha','a'),('local','alpha','b');
            INSERT INTO db_group(project,resource_id,name,expression) VALUES
               ('alpha','all','All','{"expression":"true"}'),('alpha','empty','Empty','{"expression":"false"}');
            INSERT INTO plan(project,id,name,description,creator) VALUES ('archived',11,'archived','','a@example.com');
            INSERT INTO plan_check_run(project,id,plan_id,status) VALUES ('archived',11,11,'AVAILABLE');
            CREATE TABLE observed(project text,id bigint,status text,seq bigserial);
            CREATE FUNCTION trace_worker() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN INSERT INTO observed(project,id,status) VALUES (NEW.project,NEW.id,NEW.status);
            RETURN NEW; END $$;
            CREATE TRIGGER trace_worker AFTER UPDATE ON plan_check_run FOR EACH ROW EXECUTE FUNCTION trace_worker()""")
        seed=[]
        for i,(label,config,_) in plans.items():
            cfg=json.dumps(dict({'approvalInputVersion':'7'},**config))
            seed.append(f"""INSERT INTO plan(project,id,name,description,creator,config)
                VALUES ('alpha',{i},'{label}','','a@example.com','{cfg}');
                INSERT INTO plan_check_run(project,id,plan_id,status,result,created_at,updated_at)
                VALUES ('alpha',{i},{i},'AVAILABLE','{{"approvalInputVersion":"7"}}','2025-01-01','2025-01-01')""")
        sql(url,';'.join(seed))

    for url in urls:
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            n=sql(url,"SELECT count(*) FROM plan_check_run WHERE project='alpha' AND id>=11 AND status IN ('AVAILABLE','RUNNING')")
            if n=='0':
                break
            time.sleep(.2)
        assert n=='0',sql(url,"SELECT id,status FROM plan_check_run WHERE project='alpha'")
        assert sql(url,"SELECT status FROM plan_check_run WHERE project='archived' AND id=11")=='AVAILABLE'
    records=[]
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    for i,(label,_,status) in plans.items():
        answers=[]
        for url,port in zip(urls,ports):
            state=json.loads(sql(url,f"""SELECT json_build_array(status,result,updated_at>created_at,
                (SELECT json_agg(status ORDER BY seq) FROM observed WHERE project='alpha' AND id={i}))
                FROM plan_check_run WHERE project='alpha' AND id={i}"""))
            name=f'projects/alpha/plans/{i}/planCheckRun'
            reply=call(port,dict(name=name),'','/bytebase.v1.PlanService/GetPlanCheckRun',headers)
            answers.append(dict(state=state,reply=reply))
        assert answers[0]==answers[1],(label,answers)
        state=answers[0]['state']
        assert state[0]==status and state[1]['approvalInputVersion']=='7'
        assert state[2:] == [True,['RUNNING',status]],state
        assert answers[0]['reply']['status']==200
        if i>=17:
            assert len(state[1]['results'])==(2 if i in (20,21) else 1)
        records.append(dict(name=label,**answers[0]))
    # A locked job must not delay another project's eligible work. Hold the
    # lock before activating this project to avoid racing the first poll.
    with ExitStack() as stack:
        locks=[]
        for url in urls:
            sql(url,"""INSERT INTO project(workspace,resource_id,name,deleted)
                VALUES ('ws-a','delayed','Delayed',true);
                INSERT INTO policy(workspace,resource_type,resource,type,enforce,payload)
                VALUES ('ws-a','PROJECT','projects/delayed','REVIEW_RULE',true,'{}');
                INSERT INTO db(instance,project,name) VALUES ('local','delayed','other');
                INSERT INTO plan(project,id,name,description,creator,config)
                SELECT 'delayed',i,'Deferred','','a@example.com',
                    '{"specs":[{"id":"x","changeDatabaseConfig":{"targets":["instances/local/databases/other"]}}]}'
                FROM generate_series(11,12) i;
                INSERT INTO plan_check_run(project,id,plan_id,status,created_at,updated_at)
                SELECT 'delayed',i,i,'AVAILABLE','2025-01-01','2025-01-01' FROM generate_series(11,12) i""")
            writer=stack.enter_context(subprocess.Popen(
                [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            writer.stdin.write("BEGIN; SELECT id FROM plan_check_run WHERE project='delayed' AND id=11 FOR UPDATE;\n")
            writer.stdin.flush()
            assert writer.stdout.readline().strip()=='11'
            locks.append(writer)
            sql(url,"UPDATE project SET deleted=false WHERE resource_id='delayed'")
        for url in urls:
            wait_done(url,12)
            assert sql(url,"SELECT status FROM plan_check_run WHERE project='delayed' AND id=11")=='AVAILABLE'
        for writer in locks:
            writer.communicate("COMMIT;\n",timeout=5)
            assert writer.returncode==0
    for i in [11,12]:
        answers=[]
        for url in urls:
            wait_done(url,i)
            state=json.loads(sql(url,f"""SELECT json_build_array(status,result,
                (SELECT json_agg(status ORDER BY seq) FROM observed WHERE project='delayed' AND id={i}))
                FROM plan_check_run WHERE project='delayed' AND id={i}"""))
            answers.append(state)
        assert answers[0]==answers[1],('disabled rules',answers)
        assert len(answers[0][1]['results'])==2 and answers[0][2]==['RUNNING','DONE']
        records.append(dict(name='released lock' if i==11 else 'skip locked',state=answers[0]))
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
    with tempfile.TemporaryDirectory(prefix='bb-plan-worker-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-worker') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-worker.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-worker-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
