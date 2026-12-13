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


def verify(urls,ports):
    seed_plans(urls)
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    sheets=[]
    for content in ['SELECT 1;', 'SELECT 2;']:
        sha=hashlib.sha256(content.encode()).hexdigest()
        sheets.append('projects/alpha/sheets/'+sha)
        for url in urls:
            sql(url,f"""INSERT INTO sheet_blob(sha256,content) VALUES (decode('{sha}','hex'),'{content}');
                INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{sha}','hex'))""")
    for url in urls:
        sql(url,"""INSERT INTO instance(workspace,resource_id,metadata)
            VALUES ('ws-a','columnar','{"engine":"CLICKHOUSE"}');
            INSERT INTO db(instance,project,name) VALUES ('columnar','alpha','db');
            CREATE TABLE finishes AS SELECT 1 AS marker WITH NO DATA;
            CREATE FUNCTION trace_done() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN INSERT INTO finishes VALUES (1); RETURN NEW; END $$;
            CREATE TRIGGER trace_done AFTER UPDATE ON plan_check_run
              FOR EACH ROW WHEN (NEW.status='DONE' AND OLD.status='RUNNING' AND NEW.plan_id BETWEEN 101 AND 104 AND NEW.project='alpha')
              EXECUTE FUNCTION trace_done()""")
    def specs(index):
        return [change(targets=['instances/columnar/databases/db'],sheet=sheets[index])]
    name='projects/alpha/plans/101'
    create=('CreatePlan',dict(parent='projects/alpha',plan=dict(title='wake',specs=specs(0))))
    retry=('RunPlanChecks',dict(name=name))
    def update(i):
        return ('UpdatePlan',dict(plan=dict(name=name,specs=specs(i)),updateMask='specs'))
    # Require four distinct completions per method within two polling
    # intervals. A timer-only implementation needs at least 15 seconds.
    results=[]
    # Give each server its own clock. Time in the other server's HTTP
    # handler, worker or psql subprocess must not consume this budget.
    for backend,url,port in zip(('go','rust'),urls,ports,strict=True):
        records=[]
        for batch in [[create]*4, [retry]*4, [update(i) for i in (1,0,1,0)]]:
            deadline=time.monotonic()+10
            for method,req in batch:
                reply=call(port,req,'','/bytebase.v1.PlanService/'+method,headers)
                assert reply['status']==200,reply
                while time.monotonic()<deadline:
                    if int(sql(url,'SELECT count(*) FROM finishes'))==len(records)+1:
                        break
                    time.sleep(.05)
                else:
                    trace=sql(url,"""SELECT plan_id,status,(SELECT count(*) FROM finishes),
                        (SELECT count(*) FROM replica_heartbeat WHERE last_heartbeat>=now()-interval '1 minute')
                        FROM plan_check_run WHERE project='alpha' AND plan_id BETWEEN 101 AND 104 ORDER BY plan_id""")
                    raise AssertionError((backend,method,len(records),'worker did not wake',trace))
                plan_id=101+len(records) if method=='CreatePlan' else 101
                state=json.loads(sql(url,f"""SELECT json_build_array(status,result)
                    FROM plan_check_run WHERE project='alpha' AND plan_id={plan_id}"""))
                assert state[0]=='DONE'
                records.append(dict(method=method,plan=plan_id,worker=state))
        results.append(records)
    assert results[0]==results[1],results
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
    with tempfile.TemporaryDirectory(prefix='bb-plan-wakeup-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-wakeup') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-wakeup.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-wakeup-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
