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
from verify_project_create import snapshot
from verify_org_read import OWNER
from verify_plan_read import seed_plans


def verify(urls,ports):
    seed_plans(urls)
    cases=[
        ('default','-- gh-ost = {} /* default */',True),
        ('flags','-- gh-ost = {"max-lag-millis":"1500"}',True),
        ('BOM','\ufeff-- GH-OST = {}',True),
        ('first','-- gh-ost = {}\n-- gh-ost = {bad}',True),
        ('literal',"SELECT '-- gh-ost = {}'",False),
        ('incomplete','-- gh-ost = {',False),
        ('invalid key','-- gh-ost = {bad}',None),
        ('numeric flag','-- gh-ost = {"n":1}',None),
        ('bool flag','-- gh-ost = {"b":false}',None),
        ('array flag','-- gh-ost = {"a":[]}',None),
        ('null flag','-- gh-ost = {"a":null}',True),
        ('duplicate flag','-- gh-ost = {"z":1,"z":"ok","a":false}',None),
        ('missing colon','-- gh-ost = {"flag" 1}',None),
        ('trailing comma','-- gh-ost = {"a":"b",}',None),
    ]
    for url in urls:
        sql(url,"""INSERT INTO instance(workspace,resource_id,metadata)
            VALUES ('ws-a','columnar','{"engine":"CLICKHOUSE"}');
            INSERT INTO db(instance,project,name) VALUES ('columnar','alpha','db')""")
    records=[]
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    for label,directive,enabled in cases:
        content=directive+'\nSELECT 1;'
        sha=hashlib.sha256(content.encode()).hexdigest()
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,f"""DELETE FROM audit_log;
                INSERT INTO sheet_blob(sha256,content) VALUES (decode('{sha}','hex'),$body${content}$body$);
                INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{sha}','hex'))""")
            spec=change(targets=['instances/columnar/databases/db'],sheet='projects/alpha/sheets/'+sha)
            req=dict(parent='projects/alpha',plan=dict(title=label,specs=[spec]))
            reply=call(port,req,'','/bytebase.v1.PlanService/CreatePlan',headers)
            persisted=json.loads(sql(url,"""SELECT json_build_array(id,config) FROM plan
                WHERE project='alpha' ORDER BY id DESC LIMIT 1"""))
            plan=persisted[0]
            name=f'projects/alpha/plans/{plan}'
            if enabled is None:
                assert reply['status']==500,reply
                queued=sql(url,f"SELECT count(*) FROM plan_check_run WHERE project='alpha' AND plan_id={plan}")
                assert queued=='0'
                retry=call(port,dict(name=name),'','/bytebase.v1.PlanService/RunPlanChecks',headers)
                assert retry['status']==500
                audit=snapshot(url)['audit']
                answers.append(dict(reply=reply,retry=retry,persisted=persisted,audit=audit))
            else:
                assert reply['status']==200,reply
                assert reply['body']['name']==name
                answers.append(dict(persisted=persisted,name=name))
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,creation=answers[0]))

    for url in urls:
        # Enqueue one invalid stored spec to exercise worker-side parsing.
        sql(url,"""INSERT INTO plan_check_run(project,id,plan_id,status)
            SELECT 'alpha',500,id,'AVAILABLE' FROM plan WHERE project='alpha' AND name='invalid key'""")
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            waiting=sql(url,"SELECT id FROM plan_check_run WHERE project='alpha' AND id>=101 AND status IN ('AVAILABLE','RUNNING')")
            if not waiting:
                break
            time.sleep(.2)
        assert not waiting,waiting
    for record,(_,_,enabled) in zip(records,cases):
        plan=record['creation']['persisted'][0]
        answers=[]
        for url,port in zip(urls,ports):
            state=json.loads(sql(url,f"""SELECT COALESCE((SELECT json_build_array(status,result)
                FROM plan_check_run WHERE project='alpha' AND plan_id={plan}),'null'::json)"""))
            answers.append(state)
        assert answers[0]==answers[1],(record['name'],answers)
        if enabled is not None:
            assert answers[0][0]=='DONE'
            results=answers[0][1]['results']
            assert len(results)==(3 if enabled else 2)
            if enabled:
                assert results[-1]['type']=='PLAN_CHECK_TYPE_GHOST_SYNC' and results[-1]['status']=='ERROR'
        elif record['name']=='invalid key':
            assert answers[0][0]=='FAILED'
        else:
            assert answers[0] is None
        record['worker']=answers[0]
    # Update a completed plan. A malformed directive fails after the edit
    # commits and must leave the previous check untouched.
    plan=records[1]['creation']['persisted'][0]
    sha=hashlib.sha256(b'-- gh-ost = {bad}\nSELECT 1;').hexdigest()
    spec=change(targets=['instances/columnar/databases/db'],sheet='projects/alpha/sheets/'+sha)
    req=dict(plan=dict(name=f'projects/alpha/plans/{plan}',specs=[spec]),updateMask='specs')
    answers=[]
    for url,port in zip(urls,ports):
        sql(url,'DELETE FROM audit_log')
        query=f"SELECT json_agg(json_build_array(id,status,result) ORDER BY id) FROM plan_check_run WHERE project='alpha' AND plan_id={plan}"
        before=sql(url,query)
        reply=call(port,req,'','/bytebase.v1.PlanService/UpdatePlan',headers)
        assert reply['status']==500,reply
        config=json.loads(sql(url,f"SELECT config FROM plan WHERE project='alpha' AND id={plan}"))
        assert config['specs'][0]['changeDatabaseConfig']['sheetSha256']==sha
        assert before==sql(url,query)
        answers.append(dict(reply=reply,config=config,audit=snapshot(url)['audit']))
    assert answers[0]==answers[1],answers
    records.append(dict(name='invalid directive on edit',edit=answers[0]))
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
    with tempfile.TemporaryDirectory(prefix='bb-plan-directive-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-directive') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-directive.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-directive-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
