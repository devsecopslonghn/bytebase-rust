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
    small=hashlib.sha256(b'SELECT 1').hexdigest()
    large=hashlib.sha256(b' '*(2*1024*1024)+b'SELECT 1').hexdigest()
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
    ]
    for url in urls:
        sql(url,f"""INSERT INTO sheet_blob(sha256,content) VALUES
            (decode('{small}','hex'),'SELECT 1'),
            (decode('{large}','hex'),repeat(' ',2097152)||'SELECT 1');
            INSERT INTO sheet_blob_ref(project,sha256) SELECT 'alpha',sha256 FROM sheet_blob;
            INSERT INTO instance(workspace,resource_id,project,deleted,metadata) VALUES
            ('ws-a','deleted',NULL,true,'{{"engine":"POSTGRES"}}'),
            ('ws-a','scoped','alpha',false,'{{"engine":"POSTGRES"}}'),
            ('ws-a','columnar',NULL,false,'{{"engine":"CLICKHOUSE"}}'),
            ('ws-a','cache',NULL,false,'{{"engine":"REDIS"}}'),
            ('ws-a','warehouse',NULL,false,'{{"engine":"SNOWFLAKE"}}');
            INSERT INTO db(instance,project,name,deleted) VALUES
            ('local','alpha','a',false),('local','alpha','retired',true),('scoped','alpha','db',false),
            ('columnar','alpha','db',false),('cache','alpha','db',false),('warehouse','alpha','db',false)""")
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
        assert items[-1]['status']==('WARNING' if sha==large else 'SUCCESS' if label in ['Redis','ClickHouse','Snowflake'] else 'ERROR')
        records.append(dict(name=label,**answers[0]))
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
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-reports.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-reports-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
