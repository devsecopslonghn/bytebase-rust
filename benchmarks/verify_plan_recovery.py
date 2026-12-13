#!/usr/bin/env python3
"""Compare startup and periodic cleanup of abandoned runs on real metadata."""
import argparse
import json
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from verify_login import PIN,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_org_read import OWNER


def seed(urls):
    for url in urls:
        sql(url,"""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','alpha','Alpha');
        INSERT INTO instance(workspace,resource_id,metadata) VALUES ('ws-a','local','{"engine":"POSTGRES"}');
        INSERT INTO replica_heartbeat VALUES ('expired',now()-interval '2 hours'),('old-owner',now()-interval '3 minutes'),
            ('live-owner',now()-interval '40 seconds')""")
        batch(url,0)


def batch(url,offset):
    sql(url,"""INSERT INTO plan(project,id,creator,name,description)
        SELECT 'alpha',i+OFFSET_ID,'a@example.com','Plan '||i,'' FROM generate_series(1,5) i;
        INSERT INTO issue(project,id,creator,name,type,status,payload)
        SELECT 'alpha',i+OFFSET_ID,'a@example.com','Issue '||i,'DATABASE_CHANGE','OPEN','{"draft":true}'
          FROM generate_series(1,5) i;
        INSERT INTO task(project,id,plan_id,instance,environment,type)
        SELECT 'alpha',i+OFFSET_ID,i+OFFSET_ID,'local','test','DATABASE_MIGRATE' FROM generate_series(1,5) i;
        INSERT INTO plan_check_run(project,id,plan_id,status,updated_at,result)
        SELECT 'alpha',i+OFFSET_ID,i+OFFSET_ID,CASE WHEN i=5 THEN 'DONE' ELSE 'RUNNING' END,
          now()-CASE WHEN i IN (3,4) THEN interval '8 minutes' ELSE interval '11 minutes' END,
          CASE WHEN i=1 THEN '{"approvalInputVersion":"17","error":"discard"}' ELSE '{}' END::jsonb
        FROM generate_series(1,5) i;
        INSERT INTO task_run(project,id,task_id,attempt,status,replica_id,result)
        SELECT 'alpha',i+OFFSET_ID,i+OFFSET_ID,0,CASE WHEN i=5 THEN 'DONE' ELSE 'RUNNING' END,
          CASE i WHEN 1 THEN 'old-owner' WHEN 2 THEN 'absent' WHEN 3 THEN 'live-owner' WHEN 5 THEN 'absent' END,
          '{"detail":"old"}' FROM generate_series(1,5) i;
        INSERT INTO review_run(project,issue_id,attempt,status,replica_id,payload)
        SELECT project,id,3,status,replica_id,
          CASE WHEN id=1+OFFSET_ID THEN '{"approvalInputVersion":"23","error":"old"}' ELSE '{}' END::jsonb
        FROM task_run WHERE project='alpha' AND id>OFFSET_ID""".replace('OFFSET_ID',str(offset)))


def check(urls,offset,phase,timeout):
    deadline=time.monotonic()+timeout
    cases=[]
    for table,key,value in [('plan_check_run','id','result'),('task_run','id','result'),('review_run','issue_id','payload')]:
        answers=[]
        for url in urls:
            query=f"""SELECT json_agg(json_build_array({key},status,{value}) ORDER BY {key})
                FROM {table} WHERE project='alpha' AND {key} BETWEEN {offset+1} AND {offset+5}"""
            while True:
                rows=json.loads(sql(url,query))
                if [r[1] for r in rows]==['FAILED','FAILED','RUNNING','RUNNING','DONE']:
                    break
                assert time.monotonic()<deadline,(phase,table,urls.index(url),rows)
                time.sleep(.25)
            answers.append(rows)
        assert answers[0]==answers[1],(phase,table,answers)
        for row in answers[0]:
            cases.append(dict(phase=phase,table=table,row=row))
    return cases


def registration(url):
    rows=json.loads(sql(url,"""SELECT json_agg(json_build_array(replica_id,last_heartbeat))
        FROM replica_heartbeat WHERE replica_id NOT IN ('old-owner','live-owner')"""))
    assert len(rows)==1,rows
    replica,heartbeat=rows[0]
    assert uuid.UUID(replica).version==4
    return replica,heartbeat


def stopped(urls):
    for url in urls:
        assert sql(url,"SELECT string_agg(replica_id,',' ORDER BY replica_id) FROM replica_heartbeat")=='live-owner,old-owner'


def verify(urls):
    records=check(urls,0,'startup',10)
    initial=[registration(url) for url in urls]
    for url,(replica,_) in zip(urls,initial):
        batch(url,10)
        # The process itself owns the live rows. A synthetic second active
        # heartbeat here would test the replica guard instead of cleanup.
        for table in ['task_run','review_run']:
            sql(url,f"UPDATE {table} SET replica_id='{replica}' WHERE replica_id='live-owner'")
    records+=check(urls,10,'periodic',45)
    for url,(replica,first) in zip(urls,initial):
        current,last=registration(url)
        assert current==replica and last>first
    def heartbeat_for(seconds):
        deadline=time.monotonic()+seconds
        while time.monotonic()<deadline:
            for url in urls:
                sql(url,"UPDATE replica_heartbeat SET last_heartbeat=now() WHERE replica_id='live-owner'")
            time.sleep(max(0,min(8,deadline-time.monotonic())))

    # Go caches the replica count for 30 seconds. Establish the new
    # topology before inserting abandoned runs, then cover a full scan.
    heartbeat_for(33)
    for url in urls:
        batch(url,20)
    heartbeat_for(33)
    for table,key in [('plan_check_run','id'),('task_run','id'),('review_run','issue_id')]:
        for url in urls:
            states=sql(url,f"""SELECT string_agg(status,',' ORDER BY {key}) FROM {table}
                WHERE project='alpha' AND {key} BETWEEN 21 AND 25""")
            assert states=='RUNNING,RUNNING,RUNNING,RUNNING,DONE',(urls.index(url),table,states)
        records.append(dict(phase='replica guard',table=table,states=states))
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
    with tempfile.TemporaryDirectory(prefix='bb-plan-recovery-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-recovery',before_start=seed,after_stop=stopped) as (urls,port,rust):
            records=verify(urls)
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-recovery.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(heartbeat='registered, refreshed, expired row removed, deregistered',web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-recovery-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
