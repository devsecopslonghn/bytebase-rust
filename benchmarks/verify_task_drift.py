#!/usr/bin/env python3
"""Exercise pre-execution drift, contention and ownership with isolated metadata."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile
import time
from verify_login import PIN,servers,sql
from verify_sessions import pg_tool

SEED="""INSERT INTO project(workspace,resource_id,name,deleted)
    VALUES ('ws-a','alpha','A',true),('ws-a','beta','B',false),('ws-a','retired','R',true);
    INSERT INTO instance(workspace,resource_id,environment,deleted,metadata)
        VALUES ('ws-a','local','prod',false,'{"engine":"POSTGRES"}'),
               ('ws-a','archived','prod',true,'{"engine":"POSTGRES"}');
    INSERT INTO db(instance,project,name,environment,deleted)
        VALUES ('local','alpha','removed',NULL,true),('local','beta','moved','prod',false),
               ('local','alpha','override','dev',false),('local','alpha','inherited',NULL,false);
    INSERT INTO plan(project,id,creator,name,description)
        SELECT p,1,'a@example.com','plan','' FROM unnest(ARRAY['alpha','beta','retired']) p;
    INSERT INTO task(project,id,plan_id,instance,environment,db_name,type)
        SELECT p,n,1,CASE WHEN n=6 THEN 'archived' ELSE 'local' END,
            CASE WHEN n=1 THEN '' ELSE 'test' END,
            CASE n WHEN 1 THEN 'absent' WHEN 2 THEN 'removed' WHEN 3 THEN 'moved'
                WHEN 4 THEN 'override' WHEN 5 THEN 'inherited' ELSE 'missing' END,
            'DATABASE_MIGRATE'
        FROM unnest(ARRAY['alpha','beta','retired']) p CROSS JOIN generate_series(1,7) n
        WHERE p='alpha' OR n=1"""


def observe(url):
    return json.loads(sql(url,"""SELECT json_agg(json_build_array(r.project,r.id,r.status,r.result,
        r.started_at IS NULL,EXISTS(SELECT FROM replica_heartbeat h WHERE h.replica_id=r.replica_id))
        ORDER BY r.project,r.id) FROM task_run r"""))


def verify(urls):
    records=[]
    with ExitStack() as stack:
        writers=[]
        for url in urls:
            sql(url,SEED)
            sql(url,"""INSERT INTO task_run(project,id,task_id,attempt,status)
                SELECT project,id,id,0,CASE WHEN id=5 THEN 'PENDING' ELSE 'AVAILABLE' END FROM task""")
            writer=stack.enter_context(subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            writers.append(writer)
            writer.stdin.write("BEGIN;SELECT id FROM task_run WHERE project='alpha' AND id=7 FOR UPDATE;\n")
            writer.stdin.flush()
            assert writer.stdout.readline().strip()=='7'
            sql(url,"UPDATE project SET deleted=false WHERE resource_id='alpha'")
        for url in urls:
            deadline=time.monotonic()+22
            while sql(url,"SELECT count(*) FROM task_run WHERE status='FAILED'")!='6':
                assert time.monotonic()<deadline,observe(url)
                time.sleep(.1)
        for writer in writers:
            writer.communicate('COMMIT;\n',timeout=5)
            assert writer.returncode==0
    for url in urls:
        deadline=time.monotonic()+14
        while sql(url,"SELECT count(*) FROM task_run WHERE status='FAILED'")!='7':
            assert time.monotonic()<deadline,observe(url)
            time.sleep(.1)
        assert sql(url,'SELECT count(*) FROM plan_webhook_delivery')=='0'
        assert sql(url,'SELECT count(*) FROM task_run_log')=='0'
    answers=list(map(observe,urls))
    assert answers[0]==answers[1],answers
    for project,i,status,result,unstarted,owner in answers[0]:
        assert unstarted
        if i==6 or project=='retired':
            assert status=='AVAILABLE' and not owner
        else:
            assert status=='FAILED' and owner and result['detail'].startswith('target database')
        records.append(dict(project=project,id=i,status=status,result=result,owner=owner))
    return records


def main():
    parser=argparse.ArgumentParser()
    for name in ('source','binary','go-binary'):
        parser.add_argument('--'+name,required=True,type=Path)
    args=parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=args.source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-drift-') as tmp:
        with servers(Path(tmp),args.go_binary.resolve(),args.binary.resolve(),prefix='task-drift') as (urls,_,_):
            cases=verify(urls)
    summary=dict(source=PIN,cases=len(cases),web_calls=0,status='passed',services_cleaned=True)
    Path('benchmarks/results/task-drift-cases.json').write_text(json.dumps(dict(summary=summary,cases=cases),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
