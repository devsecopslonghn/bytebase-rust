#!/usr/bin/env python3
"""Exercise the unmodified ten-minute HA grace period with synthetic heartbeats."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time
from verify_login import PIN, servers, sql
from verify_task_pending import HOLD
from verify_periodic_sync import periodic

SEED = """INSERT INTO project(workspace,resource_id,name)
    VALUES ('ws-a','alpha','Alpha'),('ws-a','beta','Beta');
    INSERT INTO instance(workspace,resource_id,metadata) VALUES ('ws-a','local','{"engine":"POSTGRES"}');
    INSERT INTO plan(project,id,creator,name,description)
        SELECT p,n,'a@example.com','plan','' FROM unnest(ARRAY['alpha','beta']) p CROSS JOIN generate_series(1,2) n;
    INSERT INTO task(project,id,plan_id,instance,environment,type)
        SELECT p,n,CASE WHEN n=3 THEN 2 ELSE 1 END,'local','test','DATABASE_MIGRATE'
        FROM unnest(ARRAY['alpha','beta']) p CROSS JOIN generate_series(1,7) n;
    INSERT INTO plan_webhook_delivery(project,plan_id,event_type)
        VALUES ('beta',2,'PIPELINE_COMPLETED');
    INSERT INTO task_run(project,id,task_id,attempt,status,run_at,result,payload)
        SELECT project,id,id,0,CASE id WHEN 1 THEN 'PENDING' WHEN 2 THEN 'AVAILABLE'
            WHEN 3 THEN 'PENDING' WHEN 4 THEN 'RUNNING' WHEN 5 THEN 'DONE'
            WHEN 6 THEN 'CANCELED' ELSE 'FAILED' END,
            CASE WHEN id=3 THEN '2099-01-01T00:00:00Z'::timestamptz END,
            '{"detail":"before"}','{"skipPriorBackup":true}' FROM task;
    CREATE TABLE ha_transitions(project text,id bigint,changed_at timestamptz);
    CREATE FUNCTION observe_ha() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN INSERT INTO ha_transitions VALUES (NEW.project,NEW.id,clock_timestamp()); RETURN NEW; END $$;
    CREATE TRIGGER observe_ha AFTER UPDATE OF status ON task_run FOR EACH ROW
        WHEN (NEW.status='FAILED') EXECUTE FUNCTION observe_ha()"""


def extra_replica(urls):
    for url in urls:
        sql(url,"INSERT INTO replica_heartbeat VALUES ('rolling-restart',now())")


def observe(url):
    return json.loads(sql(url,"""SELECT json_build_object(
        'attempts',(SELECT json_agg(json_build_array(project,id,status,result,payload) ORDER BY project,id)
                    FROM task_run),
        'claims',(SELECT json_agg(json_build_array(project,plan_id,event_type) ORDER BY project,plan_id)
                  FROM plan_webhook_delivery))"""))


def verify(urls,started):
    def refresh():
        for url in urls:
            assert sql(url,"UPDATE replica_heartbeat SET last_heartbeat=now() WHERE replica_id='rolling-restart' RETURNING 1")=='1'
    # Allow a startup count of one to expire before making attempts visible.
    for _ in range(4):
        refresh()
        time.sleep(10)
    for url in urls:
        sql(url,HOLD+';'+SEED)
    before=[observe(url) for url in urls]
    assert before[0]==before[1]
    while True:
        refresh()
        elapsed=time.monotonic()-started
        states=[observe(url) for url in urls]
        if elapsed<600:
            assert states==before,(elapsed,states)
        if all(len(s['claims'])==4 for s in states):
            break
        assert elapsed<690,(elapsed,states)
        time.sleep(5)
    assert states[0]==states[1],states
    timings=[]
    for url in urls:
        count,first=sql(url,"""SELECT count(*),extract(epoch FROM min(changed_at)-
            (SELECT pg_postmaster_start_time())) FROM ha_transitions""").split('|')
        assert int(count)==6 and float(first)>=600,(count,first)
        timings.append(round(float(first),2))
    state=states[0]
    assert state['claims']==[['alpha',1,'PIPELINE_FAILED'],['alpha',2,'PIPELINE_FAILED'],
                             ['beta',1,'PIPELINE_FAILED'],['beta',2,'PIPELINE_COMPLETED']]
    for old,new in zip(before[0]['attempts'],state['attempts']):
        if old[2] in ('PENDING','AVAILABLE'):
            assert new[2]=='FAILED' and 'replicas detected (2)' in new[3]['detail'] and old[4]==new[4]
        else:
            assert old==new
    return state,timings


def main():
    parser=argparse.ArgumentParser()
    for key in ('source','binary','go-binary'):
        parser.add_argument('--'+key,required=True,type=Path)
    parser.add_argument('--periodic',action='store_true')
    args=parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=args.source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-ha-') as tmp:
        started=time.monotonic()
        with servers(Path(tmp),args.go_binary.resolve(),args.binary.resolve(),prefix='task-ha',
                     before_start=extra_replica) as (urls,_,_):
            state,timings=verify(urls,started)
            if args.periodic:
                snapshots = periodic(Path(tmp), urls, started)
    summary=dict(source=PIN,cases=len(state['attempts']),web_calls=0,status='passed',services_cleaned=True)
    data=dict(summary=summary,state=state,first_failure_seconds_since_pg_start=dict(zip(('go','rust'),timings)))
    Path('benchmarks/results/task-ha-cases.json').write_text(json.dumps(data,indent=2)+'\n')
    if args.periodic:
        Path('benchmarks/results/periodic-sync-cases.json').write_text(
            json.dumps(dict(source=PIN, services_cleaned=True, **snapshots), indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
