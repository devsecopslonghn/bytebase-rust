#!/usr/bin/env python3
"""Compare manual review replacement, audit, wakeup and superseded completion."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_org_read import seed


import time
from verify_project_create import snapshot
from verify_rollout_automatic import SHA,SHEET,TARGET
from verify_sessions import pg_tool
from verify_refresh import blocked


def state(url):
    return json.loads(sql(url,"""SELECT json_build_object(
        'slots',(SELECT json_agg(json_build_array(project,issue_id,status,attempt,replica_id,payload)
                 ORDER BY project,issue_id) FROM review_run),
        'events',(SELECT count(*) FROM issue_comment))"""))


def verify(urls,ports):
    seed(urls)
    for url in urls:
        sql(url,f"""CREATE FUNCTION hold_review() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RETURN NULL; END $$;
            CREATE TRIGGER hold_review BEFORE UPDATE ON review_run
                FOR EACH ROW WHEN (OLD.status='AVAILABLE' AND NEW.status='RUNNING')
                EXECUTE FUNCTION hold_review();
            INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','hidden','Hidden');
            INSERT INTO instance(workspace,resource_id,metadata) VALUES ('ws-a','columnar','{{"engine":"CLICKHOUSE"}}');
            INSERT INTO db(instance,project,name) VALUES ('columnar','alpha','app');
            INSERT INTO sheet_blob(sha256,content) VALUES(decode('{SHA}','hex'),'{SHEET}');
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{SHA}','hex'));
            INSERT INTO plan(project,id,creator,name,description,config)
            SELECT 'alpha',n,'a@example.com','Plan','','{{"approvalInputVersion":"9007199254740993",
                "specs":[{{"id":"s","changeDatabaseConfig":{{"targets":["{TARGET}"],"sheetSha256":"{SHA}"}}}}]}}'
                FROM generate_series(301,309) n;
            INSERT INTO issue(project,id,plan_id,creator,name,type,status,payload)
            SELECT 'alpha',n,CASE WHEN n<>304 THEN n END,'a@example.com','test','DATABASE_CHANGE',
                CASE n WHEN 302 THEN 'CANCELED' WHEN 303 THEN 'DONE' ELSE 'OPEN' END,
                CASE n WHEN 309 THEN '{{"draft":true}}' ELSE '{{}}' END::jsonb
                FROM generate_series(301,309) n;
            UPDATE plan SET config=config||'{{"hasRollout":true}}' WHERE id=305 AND project='alpha';
            UPDATE plan SET config='{{}}' WHERE id=306 AND project='alpha';
            UPDATE plan SET config='{{"specs":[{{"id":"s","changeDatabaseConfig":{{"release":"projects/alpha/releases/r"}}}}]}}'
                WHERE id=307 AND project='alpha';
            UPDATE plan SET config='{{"specs":[{{"id":"s","changeDatabaseConfig":{{"targets":["projects/alpha/databaseGroups/missing"]}}}}]}}'
                WHERE id=308 AND project='alpha';
            INSERT INTO issue(project,id,creator,name,type,status) VALUES ('hidden',301,'a@example.com','hidden','DATABASE_CHANGE','OPEN');
            INSERT INTO review_run(project,issue_id,status,attempt,replica_id,payload)
                VALUES ('hidden',301,'DONE',4,'foreign','{{}}')""")
    records=[]
    def check(label,issue=301,subject=OWNER,rest=False,name=None):
        answers=[]
        name=name or f'projects/alpha/issues/{issue}/reviewRun'
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            reply=rest_call(port,'POST','/v1/'+name+':run',{},headers) if rest else call(
                port,dict(name=name),'','/bytebase.v1.IssueService/RunReview',headers)
            audit=snapshot(url)['audit']
            after=state(url)
            if reply['status']==200:
                assert reply['body']['state']=='RUNNING' and reply['body']['createTime']
                assert len(audit)==1 and audit[0]['response']==reply['body'],audit
                for obj in [reply['body'],audit[0]['response']]:
                    obj['createTime']='<time>'
            else:
                assert after==before,(label,before,after)
            answers.append(dict(reply=reply,audit=audit,state=after))
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,**answers[0]))
        return answers[0]
    assert check('anonymous',subject=None)['reply']['status']==401
    check('denied project',subject=USER,name='projects/hidden/issues/301/reviewRun')
    check('missing',399)
    check('invalid id','bad')
    check('invalid suffix',name='projects/alpha/issues/301/other')
    for i,label in enumerate(['canceled','done','unlinked','frozen','empty','release','missing group'],302):
        assert check(label,i)['reply']['status']>=400
    assert check('first')['state']['slots'][0][2:]==['AVAILABLE',0,None,dict(approvalInputVersion='9007199254740993')]
    assert check('replace queued',subject=USER)['state']['slots'][0][3]==1
    for url in urls:
        sql(url,"""UPDATE review_run SET status='RUNNING',replica_id='prior'
            WHERE project='alpha' AND issue_id=301""")
    assert check('replace running',rest=True)['state']['slots'][0][2:5]==['AVAILABLE',2,None]
    assert check('open draft',309)['reply']['status']==200
    return records


def complete(urls,ports):
    records=[]
    for url in urls:
        sql(url,"""DROP TRIGGER hold_review ON review_run;
            INSERT INTO issue_comment(project,issue_id,thread_state,payload) VALUES
                ('alpha',301,'OPEN','{"reviewMetadata":{"fingerprint":"old"}}')""")
    for url in urls:
        deadline=time.monotonic()+20
        while sql(url,"SELECT count(*) FROM review_run WHERE project='alpha' AND status='DONE'")!='2':
            assert time.monotonic()<deadline,state(url)
            time.sleep(.1)
        rows=json.loads(sql(url,"""SELECT json_agg(json_build_array(issue_id,status,attempt,payload,
            EXISTS(SELECT FROM replica_heartbeat h WHERE h.replica_id=r.replica_id),
            (SELECT json_agg(json_build_array(thread_state,payload) ORDER BY created_at)
             FROM issue_comment WHERE project=r.project AND issue_id=r.issue_id)) ORDER BY issue_id)
             FROM review_run r WHERE project='alpha'"""))
        records.append(rows)
    assert records[0]==records[1],records
    assert records[0][0][2]==4 and records[0][0][4] and records[0][0][5][0][0]=='RESOLVED'
    return [dict(name='poll queued slot',slots=records[0])]


def contention(urls,ports):
    observations=[]
    for url,port in zip(urls,ports):
        sql(url,"""INSERT INTO issue_comment(project,issue_id,resource_id,thread_state,payload)
            VALUES ('alpha',301,'locked','OPEN','{"reviewMetadata":{"fingerprint":"locked"}}');
            CREATE TRIGGER hold_replacement BEFORE UPDATE ON review_run
              FOR EACH ROW WHEN (NEW.issue_id=301 AND NEW.attempt=6 AND OLD.status='AVAILABLE'
              AND NEW.status='RUNNING') EXECUTE FUNCTION hold_review()""")
        def rerun():
            reply=call(port,dict(name='projects/alpha/issues/301/reviewRun'),'',
                       '/bytebase.v1.IssueService/RunReview',{'Authorization':'Bearer '+jwt(OWNER)})
            assert reply['status']==200 and reply['body']['state']=='RUNNING',reply
        with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as writer:
            writer.stdin.write("BEGIN; SELECT pg_backend_pid(); SELECT resource_id FROM issue_comment WHERE resource_id='locked' FOR UPDATE;\n")
            writer.stdin.flush()
            pid=int(writer.stdout.readline())
            assert writer.stdout.readline().strip()=='locked'
            rerun()
            blocked(url,pid)
            backend=sql(url,f"SELECT pid FROM pg_stat_activity WHERE {pid}=ANY(pg_blocking_pids(pid))")
            assert backend.isdigit()
            rerun()
            writer.communicate('COMMIT;\n',timeout=5)
            assert writer.returncode==0
        deadline=time.monotonic()+10
        while sql(url,f"SELECT count(*) FROM pg_stat_activity WHERE pid={backend} AND xact_start IS NOT NULL")!='0':
            assert time.monotonic()<deadline
            time.sleep(.05)
        result=json.loads(sql(url,"""SELECT json_build_array(status,attempt,replica_id,
            (SELECT thread_state FROM issue_comment WHERE resource_id='locked'),
            (SELECT count(*) FROM issue_comment WHERE project='alpha' AND issue_id=301
               AND payload ? 'reviewRunCompletion')) FROM review_run WHERE project='alpha' AND issue_id=301"""))
        assert result==['AVAILABLE',6,None,'OPEN',1],result
        observations.append(result)
        sql(url,'DROP TRIGGER hold_replacement ON review_run')
    assert observations[0]==observations[1]
    return [dict(name='superseded execution rollback',state=observations[0])]


def disabled_policy(urls,ports):
    results=[]
    for url,port in zip(urls,ports):
        sql(url,"""INSERT INTO policy(workspace,resource_type,resource,type,enforce,payload)
            VALUES ('ws-a','PROJECT','projects/alpha','REVIEW_RULE',true,'{}');
            UPDATE plan SET config=jsonb_set(config,'{specs,0,changeDatabaseConfig,targets}',
                '["instances/local/databases/unsynced"]') WHERE project='alpha' AND id=309""")
        reply=call(port,dict(name='projects/alpha/issues/309/reviewRun'),'',
                   '/bytebase.v1.IssueService/RunReview',{'Authorization':'Bearer '+jwt(OWNER)})
        assert reply['status']==200,reply
        deadline=time.monotonic()+12
        while sql(url,"SELECT status FROM review_run WHERE project='alpha' AND issue_id=309")!='DONE':
            assert time.monotonic()<deadline,state(url)
            time.sleep(.1)
        results.append(json.loads(sql(url,"""SELECT json_agg(payload ORDER BY created_at)
            FROM issue_comment WHERE project='alpha' AND issue_id=309""")))
    assert results[0]==results[1] and len(results[0])==2,results
    return [dict(name='disabled rule policy',events=results[0])]


def rollout_after_review(urls,ports):
    from verify_task_pg import wait_for
    cases=['absent check','stale failure','current failure','unresolved thread','pending approval','done check']
    answers=[]
    for url,port in zip(urls,ports):
        sql(url,"""UPDATE instance SET environment='test' WHERE resource_id='columnar';
            UPDATE setting SET value='{"environments":[{"id":"test"}]}' WHERE workspace='ws-a' AND name='ENVIRONMENT';
            UPDATE project SET setting='{"requireIssueApproval":true}' WHERE resource_id='alpha'""")
        outcomes=[]
        for i,label in enumerate(cases,501):
            approval=dict(approvalInputVersion='8',approvalFindingDone=label!='pending approval')
            config=dict(approvalInputVersion='8',specs=[dict(id='spec',changeDatabaseConfig=dict(targets=[TARGET],sheetSha256=SHA))])
            sql(url,f"""INSERT INTO plan(project,id,creator,name,description,config)
                VALUES ('alpha',{i},'a@example.com','Review','','{json.dumps(config)}');
                INSERT INTO issue(project,id,plan_id,creator,name,type,status,payload)
                VALUES ('alpha',{i},{i},'a@example.com','Review','DATABASE_CHANGE','OPEN',
                    '{json.dumps(dict(approval=approval))}');
                INSERT INTO issue_comment(project,issue_id,resource_id,thread_state,payload)
                VALUES ('alpha',{i},'previous-{i}','OPEN','{{"reviewMetadata":{{"fingerprint":"previous"}}}}')""")
            if i in (502,503,506):
                sql(url,f"""INSERT INTO plan_check_run(project,id,plan_id,status,result) VALUES
                    ('alpha',{i},{i},'{"DONE" if i==506 else "FAILED"}','{{"approvalInputVersion":"{7 if i==502 else 8}"}}')""")
            if i==504:
                sql(url,f"""INSERT INTO issue_comment(project,issue_id,creator,thread_state,payload)
                    VALUES ('alpha',{i},'a@example.com','OPEN','{{"comment":"still open"}}')""")
            reply=call(port,dict(name=f'projects/alpha/issues/{i}/reviewRun'),'',
                       '/bytebase.v1.IssueService/RunReview',{'Authorization':'Bearer '+jwt(OWNER)})
            assert reply['status']==200,(label,reply)
            wait_for(url,f"SELECT status FROM review_run WHERE project='alpha' AND issue_id={i}",'DONE')
        # The last successful rollout follows the blocked requests on the same queue.
        for i,label in enumerate(cases,501):
            expected=i in (501,502,506)
            if expected:
                wait_for(url,f"SELECT status FROM issue WHERE project='alpha' AND id={i}",'DONE')
        for i,label in enumerate(cases,501):
            row=json.loads(sql(url,f"""SELECT json_build_array(i.status,pl.config->'hasRollout',
                (SELECT count(*) FROM task WHERE project='alpha' AND plan_id={i}),
                (SELECT json_agg(json_build_array(thread_state,payload) ORDER BY created_at,resource_id)
                  FROM issue_comment WHERE project='alpha' AND issue_id={i}),
                (SELECT thread_state FROM issue_comment WHERE project='alpha' AND resource_id='previous-{i}'),
                r.status,r.attempt,r.payload)
                FROM issue i JOIN plan pl ON pl.project=i.project AND i.plan_id=pl.id
                JOIN review_run r ON r.project=i.project AND r.issue_id=i.id
                WHERE i.project='alpha' AND i.id={i}"""))
            expected=i in (501,502,506)
            assert row[0]==('DONE' if expected else 'OPEN') and row[2]==int(expected), (label,row)
            assert row[4:7]==['RESOLVED','DONE',0],(label,row)
            outcomes.append(dict(name='review completion '+label,state=row))
        answers.append(outcomes)
    assert answers[0]==answers[1],answers
    return answers[0]


def outdated_slots(urls,ports):
    from verify_task_pg import wait_for
    answers=[]
    for url,port in zip(urls,ports):
        sql(url,"""INSERT INTO plan(project,id,creator,name,description,config)
            SELECT project,n,creator,name,description,config FROM plan CROSS JOIN generate_series(601,603) n
            WHERE project='alpha' AND id=301;
            UPDATE plan SET config=jsonb_set(config,'{specs,0,changeDatabaseConfig,targets}',
                '["instances/gone/databases/app"]') WHERE project='alpha' AND id=602;
            INSERT INTO issue(project,id,plan_id,creator,name,type,status,payload)
            SELECT 'alpha',n,n,'a@example.com','Queued','DATABASE_CHANGE','OPEN','{"draft":true}'
                FROM generate_series(601,603) n;
            INSERT INTO issue_comment(project,issue_id,resource_id,thread_state,payload)
            SELECT 'alpha',n,'prior-'||n,'OPEN','{"reviewMetadata":{"fingerprint":"prior"}}'
                FROM generate_series(601,603) n;
            INSERT INTO issue_comment(project,issue_id,resource_id,thread_state,payload)
            VALUES ('alpha',603,'resolved-old','RESOLVED','{"reviewMetadata":{"fingerprint":"closed","superseded":true}}')""")
        results=[]
        # The completed historical finding must not block a new attempt.
        with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as writer:
            try:
                writer.stdin.write("BEGIN; SELECT resource_id FROM issue_comment WHERE resource_id='resolved-old' FOR UPDATE;\n")
                writer.stdin.flush()
                assert writer.stdout.readline().strip()=='resolved-old'
                sql(url,"""INSERT INTO review_run(project,issue_id,status,attempt,payload)
                    SELECT 'alpha',n,'AVAILABLE',3,
                       CASE WHEN n=603 THEN '{"error":"previous","code":"UNKNOWN"}'::jsonb
                       ELSE '{"approvalInputVersion":"9007199254740992"}'::jsonb END
                    FROM generate_series(601,603) n""")
                for i in (601,602,603):
                    status='FAILED' if i==602 else 'DONE'
                    wait_for(url,f"SELECT status FROM review_run WHERE project='alpha' AND issue_id={i}",status)
                    req=dict(name=f'projects/alpha/issues/{i}/reviewRun')
                    reply=call(port,req,'','/bytebase.v1.IssueService/GetReviewRun',{'Authorization':'Bearer '+jwt(OWNER)})
                    assert reply['status']==200 and reply['body']['outdated'],reply
                    for key in ('createTime','endTime'):
                        assert reply['body'].pop(key)
                    row=json.loads(sql(url,f"""SELECT json_build_array(r.payload,r.attempt,r.replica_id IS NOT NULL,
                        (SELECT thread_state FROM issue_comment WHERE resource_id='prior-{i}'),
                        (SELECT json_agg(payload ORDER BY created_at,resource_id) FROM issue_comment WHERE issue_id={i}),
                        (SELECT count(*) FROM task WHERE plan_id={i}))
                        FROM review_run r WHERE project='alpha' AND issue_id={i}"""))
                    assert row[0].get('approvalInputVersion')==(None if i==603 else '9007199254740992'),row
                    assert row[1:4]==[3,True,'OPEN' if i==602 else 'RESOLVED'] and row[5]==0,row
                    if i==603:assert row[0]=={},row
                    results.append(dict(name=f'outdated slot {i}',reply=reply,state=row))
            finally:
                writer.stdin.close()
                writer.wait(timeout=5)
        answers.append(results)
    assert answers[0]==answers[1],answers
    return answers[0]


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
    with tempfile.TemporaryDirectory(prefix='bb-review-start-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='review-start') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/review-start.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


            records.extend(complete(urls,[port,rust]))
            records.extend(contention(urls,[port,rust]))
            records.extend(rollout_after_review(urls,[port,rust]))
            records.extend(outdated_slots(urls,[port,rust]))
            records.extend(disabled_policy(urls,[port,rust]))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/review-start-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
