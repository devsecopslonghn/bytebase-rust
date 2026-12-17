#!/usr/bin/env python3
"""Compare rollout creation after a committed plan check and approval finding."""
import argparse
import hashlib
import json
import subprocess
import tempfile
import time
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_sessions import pg_tool
from verify_logout import auth_descriptor
from verify_org_read import OWNER
from verify_plan_create import change
from verify_plan_read import seed_plans

SHEET='SELECT 1;'
SHA=hashlib.sha256(SHEET.encode()).hexdigest()
TARGET='instances/columnar/databases/app'


def snapshot(url,i):
    return json.loads(sql(url,f"""SELECT json_build_object(
        'review',(SELECT json_build_array(status,payload,attempt,EXISTS(SELECT FROM replica_heartbeat h
            WHERE h.replica_id=review_run.replica_id)) FROM review_run WHERE project='alpha' AND issue_id={i}),
        'threads',(SELECT json_agg(json_build_array(thread_state,payload) ORDER BY resource_id)
            FROM issue_comment WHERE project='alpha' AND issue_id={i} AND thread_state IS NOT NULL),
        'plan',p.config->'hasRollout','issue',json_build_array(i.status,i.payload),
        'check',r.status,
        'comments',(SELECT json_agg(json_build_array(creator,payload) ORDER BY created_at)
            FROM issue_comment WHERE project='alpha' AND issue_id={i} AND thread_state IS NULL),
        'tasks',(SELECT json_agg(json_build_array(instance,db_name,environment,type,payload) ORDER BY id)
            FROM task WHERE project='alpha' AND plan_id={i}),
        'attempts',(SELECT json_agg(json_build_array(a.creator,a.attempt,a.status,a.payload) ORDER BY a.id)
            FROM task_run a JOIN task t ON t.id=a.task_id AND t.project=a.project
            WHERE t.plan_id={i} AND a.project='alpha'))
        FROM plan p JOIN issue i ON i.project=p.project AND i.plan_id=p.id
        JOIN plan_check_run r ON r.project=p.project AND r.plan_id=p.id
        WHERE p.project='alpha' AND p.id={i}"""))


def verify(urls,ports):
    seed_plans(urls)
    def both(stmt):
        for url in urls:
            sql(url,stmt)
    both("INSERT INTO setting(workspace,name,value) VALUES ('ws-a','WORKSPACE_APPROVAL','{}')")
    both(f"""CREATE FUNCTION hold_available() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RETURN NULL; END $$;
        CREATE TRIGGER hold_available BEFORE UPDATE ON task_run
            FOR EACH ROW WHEN (NEW.status='RUNNING' AND OLD.status='AVAILABLE')
            EXECUTE FUNCTION hold_available();
        UPDATE project SET setting='{{"requireIssueApproval":true}}' WHERE resource_id='alpha';
        INSERT INTO instance(workspace,resource_id,environment,metadata)
            VALUES ('ws-a','columnar','test','{{"engine":"CLICKHOUSE"}}');
        INSERT INTO instance(workspace,project,resource_id,environment,metadata)
            VALUES ('ws-a','alpha','scoped','prod','{{"engine":"CLICKHOUSE"}}');
        INSERT INTO db(instance,project,name) VALUES ('columnar','alpha','app'),('scoped','alpha','app');
        INSERT INTO sheet_blob(sha256,content) VALUES(decode('{SHA}','hex'),'{SHEET}');
        INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{SHA}','hex'))""")
    approved=dict(approvalFindingDone=True,approvalInputVersion='7')
    template=dict(flow=dict(roles=['roles/projectOwner']))
    labels=['submit','draft','canceled','existing approval','pending vote','open thread',
            'resolved thread','missing sheet','creation spec','release','empty plan','already started',
            'stale check','project instance','invalid group','observed approval barrier',
            'failed review','running review','stale release review']
    expected={201,204,207,210,214,216,219}
    seed=[]
    for i,label in enumerate(labels,201):
        status='CANCELED' if i==203 else 'OPEN'
        payload={202:dict(draft=True),204:dict(approval=approved),
                 205:dict(approval=dict(approved,approvalTemplate=template))}.get(i,{})
        target={214:'projects/alpha/instances/scoped/databases/app',
                215:'projects/alpha/databaseGroups/gone'}.get(i,TARGET)
        config=dict(approvalInputVersion='7',specs=[change(targets=[target],sheetSha256='f'*64 if i==208 else SHA)])
        if i==209:
            config['specs']=[dict(id='new',createDatabaseConfig=dict(target='instances/columnar',database='newdb'))]
        if i in (210,219):
            config['specs']=[change(targets=[TARGET],release='projects/alpha/releases/demo')]
        if i==211:
            config['specs']=[]
        if i==212:
            config['hasRollout']=True
        version='6' if i==213 else '7'
        seed.append(f"""INSERT INTO plan(project,id,creator,name,description,config)
            VALUES ('alpha',{i},'a@example.com','{label}','','{json.dumps(config)}');
            INSERT INTO issue(project,id,plan_id,creator,name,type,status,payload)
            VALUES ('alpha',{i},{i},'b@example.com','{label}','DATABASE_CHANGE','{status}','{json.dumps(payload)}');
            INSERT INTO plan_check_run(project,id,plan_id,status,result)
            VALUES ('alpha',{i},{i},'AVAILABLE','{{"approvalInputVersion":"{version}"}}')""")
        if i in (206,207):
            thread='OPEN' if i==206 else 'RESOLVED'
            seed.append(f"""INSERT INTO issue_comment(project,issue_id,resource_id,creator,thread_state,payload)
                VALUES ('alpha',{i},'root-{i}','a@example.com','{thread}','{{"comment":"thread"}}')""")
    seed.append("""INSERT INTO review_run(project,issue_id,status,payload) VALUES
        ('alpha',207,'DONE','{"approvalInputVersion":"6"}'),
        ('alpha',217,'FAILED','{"approvalInputVersion":"7","error":"review failed"}'),
        ('alpha',218,'RUNNING','{"approvalInputVersion":"7"}'),
        ('alpha',219,'DONE','{"approvalInputVersion":"6"}'),
        ('alpha',216,'DONE','{"approvalInputVersion":"7"}');
        INSERT INTO issue_comment(project,issue_id,resource_id,creator,thread_state,payload)
        VALUES ('alpha',207,'reopened',NULL,'OPEN','{"reviewMetadata":{"fingerprint":"prior","superseded":true}}'),
               ('alpha',207,'old-finding',NULL,'OPEN','{"reviewMetadata":{"fingerprint":"old"}}')""")
    both(';'.join(seed))
    records=[]
    for backend,url in zip(('go','rust'),urls):
        deadline=time.monotonic()+25
        while time.monotonic()<deadline:
            ready=sql(url,"""SELECT count(*) FROM issue i JOIN task t ON t.project=i.project AND t.plan_id=i.plan_id
                WHERE i.project='alpha' AND i.id>=201 AND i.status='DONE' AND EXISTS(
                    SELECT 1 FROM issue_comment c WHERE c.project=i.project AND c.issue_id=i.id AND c.thread_state IS NULL)
                AND (t.environment<>'prod' OR EXISTS(
                    SELECT 1 FROM task_run r WHERE r.project=t.project AND r.task_id=t.id AND r.status='AVAILABLE'))""")
            if int(ready)==len(expected) and sql(url,"SELECT count(*) FROM plan_check_run WHERE id>=201 AND status IN ('AVAILABLE','RUNNING')")=='0':
                break
            time.sleep(.15)
        else:
            raise AssertionError((backend,[snapshot(url,i) for i in sorted(expected)]))
        while sql(url,"SELECT count(*) FROM review_run WHERE project='alpha' AND issue_id=206 AND status='DONE'")!='1':
            assert time.monotonic()<deadline
            time.sleep(.1)
    for i,label in enumerate(labels,201):
        answers=[snapshot(url,i) for url in urls]
        assert answers[0]==answers[1],(label,answers)
        answer=answers[0]
        assert bool(answer['tasks'])==(i in expected),(label,answer)
        if i in expected:
            assert answer['plan'] is True and answer['issue'][0]=='DONE'
            assert answer['comments'][-1][0]=='b@example.com'
            if i not in (210,216):
                assert answer['review'][0]=='DONE' and answer['review'][3] is True
        if i==214:
            assert answer['attempts']==[[None,0,'AVAILABLE',{}]]
        records.append(dict(name=label,**answer))
    # Resolution is itself a trigger, even when no plan check is running.
    both("""INSERT INTO issue_comment(project,issue_id,resource_id,creator,thread_state,payload)
            VALUES ('alpha',206,'second-root','a@example.com','OPEN','{"comment":"another"}')""")
    parent='projects/alpha/issues/206'
    for label,root,state in [('resolve first','root-206','RESOLVED'),('reopen first','root-206','OPEN'),
                             ('resolve second','second-root','RESOLVED'),('release final','root-206','RESOLVED'),
                             ('repeat resolution','root-206','RESOLVED')]:
        answers=[]
        for url,port in zip(urls,ports):
            body=dict(name=parent+'/issueComments/'+root,threadState=state)
            reply=call(port,dict(parent=parent,issueComment=body,updateMask='threadState'),'',
                       '/bytebase.v1.IssueService/UpdateIssueComment',{'Authorization':'Bearer '+jwt(OWNER)})
            assert reply['status']==200 and reply['body']['threadState']==state,reply
            if label=='release final':
                deadline=time.monotonic()+15
                while not sql(url,"SELECT 1 FROM issue WHERE project='alpha' AND id=206 AND status='DONE'"):
                    assert time.monotonic()<deadline,snapshot(url,206)
                    time.sleep(.1)
            answers.append(snapshot(url,206))
        assert answers[0]==answers[1],(label,answers)
        assert len(answers[0]['tasks'] or [])==int(label in ['release final','repeat resolution']),answers
        records.append(dict(name=label,**answers[0]))
    # Required approval freezes checks once rollout creation has committed.
    rejected=[]
    for url,port in zip(urls,ports):
        before=snapshot(url,201)
        reply=call(port,dict(name='projects/alpha/plans/201'),'','/bytebase.v1.PlanService/RunPlanChecks',
                   {'Authorization':'Bearer '+jwt(OWNER)})
        assert reply['status']==400 and reply['body']['code']=='failed_precondition',reply
        assert snapshot(url,201)==before
        rejected.append(reply)
    assert rejected[0]==rejected[1],rejected
    records.append(dict(name='reject recheck after rollout',reply=rejected[0]))
    records.extend(direct_submission(urls,ports))
    return records


def direct_submission(urls,ports):
    # A direct CreateIssue must install a review slot before approval can
    # create a rollout. Hold the claim while checking the intermediate state.
    answers=[]
    for url,port in zip(urls,ports):
        sql(url,"""INSERT INTO plan(project,id,creator,name,description,config)
              SELECT 'alpha',220,creator,'Direct','body',config-'hasRollout'
              FROM plan WHERE project='alpha' AND id=201;
            INSERT INTO plan_check_run(project,id,plan_id,status,result)
              SELECT 'alpha',220,220,'DONE',result FROM plan_check_run WHERE project='alpha' AND id=201;
            CREATE FUNCTION hold_direct_review() RETURNS trigger LANGUAGE plpgsql AS $$
              BEGIN RETURN NULL; END $$;
            CREATE TRIGGER hold_direct BEFORE UPDATE ON review_run FOR EACH ROW
              WHEN (OLD.issue_id=220 AND NEW.status='RUNNING') EXECUTE FUNCTION hold_direct_review()""")
        reply=call(port,dict(parent='projects/alpha',issue=dict(type='DATABASE_CHANGE',
                   plan='projects/alpha/plans/220')),'','/bytebase.v1.IssueService/CreateIssue',
                   {'Authorization':'Bearer '+jwt(OWNER)})
        assert reply['status']==200 and reply['body']['name']=='projects/alpha/issues/220',reply
        deadline=time.monotonic()+15
        while True:
            held=snapshot(url,220)
            if held['issue'][1].get('approval',{}).get('approvalFindingDone'):
                break
            assert time.monotonic()<deadline,held
            time.sleep(.1)
        assert not held['tasks'] and not held['plan'] and held['review'][0]=='AVAILABLE',held
        assert held['comments']==[['a@example.com',{'reviewSubmission':{}}]],held
        sql(url,"DROP TRIGGER hold_direct ON review_run")
        deadline=time.monotonic()+20
        while True:
            completed=snapshot(url,220)
            # Status and its comment are separate writes. Wait for the terminal
            # event before comparing the full ordered history on both servers.
            if completed['issue'][0]=='DONE' and any(
                    payload.get('issueUpdate',{}).get('toStatus')=='DONE'
                    for _,payload in completed['comments']):
                break
            assert time.monotonic()<deadline,completed
            time.sleep(.1)
        assert completed['review'][0]=='DONE' and completed['plan'] and len(completed['tasks'])==1
        answers.append([held,completed])
    assert answers[0]==answers[1],answers
    return [dict(name=name,**state) for name,state in zip(['direct review held','direct rollout'],answers[0])]

def check_completion_rollback(urls):
    observations=[]
    for url in urls:
        # nextval survives the injected exception, proving the trigger fired.
        sql(url,"""CREATE SEQUENCE review_fault;
            CREATE FUNCTION reject_completion() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN PERFORM nextval('review_fault'); RAISE EXCEPTION 'review write failure'; END $$;
            CREATE TRIGGER reject_completion BEFORE INSERT ON issue_comment FOR EACH ROW
                WHEN (NEW.project='alpha' AND NEW.issue_id=401 AND NEW.payload ? 'reviewRunCompletion')
                EXECUTE FUNCTION reject_completion();
            INSERT INTO plan(project,id,name,description,creator,config)
                SELECT 'alpha',401,'failed completion','','a@example.com',config-'hasRollout'
                FROM plan WHERE project='alpha' AND id=201;
            INSERT INTO issue(project,id,plan_id,name,creator,status,type,payload)
                SELECT 'alpha',401,401,'failed completion','b@example.com','OPEN','DATABASE_CHANGE',payload
                FROM issue WHERE project='alpha' AND id=201;
            INSERT INTO review_run(project,issue_id,status,payload)
                VALUES ('alpha',401,'DONE','{"approvalInputVersion":"6"}');
            INSERT INTO issue_comment(project,issue_id,thread_state,payload)
                VALUES ('alpha',401,'OPEN','{"reviewMetadata":{"fingerprint":"previous"}}');
            INSERT INTO plan_check_run(project,id,plan_id,status,result)
                VALUES ('alpha',401,401,'AVAILABLE','{"approvalInputVersion":"7"}')""")
        deadline=time.monotonic()+30
        while sql(url,"SELECT is_called FROM review_fault")!='t':
            assert time.monotonic()<deadline,snapshot(url,401)
            time.sleep(.1)
        # Wait for the transaction that fired the failing trigger to end.
        sql(url,"SELECT 1 FROM review_run WHERE project='alpha' AND issue_id=401 FOR UPDATE")
        state=snapshot(url,401)
        assert state['check']=='DONE' and state['issue'][0]=='OPEN',state
        assert not any(state[k] for k in ('plan','tasks','comments','attempts')),state
        assert state['review']==['RUNNING',{'approvalInputVersion':'7'},1,True],state
        assert state['threads']==[['OPEN',{'reviewMetadata':{'fingerprint':'previous'}}]],state
        observations.append(state)
    assert observations[0]==observations[1],observations
    return dict(name='completion rollback after committed claim',**observations[0])


def check_commit_guards(url):
    """Hold the Rust writer after target resolution, then invalidate its inputs."""
    changes = [
        ('check replaced', "UPDATE plan_check_run SET updated_at=now() WHERE project='alpha' AND id=301"),
        ('draft', """UPDATE issue SET payload=payload||'{"draft":true}' WHERE project='alpha' AND id=302"""),
        ('canceled', "UPDATE issue SET status='CANCELED' WHERE project='alpha' AND id=303"),
        ('approval withdrawn', "UPDATE issue SET payload='{}' WHERE project='alpha' AND id=304"),
        ('new review', """UPDATE review_run SET attempt=attempt+1,status='RUNNING'
                           WHERE project='alpha' AND issue_id=305"""),
        ('open thread', """INSERT INTO issue_comment(project,issue_id,creator,thread_state,payload)
            VALUES ('alpha',306,'a@example.com','OPEN','{"comment":"hold"}')"""),
        ('review version', """UPDATE review_run SET payload='{"approvalInputVersion":"6"}'
                              WHERE project='alpha' AND issue_id=307"""),
    ]
    with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as writer:
        writer.stdin.write("SELECT pg_backend_pid();\n")
        for i in range(300,308):
            writer.stdin.write(f"SELECT pg_advisory_lock(1005,hashtext('alpha/{i}'));\n")
        writer.stdin.flush()
        pid=int(writer.stdout.readline())
        for _ in range(300,308):
            assert writer.stdout.readline()=='\n'
        sql(url,"""INSERT INTO plan(project,id,name,description,creator,config)
                SELECT 'alpha',n,'race','','a@example.com',config-'hasRollout'
                FROM plan CROSS JOIN generate_series(300,308) n WHERE project='alpha' AND id=201;
            INSERT INTO issue(project,id,plan_id,name,creator,status,type,payload)
                SELECT 'alpha',n,n,'race','b@example.com','OPEN','DATABASE_CHANGE',payload
                FROM issue CROSS JOIN generate_series(300,308) n WHERE project='alpha' AND id=201;
            INSERT INTO review_run(project,issue_id,status,payload)
                SELECT 'alpha',n,'DONE',jsonb_build_object('approvalInputVersion','7'::text)
                FROM generate_series(300,308) n;
            INSERT INTO issue_comment(project,issue_id,creator,thread_state,payload)
                VALUES ('alpha',300,'a@example.com','OPEN','{"comment":"already blocked"}');
            INSERT INTO plan_check_run(project,id,plan_id,status,result)
                SELECT 'alpha',n,n,'AVAILABLE','{"approvalInputVersion":"7"}' FROM generate_series(300,308) n""")
        deadline=time.monotonic()+30
        for i,(label,stmt) in enumerate(changes,301):
            while sql(url,f"""SELECT count(*) FROM pg_locks WHERE locktype='advisory'
                AND classid=1005 AND objid=hashtext('alpha/{i}')::oid AND NOT granted
                AND {pid}=ANY(pg_blocking_pids(pid))""")!='1':
                assert time.monotonic()<deadline,(label,snapshot(url,i))
                time.sleep(.05)
            sql(url,stmt)
            writer.stdin.write(f"SELECT pg_advisory_unlock(1005,hashtext('alpha/{i}'));\n")
            writer.stdin.flush()
            assert writer.stdout.readline().strip()=='t'
        # A prior open thread must not contend for the rollout writer.
        # Keep plan 300 locked through completion of the queue barrier.
        while not snapshot(url,308)['comments']:
            assert time.monotonic()<deadline,snapshot(url,308)
            time.sleep(.1)
        assert sql(url,f"""SELECT count(*) FROM pg_locks WHERE locktype='advisory'
            AND classid=1005 AND objid=hashtext('alpha/300')::oid AND NOT granted
            AND {pid}=ANY(pg_blocking_pids(pid))""")=='0'
        writer.communicate(timeout=5)
        assert writer.returncode==0
    records=[]
    for i,label in enumerate(['already blocked']+[name for name,_ in changes],300):
        state=snapshot(url,i)
        assert state['check']=='DONE' and state['issue'][0]==('CANCELED' if i==303 else 'OPEN'),state
        assert not any(state[k] for k in ('plan','tasks','comments','attempts')),state
        records.append(dict(name=label,**state))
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
    with tempfile.TemporaryDirectory(prefix='bb-rollout-automatic-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='rollout-automatic') as (urls,port,rust):
            records=verify(urls,[port,rust])
            records.append(check_completion_rollback(urls))
            guards=check_commit_guards(urls[1])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/rollout-automatic.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(rust_guards=len(guards),web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/rollout-automatic-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,rust_guards=guards,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
