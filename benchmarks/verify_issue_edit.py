#!/usr/bin/env python3
"""Compare issue metadata edits, ordered activity and audit."""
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
from verify_project_create import snapshot


def verify(urls,ports):
    seed(urls)
    for url in urls:
        sql(url,"""INSERT INTO plan(project,id,creator,name,description,config)
           VALUES ('alpha',1,'a@example.com','test','','{"specs":[{"id":"spec","changeDatabaseConfig":{}}]}');
           INSERT INTO issue(project,id,creator,name,status,type,plan_id)
           SELECT 'alpha',id,'a@example.com','Initial','OPEN','DATABASE_CHANGE',CASE WHEN id=3 THEN 1 END
           FROM generate_series(1,3) id;""")
    records=[]

    def check(label,i=1,*,subject=OWNER,rest=False,mask='title',title='  Updated title ',**fields):
        name=f'projects/alpha/issues/{i}'
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        body=dict(name=name,title=title,**fields)
        req=dict(issue=body)
        if mask is not None:req['updateMask']=mask
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,"""DELETE FROM audit_log; DELETE FROM issue_comment;
            UPDATE issue SET name='Initial',description='before',created_at='2025-01-01T00:00:00Z',
            updated_at='2025-01-01T00:00:00Z',ts_vector=NULL,
            payload=jsonb_build_object('labels',jsonb_build_array('old'),'draft',id=2,'riskLevel','LOW')""")
            path='/v1/'+name+('?updateMask='+mask if mask else '')
            reply=rest_call(port,'PATCH',path,body,headers) if rest else call(port,req,'','/bytebase.v1.IssueService/UpdateIssue',headers)
            audit=snapshot(url)['audit']
            rows=json.loads(sql(url,"""SELECT json_agg(json_build_array(name,description,payload,created_at=updated_at,ts_vector::text) ORDER BY id) FROM issue"""))
            events=json.loads(sql(url,"""SELECT COALESCE(json_agg(json_build_array(project,issue_id,creator,payload,created_at=updated_at) ORDER BY created_at,resource_id),'[]') FROM issue_comment"""))
            if reply['status']==200:
                result=reply['body']
                for entry in audit or []:
                    assert entry['response']==result
                for r in [result]+[e['response'] for e in audit or []]:
                    if r.get('updateTime')!=r.get('createTime'):
                        r['updateTime']='<updated>'
            else:
                assert not events and all(r[3] for r in rows)
            answers.append(dict(reply=reply,audit=audit,rows=rows,events=events))
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,**answers[0]))
        return answers[0]['reply']['status']

    assert check('title')==200
    check('REST',rest=True)
    check('unchanged',title=' Initial ')
    check('description',mask='description',description='new body')
    check('clear description',mask='description')
    check('labels',mask='labels',labels=[' zz ','aa','zz','  '])
    check('same labels',mask='labels',labels=[' old','old'])
    check('clear labels',mask='labels')
    assert check('batch',mask='labels,description,title',labels=['tag'],description='new')==200
    check('duplicate',mask='title,title')
    check('draft title',2)
    check('draft description',2,mask='description')
    check('draft labels',2,mask='labels',labels=['new'])
    check('still draft',2,mask='draft',draft=True)
    check('revert',mask='draft',draft=True)
    check('plan title',3)
    check('invalid mask',mask='title,status')
    check('missing mask',mask=None)
    check('empty mask',mask='')
    check('empty title',title='  ')
    check('long title',title='a'*201)
    check('missing issue',99)
    check('bad id','bad')
    check('project member',subject=USER)
    check('anonymous',subject=None)
    return records


def contention(url,port):
    from concurrent.futures import ThreadPoolExecutor
    from verify_sessions import pg_tool
    from verify_refresh import blocked
    condition=" WHERE project='alpha' AND id=1"
    with ThreadPoolExecutor(1) as pool, subprocess.Popen(
        [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
    ) as writer:
        try:
            writer.stdin.write("""BEGIN; UPDATE issue SET payload=payload||'{"draft":true}'"""+condition+"; SELECT pg_backend_pid();\n")
            writer.stdin.flush()
            pid=int(writer.stdout.readline())
            req=dict(issue=dict(name='projects/alpha/issues/1',title='stale'),updateMask='title')
            future=pool.submit(call,port,req,'','/bytebase.v1.IssueService/UpdateIssue',{'Authorization':'Bearer '+jwt(OWNER)})
            blocked(url,pid)
            writer.stdin.write("COMMIT;\n")
            writer.stdin.flush()
            answer=future.result(timeout=10)
            assert answer['body']['code']=='aborted',answer
            assert sql(url,"SELECT name FROM issue"+condition)=='Initial'
            assert sql(url,'SELECT count(*) FROM issue_comment')=='0'
            return answer['body']
        finally:
            writer.stdin.close()
            writer.wait(timeout=5)
            sql(url,"""UPDATE issue SET payload=payload||'{"draft":false}'"""+condition)

def submissions(urls,ports):
    import time
    from verify_rollout_automatic import TARGET,SHA,SHEET
    from verify_sessions import pg_tool
    from verify_refresh import blocked
    from concurrent.futures import ThreadPoolExecutor
    for url in urls:
        sql(url,f"""INSERT INTO setting(workspace,name,value) VALUES ('ws-a','WORKSPACE_APPROVAL','{{}}');
            UPDATE project SET setting='{{"enforceSqlReview":true,"forceIssueLabels":true}}' WHERE resource_id='alpha';
            INSERT INTO instance(workspace,resource_id,metadata) VALUES ('ws-a','columnar','{{"engine":"CLICKHOUSE"}}');
            INSERT INTO db(instance,project,name) VALUES ('columnar','alpha','app');
            INSERT INTO sheet_blob(sha256,content) VALUES(decode('{SHA}','hex'),'{SHEET}');
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{SHA}','hex'));""")
    records=[]
    for i,label in enumerate(['missing plan','closed','rollout','no targets','no sheet','labels','checks missing',
            'stale','running','failed','canceled','advice','submit','submit labels','submit concurrent edit','submit with environment',
            'missing instance','missing database','submit create','submit failed','submit canceled'],101):
        change=dict(targets=[TARGET],sheetSha256=SHA)
        if label=='no targets':change.pop('targets')
        if label=='no sheet':change.pop('sheetSha256')
        config=dict(approvalInputVersion='7',specs=[dict(id='sql',changeDatabaseConfig=change)])
        if label in ('missing instance','missing database','submit create'):
            create=dict(target='instances/columnar',database='newdb',environment='environments/test')
            if label=='missing instance':create.pop('target')
            if label=='missing database':create.pop('database')
            config['specs']=[dict(id='new',createDatabaseConfig=create)]
        if label=='rollout':config['hasRollout']=True
        result=dict(approvalInputVersion='8' if label=='stale' else '7')
        if label=='advice':
            result['results']=[dict(status='ERROR',type='PLAN_CHECK_TYPE_STATEMENT_ADVISE')]
        status=label.upper() if label in ('running','failed','canceled') else 'DONE'
        optional=label in ('submit failed','submit canceled')
        if optional:status=label.split()[1].upper()
        body=dict(name=f'projects/alpha/issues/{i}',draft=False,labels=[' z ','z','a'])
        mask='draft'
        if label in ('submit labels','labels'):mask='draft,labels'
        if label=='labels':body['labels']=[]
        answers=[]
        for url,port in zip(urls,ports):
            plan='NULL' if label=='missing plan' else i
            sql(url,f"""DELETE FROM audit_log;
                INSERT INTO plan(project,id,name,description,creator,config,deleted)
                VALUES ('alpha',{i},'Test','','a@example.com','{json.dumps(config)}',{str(label=='closed').lower()});
                INSERT INTO issue(project,id,plan_id,name,status,type,creator,payload,created_at,updated_at)
                VALUES ('alpha',{i},{plan},'Test','OPEN','DATABASE_CHANGE','a@example.com',
                  '{{"labels":["old"],"draft":true,"approval":{{}}}}','2025-01-01','2025-01-01')""")
            if optional:
                sql(url,"UPDATE project SET setting=setting-'enforceSqlReview' WHERE resource_id='alpha'")
            if label not in ('checks missing','submit create'):
                sql(url,f"""INSERT INTO plan_check_run(project,id,plan_id,status,result)
                    VALUES ('alpha',{i},{i},'{status}','{json.dumps(result)}')""")
            req=dict(issue=body,updateMask=mask)
            if label=='submit with environment':
                sql(url,"""UPDATE instance SET environment='test' WHERE resource_id='columnar';
                    UPDATE setting SET value='{"environments":[{"id":"test"}]}' WHERE workspace='ws-a' AND name='ENVIRONMENT'""")
            def submit():
                return call(port,req,'','/bytebase.v1.IssueService/UpdateIssue',{'Authorization':'Bearer '+jwt(OWNER)})
            if label=='submit concurrent edit':
                with ThreadPoolExecutor(1) as pool, subprocess.Popen(
                    [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
                ) as writer:
                    try:
                        writer.stdin.write(f"""BEGIN; UPDATE issue SET payload=payload||'{{"labels":["fresh"]}}'
                            WHERE project='alpha' AND id={i}; SELECT pg_backend_pid();\n""")
                        writer.stdin.flush()
                        pid=int(writer.stdout.readline())
                        future=pool.submit(submit)
                        blocked(url,pid)
                        writer.stdin.write("COMMIT;\n")
                        writer.stdin.flush()
                        reply=future.result(timeout=10)
                    finally:
                        writer.stdin.close()
                        writer.wait(timeout=5)
            else:
                reply=submit()
            audit=snapshot(url)['audit']
            def state():
                return json.loads(sql(url,f"""SELECT json_build_array(payload,updated_at=created_at,
                    (SELECT json_agg(json_build_array(creator,payload) ORDER BY created_at)
                    FROM issue_comment WHERE project='alpha' AND issue_id={i}))
                    FROM issue WHERE project='alpha' AND id={i}"""))
            current=state()
            if label.startswith('submit'):
                assert reply['status']==200,(label,reply)
                for entry in audit or []:
                    assert entry['response']==reply['body']
                    entry['response']['updateTime']='<updated>'
                reply['body']['updateTime']='<updated>'
                deadline=time.monotonic()+12
                expected_events=3 if label in ('submit labels','submit with environment') else 2
                approval_only=optional or label=='submit create'
                if approval_only:expected_events=1
                while not current[0]['approval'].get('approvalFindingDone') or len(current[2] or []) < expected_events:
                    assert time.monotonic()<deadline,(label,port,current)
                    time.sleep(.1)
                    current=state()
                offset=int(label=='submit labels')
                assert current[0]['draft'] is False and current[2][offset][1]=={'reviewSubmission':{}},current
                if approval_only:
                    assert len(current[2])==1,current
                else:
                    assert 'reviewRunCompletion' in current[2][offset+1][1],current
                if label=='submit with environment':
                    assert current[2][-1][1]['issueUpdate']['toStatus']=='DONE',current
                assert current[0]['labels']==(['fresh'] if label=='submit concurrent edit' else ['old'] if mask=='draft' else ['a','z'])
                tasks=f"SELECT count(*) FROM task WHERE project='alpha' AND plan_id={i}"
                if label=='submit with environment':
                    while sql(url,tasks)!='1':
                        assert time.monotonic()<deadline,(label,port,state())
                        time.sleep(.1)
                current.append(int(sql(url,tasks)))
                assert current[-1]==int(label=='submit with environment'),current
            else:
                assert reply['status']!=200 and current[0]['draft'] and current[1] and not current[2],(label,reply,current)
            answers.append(dict(reply=reply,audit=audit,state=current))
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,**answers[0]))
    for url in urls:
        sql(url,"""INSERT INTO plan(project,id,name,description,creator,config)
            SELECT project,n,name,description,creator,config FROM plan CROSS JOIN generate_series(301,302) n
            WHERE project='alpha' AND id=113;
            INSERT INTO issue(project,id,plan_id,name,status,type,creator,payload)
            SELECT 'alpha',n,n,'Web','OPEN','DATABASE_CHANGE','a@example.com',
                '{"draft":true,"labels":["current"],"approval":{}}' FROM generate_series(301,302) n;
            INSERT INTO plan_check_run(project,id,plan_id,status,result)
            SELECT 'alpha',n,n,'DONE','{"approvalInputVersion":"7"}' FROM generate_series(301,302) n""")
    return records


def wait_for_rollout_activity(url, issue_id):
    from verify_task_pg import wait_for
    # Go commits DONE before writing the activity. Compare only after both
    # writes are visible in one snapshot. A missing or duplicate event fails.
    wait_for(url, f"""SELECT count(*) FROM issue i JOIN issue_comment c
        ON c.project=i.project AND c.issue_id=i.id
        WHERE i.project='alpha' AND i.id={issue_id} AND i.status='DONE'
        AND c.payload->'issueUpdate'->>'fromStatus'='OPEN'
        AND c.payload->'issueUpdate'->>'toStatus'='DONE'""", '1')


def label_resets(urls,ports):
    from verify_task_pg import wait_for
    from verify_plan_queue import hold_queue
    from verify_rollout_automatic import TARGET,SHA
    for url in urls:
        hold_queue(url)
    records=[]
    for i,label in enumerate(['no check targets','current terminal','stale check','absent check','rollout started','unchanged labels','database creation'],201):
        change=dict(targets=[TARGET],sheetSha256=SHA)
        cfg=dict(approvalInputVersion='8',specs=[dict(id='s',changeDatabaseConfig=change)])
        if i==201:cfg['specs'][0]['changeDatabaseConfig']={}
        if i==205:cfg['hasRollout']=True
        if i==207:cfg['specs']=[dict(id='new',createDatabaseConfig=dict(target='instances/columnar',database='fresh'))]
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,f"""DELETE FROM audit_log;
                INSERT INTO plan(project,id,name,description,creator,config)
                VALUES ('alpha',{i},'Review','','a@example.com','{json.dumps(cfg)}');
                INSERT INTO issue(project,id,plan_id,name,status,type,creator,payload,created_at,updated_at)
                VALUES ('alpha',{i},{i},'Review','OPEN','DATABASE_CHANGE','a@example.com',
                    '{{"labels":["old"],"approval":{{"approvalInputVersion":"8","approvalFindingDone":true,
                    "approvers":[{{"principal":"users/a@example.com","status":"APPROVED"}}]}}}}','2025-01-01','2025-01-01')""")
            if i in (202,203):
                sql(url,f"""INSERT INTO plan_check_run(project,id,plan_id,status,result)
                    VALUES ('alpha',{i},{i},'FAILED','{{"approvalInputVersion":"{8 if i==202 else 7}"}}')""")
            req=dict(issue=dict(name=f'projects/alpha/issues/{i}',labels=[' old '] if i==206 else ['b','a','a']),updateMask='labels')
            reply=call(port,req,'','/bytebase.v1.IssueService/UpdateIssue',{'Authorization':'Bearer '+jwt(OWNER)})
            assert reply['status']==200,(label,reply)
            audit=snapshot(url)['audit']
            for entry in audit or []:
                assert entry['response']==reply['body']
                entry['response']['updateTime']='<updated>'
            reply['body']['updateTime']='<updated>'
            if i in (201,202):
                wait_for(url,f"SELECT payload#>>'{{approval,approvalFindingDone}}' FROM issue WHERE id={i}",'true')
            if i in (203,204):
                wait_for_rollout_activity(url, i)
            data=json.loads(sql(url,f"""SELECT json_build_array(i.payload,c.status,c.result,
                (SELECT json_agg(payload ORDER BY created_at) FROM issue_comment WHERE issue_id={i}),
                (SELECT count(*) FROM task WHERE plan_id={i})) FROM issue i
                LEFT JOIN plan_check_run c ON c.project=i.project AND c.plan_id=i.plan_id
                WHERE i.project='alpha' AND i.id={i}"""))
            assert ('approvers' in data[0]['approval'])==(i>=205) and data[4]==int(i in (203,204)),data
            if i==203:assert data[2]['approvalInputVersion']=='7' and data[1]=='FAILED',data
            if i==204:assert data[2] is None,data
            answers.append(dict(reply=reply,audit=audit,state=data))
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,**answers[0]))
    return records


def missing_setting(urls,ports):
    answers=[]
    for url,port in zip(urls,ports):
        sql(url,"DELETE FROM audit_log")
        query="SELECT json_build_array(payload,updated_at) FROM issue WHERE project='alpha' AND id=3"
        before=sql(url,query)
        reply=call(port,dict(name="projects/alpha/issues/3"),'','/bytebase.v1.IssueService/RetryIssueApproval',
            {'Authorization':'Bearer '+jwt(OWNER)})
        assert reply['body'].get('code')=='failed_precondition' and 'WORKSPACE_APPROVAL' in reply['body']['message'],reply
        assert before==sql(url,query)
        answers.append(dict(reply=reply,audit=snapshot(url)['audit']))
    assert answers[0]==answers[1],answers
    return dict(name='retry missing workspace setting',**answers[0])


def approval_retries(urls,ports):
    from verify_rollout_automatic import TARGET,SHA
    records=[]
    for i,(label,status) in enumerate([
            ('unauthenticated',401),('other',403),('owner override',403),('draft',400),
            ('missing',404),('outside',404),('current',200),('stale',200),('checking',200),
            ('failed check',200),('REST',200),('creator',200),('web JSON',200),('web binary',200),('no plan',400),('label race',200),('generation race',200)],401):
        project='outside' if label=='outside' else 'alpha'
        creator=USER if label in ('creator','owner override') else OWNER
        subject=USER if label in ('other','creator') else OWNER
        headers={} if status==401 else {'Authorization':'Bearer '+jwt(subject)}
        name=f'projects/{project}/issues/{i}'
        cfg=dict(approvalInputVersion='8',specs=[dict(id='s',changeDatabaseConfig=dict(targets=[TARGET],sheetSha256=SHA))])
        payload=dict(labels=['old'])
        if label=='draft':payload['draft']=True
        if label in ('current','stale'):
            payload['approval']=dict(approvalFindingDone=True,approvalInputVersion='8' if label=='current' else '7')
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,"DELETE FROM audit_log")
            if label!='missing':
                sql(url,f"""INSERT INTO plan(project,id,name,description,creator,config)
                    VALUES ('{project}',{i},'Retry','','{creator}','{json.dumps(cfg)}');
                    INSERT INTO issue(project,id,plan_id,name,status,type,creator,payload,created_at,updated_at)
                    VALUES ('{project}',{i},{i},'Retry','OPEN','DATABASE_CHANGE','{creator}',
                        '{json.dumps(payload)}','2025-01-01','2025-01-01')""")
            if label=='no plan':
                sql(url,f"UPDATE issue SET plan_id=NULL WHERE id={i}")
            if label in ('failed check','generation race') or label.startswith('web'):
                sql(url,f"""INSERT INTO plan_check_run(project,id,plan_id,status,result)
                    VALUES ('alpha',{i},{i},'FAILED','{{"approvalInputVersion":"8"}}')""")
            if label.startswith('web'):continue
            def retry():
                if label=='REST':
                    return rest_call(port,'POST','/v1/'+name+':retryApproval',{},headers)
                return call(port,dict(name=name),'','/bytebase.v1.IssueService/RetryIssueApproval',headers)
            if label.endswith('race'):
                from concurrent.futures import ThreadPoolExecutor
                from verify_sessions import pg_tool
                from verify_refresh import blocked
                with ThreadPoolExecutor(1) as pool, subprocess.Popen(
                    [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
                ) as writer:
                    try:
                        condition=f" WHERE project='alpha' AND id={i}"
                        change="""UPDATE issue SET payload='{"labels":["new"]}'""" if label=='label race' else "UPDATE plan_check_run SET status='CANCELED'"
                        writer.stdin.write("BEGIN; "+change+condition+"; SELECT pg_backend_pid();\n")
                        writer.stdin.flush()
                        pid=int(writer.stdout.readline())
                        future=pool.submit(retry)
                        blocked(url,pid)
                        writer.stdin.write("COMMIT;\n")
                        writer.stdin.flush()
                        reply=future.result(timeout=10)
                    finally:
                        writer.stdin.close()
                        writer.wait(timeout=5)
            else:
                reply=retry()
            assert reply['status']==status,(label,reply)
            audit=snapshot(url)['audit']
            rollout=status==200 and label not in ('current','failed check') and not label.endswith('race')
            if status==200:
                assert reply['body']['approvalStatus']==('CHECKING' if label.endswith('race') else 'SKIPPED'),reply
                for entry in audit or []:
                    assert entry['response']==reply['body']
                if label!='current':
                    for obj in [reply['body']]+[entry['response'] for entry in audit or []]:
                        obj['updateTime']='<updated>'
            if rollout:
                wait_for_rollout_activity(url, i)
            state=json.loads(sql(url,f"""SELECT json_build_array(
                (SELECT json_build_array(payload,updated_at=created_at,status) FROM issue WHERE id={i}),
                (SELECT count(*) FROM task WHERE plan_id={i}),
                (SELECT json_agg(payload ORDER BY created_at) FROM issue_comment WHERE issue_id={i}),
                (SELECT count(*) FROM review_run WHERE issue_id={i}))"""))
            assert state[1]==int(rollout) and state[3]==int(rollout),(label,state)
            if label.endswith('race'):
                assert state[0][0]==dict(labels=['new' if label=='label race' else 'old']),state
            if state[0] and (status!=200 or label=='current'):
                assert state[0][1] and state[0][0]==payload,state
            answers.append(dict(reply=reply,audit=audit,state=state))
        if answers:
            assert answers[0]==answers[1],(label,answers)
            records.append(dict(name='retry '+label,**answers[0]))
    return records


def replace_grant_finding(url,port,name,headers):
    from concurrent.futures import ThreadPoolExecutor
    from verify_sessions import pg_tool
    from verify_refresh import blocked
    with ThreadPoolExecutor(1) as pool, subprocess.Popen(
            [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as writer:
        try:
            writer.stdin.write("""BEGIN;
                UPDATE issue SET payload=payload ||
                  '{"approval":{"approvalFindingDone":true,"approvalTemplate":{"flow":{"roles":["roles/projectOwner"]}}}}'
                WHERE project='alpha' AND id=507;
                SELECT pg_backend_pid();\n""")
            writer.stdin.flush()
            pid=int(writer.stdout.readline())
            future=pool.submit(call,port,dict(name=name),'','/bytebase.v1.IssueService/RetryIssueApproval',headers)
            blocked(url,pid)
            writer.stdin.write("COMMIT;\n")
            writer.stdin.flush()
            return future.result(timeout=10)
        finally:
            writer.stdin.close()
            writer.wait(timeout=5)


def grant_retries(urls,ports):
    # The free workspace has no approval workflow feature. The setting
    # still has to exist before the evaluator can skip template matching.
    for url in urls:
        sql(url,"""INSERT INTO issue(project,id,name,status,type,creator,payload,created_at,updated_at)
            SELECT 'alpha',n,'Retry grant','OPEN','ACCESS_GRANT','a@example.com',
                jsonb_build_object('accessGrantId','retry-'||n),'2025-01-01','2025-01-01'
            FROM generate_series(501,510) n;
            INSERT INTO access_grant(project,id,creator,payload)
            SELECT 'alpha','retry-'||id,creator,
                jsonb_build_object('issueId',id::text,'requestedDuration','600s')
            FROM issue WHERE project='alpha' AND id BETWEEN 501 AND 510 AND id NOT IN (503,504);
            UPDATE issue SET type='ROLE_GRANT',
                payload='{"roleGrant":{"user":"users/b@example.com","role":"roles/projectViewer","condition":{"expression":"true"}}}'
                WHERE project='alpha' AND id=503;
            CREATE FUNCTION block_retry() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'synthetic failure'; END $$;
            CREATE TRIGGER block_activation BEFORE UPDATE ON access_grant
                FOR EACH ROW WHEN (NEW.id='retry-505') EXECUTE FUNCTION block_retry();
            CREATE TRIGGER block_close BEFORE UPDATE ON issue
                FOR EACH ROW WHEN (NEW.id=506 AND NEW.status='DONE') EXECUTE FUNCTION block_retry()""")
    records=[]
    for label,i,code,issue_status,grant_status in [
            ('other creator',501,403,'OPEN','PENDING'),
            ('REST activation',502,200,'DONE','ACTIVE'),
            ('already applied',502,200,'DONE','ACTIVE'),
            ('bind project role',503,200,'DONE',None),
            ('absent grant',504,200,'OPEN',None),
            ('activation failure',505,200,'OPEN','PENDING'),
            ('close failure',506,200,'OPEN','ACTIVE'),
            ('completed finding',506,200,'OPEN','ACTIVE'),
            ('replacement finding',507,200,'OPEN','PENDING')]:
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            name=f'projects/alpha/issues/{i}'
            headers={'Authorization':'Bearer '+jwt(USER if code==403 else OWNER)}
            def state():
                return json.loads(sql(url,f"""SELECT json_build_array(
                    (SELECT json_build_array(status,payload,created_at=updated_at)
                     FROM issue WHERE project='alpha' AND id={i}),
                    (SELECT status FROM access_grant WHERE id='retry-{i}'),
                    (SELECT json_agg(json_build_array(creator,payload) ORDER BY created_at)
                     FROM issue_comment WHERE project='alpha' AND issue_id={i}),
                    (SELECT count(*) FROM review_run WHERE project='alpha' AND issue_id={i}),
                    (SELECT expire_time IS NOT NULL FROM access_grant WHERE id='retry-{i}'))"""))
            before=state()
            if i==507:
                reply=replace_grant_finding(url,port,name,headers)
            elif label.startswith('REST'):
                reply=rest_call(port,'POST','/v1/'+name+':retryApproval',{},headers)
            else:
                reply=call(port,dict(name=name),'','/bytebase.v1.IssueService/RetryIssueApproval',headers)
            assert reply['status']==code,(label,reply)
            after=state()
            assert after[0][0]==issue_status and after[1]==grant_status and after[3]==0,(label,after)
            assert len(after[2] or [])==int(issue_status=='DONE'),(label,after)
            if grant_status:
                assert after[4]==(grant_status=='ACTIVE'),after
            if code==403 or label in ('already applied','completed finding'):
                assert before==after,(label,before,after)
            snap=snapshot(url)
            if code==200:
                assert reply['body']['approvalStatus']==('PENDING' if i==507 else 'SKIPPED'),reply
                for entry in snap['audit'] or []:
                    assert entry['response']==reply['body']
                for obj in [reply['body']]+[a['response'] for a in snap['audit'] or []]:
                    obj['updateTime']='<updated>'
            policies=json.loads(sql(url,"""SELECT json_agg(json_build_array(resource,type,payload,enforce,inherit_from_parent)
                ORDER BY resource,type) FROM policy WHERE workspace='ws-a' AND resource_type='PROJECT'"""))
            answers.append(dict(reply=reply,state=after,audit=snap['audit'],policies=policies))
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name='retry grant '+label,**answers[0]))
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
    with tempfile.TemporaryDirectory(prefix='bb-issue-edit-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='issue-edit') as (urls,port,rust):
            records=verify(urls,[port,rust])
            races=[contention(url,p) for url,p in zip(urls,[port,rust])]
            assert races[0]==races[1],races
            records.append(missing_setting(urls,[port,rust]))
            records.extend(submissions(urls,[port,rust]))
            records.extend(label_resets(urls,[port,rust]))
            records.extend(approval_retries(urls,[port,rust]))
            records.extend(grant_retries(urls,[port,rust]))
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/issue-edit.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(contention=races,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/issue-edit-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
