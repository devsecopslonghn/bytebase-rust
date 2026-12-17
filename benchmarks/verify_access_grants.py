#!/usr/bin/env python3
"""Compare access grant reads, issue status filters and caller scope."""
import argparse
from datetime import datetime, timezone
import uuid
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_workspace_rotate import licensed_pair
from verify_roles import rest_call
from verify_org_read import OWNER,USER


def seed(urls):
    from verify_org_read import seed as base
    base(urls)
    for url in urls:
        sql(url,"""INSERT INTO issue(id,creator,project,name,type,status,payload) VALUES
        (9,'a@example.com','alpha','closed','ACCESS_GRANT','CANCELED','{}'),
        (10,'a@example.com','alpha','rejected','ACCESS_GRANT','CANCELED','{"approval":{"approvalFindingDone":true,"approvalTemplate":{},"approvers":[{"status":"REJECTED"}]}}');
        INSERT INTO access_grant(id,project,creator,status,expire_time,payload) VALUES
        ('a','alpha','a@example.com','PENDING',NULL,'{"requestedDuration":"1800s","query":"SELECT  1","targets":["instances/db/databases/test"],"schema":"public","container":"demo","unmask":true,"export":true,"reason":"review"}'),
        ('b','alpha','b@example.com','ACTIVE','2099-01-01 00:00:00+00',jsonb_build_object('query','SELECT 100%', 'queryHash',repeat('ab',32),'requestedDuration','100s')),
        ('c','alpha','a@example.com','ACTIVE','2020-01-01 00:00:00+00','{}'),
        ('d','alpha','a@example.com','REVOKED',NULL,'{}'),
        ('e','alpha','a@example.com','PENDING',NULL,'{"issueId":"9"}'),
        ('f','alpha','b@example.com','PENDING',NULL,'{"issueId":"10"}'),
        ('other','outside','a@example.com','PENDING',NULL,'{}');
        UPDATE access_grant SET created_at='2024-01-01 00:00:00+00',updated_at='2024-01-02 00:00:00+00'""")

def state(url):
    return sql(url,'SELECT json_agg(g ORDER BY id) FROM access_grant g')

def verify(urls,ports):
    seed(urls)
    records=[]
    def check(label,status=200,*,key=None,parent='projects/alpha',mine=False,subject=OWNER,rest=False,**opts):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        method='GetAccessGrant' if key else 'SearchMyAccessGrants' if mine else 'ListAccessGrants'
        name=parent+'/accessGrants'+('/'+key if key else ':searchMy' if mine else '')
        req=dict(name=name) if key else dict(parent=parent,**opts)
        answers=[]
        for url,port in zip(urls,ports):
            before=state(url)
            if rest:
                from urllib.parse import urlencode
                reply=rest_call(port,'POST' if mine else 'GET','/v1/'+name+('' if mine else '?'+urlencode(opts)),opts if mine else None,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.AccessGrantService/'+method,headers)
            assert state(url)==before,label
            answers.append(reply)
        a,b=answers
        assert a==b and a['status']==status,(label,a,b)
        records.append(dict(name=label,status=status,body=a['body']))
        return a['body']
    check('anonymous',401,subject='')
    check('anonymous search',401,subject='',mine=True)
    check('list')
    check('pending',key='a',rest=True)
    check('active',key='b')
    check('not found',404,key='missing')
    check('foreign project',404,key='other',parent='projects/outside')
    check('foreign search',404,mine=True,parent='projects/outside')
    check('missing project search',404,mine=True,parent='projects/missing')
    check('no role list',403,subject=USER,parent='projects/archived')
    check('no role search',subject=USER,mine=True,parent='projects/archived')
    check('member',subject=USER)
    check('member search',mine=True,subject=USER,rest=True,orderBy='expire_time desc')
    check('my grants',mine=True)
    check('other creator',mine=True,filter='creator == "users/b@example.com"')
    token=check('first',pageSize=2)['nextPageToken']
    check('second',rest=True,pageSize=2,pageToken=token)
    check('invalid token',400,pageToken='???')
    check('order',orderBy='creator desc, create_time asc',rest=True)
    check('invalid order',400,orderBy='test')
    for s in ('ACTIVE','EXPIRED','REVOKED','PENDING','CANCELED','REJECTED'):
        check(s,filter=f'status == "{s}"')
    for f in ['status in ["ACTIVE","EXPIRED"]','query.contains("select 1")','query.contains("%")',
              'query == " SELECT  1 "','query == "SELECT 1"','query_hash == "'+'ab'*32+'"',
              'target == "instances/db/databases/test"','issue == "projects/alpha/issues/9"',
              'schema == "public" && container == "demo"','unmask == true || export == true',
              'name == "projects/alpha/accessGrants/f"','creator == "users/a@example.com"',
              'expire_time > "2022-01-01T00:00:00Z"','create_time <= "2025-01-01T00:00:00Z"']:
        check(f,filter=f)
    for f in ['status == "INVALID"','creator == "bad"','query_hash == "123"','name == "bad"',
              'issue == "bad"','unsupported == "x"','status != "PENDING"','status in []',
              'schema.contains("public")','unmask == "true"']:
        check(f,400,filter=f)
    return records

def actions(urls,ports,plan='FREE',license=None):
    if license:
        seed(urls)
    for url in urls:
        if license:
            sql(url,f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
        sql(url,"""CREATE FUNCTION fixture_grant_time() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN NEW.updated_at='2024-02-01 00:00:00+00'; RETURN NEW; END $$;
            CREATE TRIGGER fixture BEFORE UPDATE ON access_grant FOR EACH ROW EXECUTE FUNCTION fixture_grant_time()""")
    records=[]
    def change(label,key,activate,status=200,*,rest=False,subject=OWNER):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        name='projects/alpha/accessGrants/'+key
        op='ActivateAccessGrant' if activate else 'RevokeAccessGrant'
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                reply=rest_call(port,'POST','/v1/'+name+(':activate' if activate else ':revoke'),{},headers)
            else:
                reply=call(port,dict(name=name),'','/bytebase.v1.AccessGrantService/'+op,headers)
            after=state(url)
            if status!=200: assert after==before,label
            answers.append((reply,snapshot(url)['audit'],after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert one==two,(label,one,two)
        records.append(dict(plan=plan,name=label,status=status,body=a['body'],audit=left))
    change('anonymous','a',True,401,subject='')
    if plan!='ENTERPRISE':
        change('activate gate','a',True,403)
        change('revoke gate','b',False,403)
    else:
        change('pending revoke','a',False,400)
        change('activate ttl','a',True)
        change('already active','a',True)
        change('revoke','a',False,rest=True)
        change('already revoked','a',False,400)
        change('reactivate','a',True,rest=True)
        change('expired revoke','c',False)
        change('missing revoke','missing',False,404)
        change('missing activate','missing',True,500)
        change('cross scope','other',False,404)
    return records

CREATE='/bytebase.v1.AccessGrantService/CreateAccessGrant'
TARGET='instances/primary/databases/demo'
SCOPED='projects/alpha/instances/scoped/databases/demo'


def seed_requests(urls,license):
    from verify_database_catalog import seed as catalog
    catalog(urls)
    for url in urls:
        sql(url,f"""UPDATE setting SET value=jsonb_build_object('license','{license}')
            WHERE workspace='ws-a' AND name='SYSTEM';
            UPDATE setting SET value='{{"maximumRequestExpiration":"3600s"}}'
            WHERE workspace='ws-a' AND name='WORKSPACE_PROFILE';
            INSERT INTO setting(workspace,name,value) VALUES ('ws-a','WORKSPACE_APPROVAL',
              '{{"rules":[{{"source":"REQUEST_ACCESS","condition":{{"expression":"request.data_export"}},
                "template":{{"flow":{{"roles":["roles/workspaceAdmin"]}}}}}}]}}')
              ON CONFLICT (workspace,name) DO UPDATE SET value=excluded.value;
            UPDATE project SET setting='{{"allowJustInTimeAccess":true}}' WHERE resource_id='alpha';
            INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','disabled','Disabled');
            INSERT INTO instance(workspace,project,resource_id,metadata) VALUES
              ('ws-a',NULL,'primary','{{"engine":"POSTGRES"}}'),
              ('ws-a','alpha','scoped','{{"engine":"POSTGRES"}}');
            INSERT INTO db(instance,name,project) VALUES
              ('primary','demo','alpha'),('scoped','demo','alpha'),('primary','no','disabled');
            INSERT INTO db_schema(instance,db_name,metadata)
              SELECT id,'demo','{{"schemas":[{{"name":"public"}}]}}' FROM unnest(ARRAY['primary','scoped']) id;""")


def requests():
    base=dict(targets=[TARGET],query=' SELECT 42; ',reason='Investigate report',ttl='600s')
    yield 'anonymous',401,dict(subject=None)
    yield 'member wrong project',404,dict(subject=USER,parent='projects/disabled',grant=base)
    yield 'foreign project',404,dict(parent='projects/outside',grant=base)
    yield 'missing grant',400,dict()
    for field in ['targets','query','reason','ttl']:
        yield 'missing '+field,400,dict(grant={k:v for k,v in base.items() if k!=field})
    for label,name,status in [('absent','instances/primary/databases/unknown',404),
            ('other project','instances/primary/databases/no',404),
            ('other workspace','instances/foreign/databases/other',404),
            ('nested','projects/alpha/instances/primary/databases/demo',400),
            ('unscoped','instances/scoped/databases/demo',400),
            ('bad','bad',400)]:
        yield label,status,dict(grant=dict(base,targets=[TARGET,name]))
    yield 'JIT disabled',400,dict(parent='projects/disabled',grant=dict(base,targets=['instances/primary/databases/no']))
    yield 'ttl cap',400,dict(grant=dict(base,ttl='3601s'))
    absolute=dict(base,expireTime='2099-01-01T00:00:00Z')
    absolute.pop('ttl')
    yield 'time cap',400,dict(grant=absolute)
    yield 'pending export',200,dict(grant=dict(base,export=True,targets=[TARGET,SCOPED],
             creator='users/b@example.com',status='ACTIVE',issue='projects/alpha/issues/7',schema='public'))
    yield 'auto approved',200,dict(grant=dict(base,unmask=True))
    yield 'REST',200,dict(grant=dict(base,targets=[SCOPED],export=True),rest=True)
    yield 'expired request',200,dict(grant=dict(absolute,expireTime='2020-01-01T00:00:00Z'))


def create(url,port,*,parent='projects/alpha',grant=None,subject=OWNER,rest=False):
    headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
    sql(url,'DELETE FROM audit_log')
    req=dict(parent=parent)
    if grant is not None:
        req['accessGrant']=grant
    if rest:
        reply=rest_call(port,'POST','/v1/'+parent+'/accessGrants',grant,headers)
    else:
        reply=call(port,req,'',CREATE,headers)
    audit=snapshot(url)['audit'] or []
    body=reply['body']
    if reply['status']==200:
        assert len(audit)==1 and audit[0]['response']==body
        assert body['creator']=='users/'+subject
        key=body['name'].split('/')[-1]
        assert str(uuid.UUID(key,version=4))==key
        assert parse_time(body['createTime'])<=parse_time(body['updateTime'])
        for field in ('createTime','updateTime'):
            body.pop(field)
        if 'ttl' in grant and body['status']=='ACTIVE':
            remaining=parse_time(body['expireTime'])-datetime.now(timezone.utc)
            assert abs(remaining.total_seconds()-int(grant['ttl'][:-1]))<10,remaining
            body['expireTime']='computed'
        audit[0]['response']=body
    state=json.loads(sql(url,"""SELECT json_build_object(
       'grants',(SELECT json_agg(json_build_array(id,creator,project,status,payload,expire_time IS NOT NULL)
                     ORDER BY created_at) FROM access_grant),
       'issues',(SELECT json_agg(json_build_array(id,creator,name,status,type,description,payload,ts_vector::text)
                     ORDER BY id) FROM issue WHERE type='ACCESS_GRANT'),
       'comments',(SELECT json_agg(json_build_array(issue_id,creator,payload) ORDER BY created_at)
                     FROM issue_comment WHERE project='alpha'))"""))
    record=dict(reply=reply,audit=audit,state=state)
    text=json.dumps(record,ensure_ascii=False)
    for index,row in enumerate(state['grants'] or []):
        text=text.replace(row[0],f'GRANT-{index+1}')
    return json.loads(text)


def parse_time(value):
    return datetime.fromisoformat(value.replace('Z','+00:00'))


def approval(url,port):
    result=create(url,port,subject=USER,grant=dict(targets=[TARGET],query='SELECT 4',
                  reason='Approval check',ttl='300s',export=True))
    assert result['reply']['status']==200,result
    grant=result['reply']['body']
    assert grant['status']=='PENDING' and grant['ttl']=='300s'
    req=dict(name=grant['issue'],comment='Allow report')
    before=datetime.now(timezone.utc)
    records=[]
    for user,status in [(USER,403),(OWNER,200)]:
        sql(url,'DELETE FROM audit_log')
        reply=call(port,req,'','/bytebase.v1.IssueService/ApproveIssue',{'Authorization':'Bearer '+jwt(user)})
        assert reply['status']==status,reply
        audit=snapshot(url)['audit']
        row=json.loads(sql(url,"""SELECT json_build_array(i.status,g.status,g.expire_time,g.id)
            FROM issue i JOIN access_grant g ON i.project=g.project AND i.payload->>'accessGrantId'=g.id
            WHERE i.description='Approval check'"""))
        if status==403:
            assert row[:3]==['OPEN','PENDING',None],row
        else:
            assert row[:2]==['DONE','ACTIVE'] and 298<(parse_time(row[2])-before).total_seconds()<310,row
            assert audit[0]['response']==reply['body']
            for field in ('createTime','updateTime'):
                assert reply['body'].pop(field)
            audit[0]['response']=reply['body']
        records.append(dict(reply=reply,audit=audit,state=row[:2]))
    return json.loads(json.dumps(dict(name='self denial and human approval',votes=records)).replace(row[3],'GRANT'))


def guards(url,port):
    count=0
    for query,condition in [('UPDATE t SET a=1','true'),('SELECT 1','resource.table_name == "secret"'),
                            ('SELECT 1','resource.unknown == "alpha"')]:
        workflow=dict(rules=[dict(source='REQUEST_ACCESS',condition=dict(expression=condition),
                                template=dict(flow=dict(roles=['roles/workspaceAdmin'])))])
        sql(url,"UPDATE setting SET value='"+json.dumps(workflow)+"' WHERE workspace='ws-a' AND name='WORKSPACE_APPROVAL'")
        before=sql(url,'SELECT (SELECT count(*) FROM access_grant),count(*) FROM issue')
        result=create(url,port,grant=dict(targets=[TARGET],query=query,reason='Guard',ttl='60s'))
        assert result['reply']['body']['code']=='unimplemented',result
        assert sql(url,'SELECT (SELECT count(*) FROM access_grant),count(*) FROM issue')==before
        count+=1
    sql(url,"""INSERT INTO access_grant(project,id,creator,payload)
               VALUES ('alpha','guard-retry','a@example.com','{"issueId":"703","requestedDuration":"60s"}');
               INSERT INTO issue(project,id,creator,name,type,status,payload)
               VALUES ('alpha',703,'a@example.com','Guard retry','ACCESS_GRANT','OPEN',
                       '{"accessGrantId":"guard-retry"}')""")
    result=call(port,dict(name='projects/alpha/issues/703'),'',
                '/bytebase.v1.IssueService/RetryIssueApproval',{'Authorization':'Bearer '+jwt(OWNER)})
    assert result['body']['code']=='failed_precondition',result
    assert sql(url,"""SELECT count(*) FROM issue i JOIN access_grant g ON g.id=i.payload->>'accessGrantId'
        WHERE i.project='alpha' AND i.id=703 AND i.status='OPEN' AND NOT (i.payload ? 'approval')
          AND g.status='PENDING'""")=='1'
    return count+1


def locked_requests(url,submit,while_blocked):
    from concurrent.futures import ThreadPoolExecutor
    from verify_sessions import pg_tool
    import time

    sql(url,'DELETE FROM audit_log')
    with ThreadPoolExecutor(2) as pool, subprocess.Popen(
        [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
    ) as writer:
        try:
            writer.stdin.write("BEGIN; SELECT pg_backend_pid() FROM project WHERE resource_id='alpha' FOR NO KEY UPDATE;\n")
            writer.stdin.flush()
            pid=int(writer.stdout.readline())
            futures=[pool.submit(submit,i) for i in (1,2)]
            deadline=time.monotonic()+8
            while time.monotonic()<deadline:
                n=sql(url,f"""WITH RECURSIVE waiters AS (SELECT {pid} AS blocker UNION
                    SELECT a.pid FROM pg_stat_activity a JOIN waiters w ON w.blocker=ANY(pg_blocking_pids(a.pid)))
                    SELECT count(*)-1 FROM waiters""")
                if n=='2':
                    break
                time.sleep(.02)
            assert n=='2',n
            while_blocked()
            writer.stdin.write("COMMIT;\n")
            writer.stdin.flush()
            replies=[f.result(timeout=10) for f in futures]
        finally:
            writer.stdin.close()
            writer.wait(timeout=5)
    return replies


def contention(url,port):
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    def submit(i):
        grant=dict(targets=[TARGET],query='SELECT 1',reason=f'Concurrent {i}',ttl='60s',export=True)
        return call(port,dict(parent='projects/alpha',accessGrant=grant),'',CREATE,headers)

    def while_blocked():
        assert sql(url,"""SELECT count(*) FROM access_grant WHERE payload->>'reason' LIKE 'Concurrent %'
                AND status='PENDING' AND NOT (payload ? 'issueId')""")=='2'
    replies=locked_requests(url,submit,while_blocked)
    assert all(r['status']==200 and r['body']['status']=='PENDING' for r in replies),replies
    names={r['body']['name'] for r in replies}
    issues=sorted(r['body']['issue'] for r in replies)
    assert len(names)==2 and len(set(issues))==2
    rows=json.loads(sql(url,"""SELECT json_agg('projects/alpha/issues/'||i.id ORDER BY i.id)
        FROM access_grant g JOIN issue i ON i.project=g.project AND i.id::text=g.payload->>'issueId'
        AND i.payload->>'accessGrantId'=g.id AND i.description=g.payload->>'reason'
        WHERE g.status='PENDING' AND i.status='OPEN' AND i.description LIKE 'Concurrent %'"""))
    assert rows==issues
    audit=snapshot(url)['audit']
    assert len(audit)==2 and {a['response']['name'] for a in audit}==names
    return dict(name='project lock and concurrent grants',issues=issues,audits=len(audit))


def rollback(url,port):
    sql(url,"""CREATE FUNCTION reject_issue() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'fixture issue failure'; END $$;
        CREATE TRIGGER reject_issue BEFORE INSERT ON issue FOR EACH ROW EXECUTE FUNCTION reject_issue()""")
    try:
        result=create(url,port,grant=dict(targets=[TARGET],query='SELECT 2',reason='Rollback',ttl='60s'))
    finally:
        sql(url,'DROP TRIGGER reject_issue ON issue; DROP FUNCTION reject_issue()')
    assert result['reply']['status']==500,result
    orphan,=[g for g in result['state']['grants'] if g[4]['reason']=='Rollback']
    assert orphan[3]=='PENDING' and 'issueId' not in orphan[4]
    assert not any(i[5]=='Rollback' for i in result['state']['issues'])
    return dict(name='issue rollback leaves only pending grant',reply=result['reply'],audit=result['audit'],grant=orphan)


def creations(urls,ports):
    records=[]
    for label,status,opts in requests():
        pair=[create(url,port,**opts) for url,port in zip(urls,ports)]
        assert pair[0]==pair[1] and pair[0]['reply']['status']==status,(label,pair)
        if status!=200:
            assert not pair[0]['state']['grants'] and not pair[0]['state']['issues']
        records.append(dict(name=label,**pair[0]))
    for check in (rollback,contention,approval):
        pair=[check(url,port) for url,port in zip(urls,ports)]
        assert pair[0]==pair[1],pair
        records.append(pair[0])
    return records


def retry_access(urls,ports):
    records=[]
    for i,export in [(701,True),(702,False)]:
        answers=[]
        for url,port in zip(urls,ports):
            payload=dict(issueId=str(i),requestedDuration='600s',export=export,
                         targets=[TARGET],query='SELECT 42')
            sql(url,f"""DELETE FROM audit_log;
                INSERT INTO access_grant(project,id,creator,payload)
                VALUES ('alpha','retry-{i}','a@example.com','{json.dumps(payload)}');
                INSERT INTO issue(project,id,creator,name,type,status,payload,created_at,updated_at)
                VALUES ('alpha',{i},'a@example.com','Retry export','ACCESS_GRANT','OPEN',
                        '{{"accessGrantId":"retry-{i}"}}','2025-01-01','2025-01-01')""")
            reply=call(port,dict(name=f'projects/alpha/issues/{i}'),'',
                       '/bytebase.v1.IssueService/RetryIssueApproval',{'Authorization':'Bearer '+jwt(OWNER)})
            assert reply['status']==200 and reply['body']['approvalStatus']==('PENDING' if export else 'SKIPPED'),reply
            audit=snapshot(url)['audit']
            for entry in audit or []:
                assert entry['response']==reply['body']
                entry['response']['updateTime']='<updated>'
            reply['body']['updateTime']='<updated>'
            state=json.loads(sql(url,f"""SELECT json_build_array(i.status,g.status,i.payload,
                (SELECT json_agg(payload ORDER BY created_at) FROM issue_comment WHERE project='alpha' AND issue_id={i}))
                FROM issue i JOIN access_grant g ON i.project=g.project AND i.payload->>'accessGrantId'=g.id
                WHERE i.project='alpha' AND i.id={i}"""))
            assert state[:2]==(['OPEN','PENDING'] if export else ['DONE','ACTIVE']),state
            answers.append(dict(reply=reply,audit=audit,state=state))
        assert answers[0]==answers[1],answers
        records.append(dict(name='retry export' if export else 'retry query',**answers[0]))
    return records


def grant_rules(urls,ports):
    def rule(source,expr,role):
        return dict(source=source,condition=dict(expression=expr),template=dict(flow=dict(roles=[role])))

    admin,owner,viewer='roles/workspaceAdmin','roles/projectOwner','roles/projectViewer'
    workflow=dict(rules=[
        rule('SOURCE_UNSPECIFIED','resource.project_id == "alpha"',viewer),
        rule('REQUEST_ACCESS','',viewer),
        rule('REQUEST_ACCESS','resource.project_id == "alpha" && request.unmask && '
             'resource.db_engine == "POSTGRES" && resource.database_name == "demo" && '
             'resource.instance_id == "scoped" && resource.environment_id == "prod"',admin),
        rule('REQUEST_ACCESS','!request.data_export && resource.environment_id == "test"',owner),
        rule('REQUEST_ROLE','request.role == "roles/projectViewer" && '
             'request.expiration_days == 1 && resource.environment_id == "prod"',admin),
        rule('REQUEST_ROLE','request.expiration_days == 2147483647',owner),
    ])
    for url in urls:
        sql(url,f"""UPDATE setting SET value='{json.dumps(workflow)}'
              WHERE name='WORKSPACE_APPROVAL' AND workspace='ws-a';
            INSERT INTO setting(workspace,name,value) VALUES ('ws-a','ENVIRONMENT',
              '{{"environments":[{{"id":"test"}},{{"id":"prod"}}]}}')
              ON CONFLICT (workspace,name) DO UPDATE SET value=excluded.value;
            UPDATE instance SET environment='test' WHERE resource_id IN ('primary','scoped');
            UPDATE db SET environment='prod' WHERE instance='scoped' AND name='demo'""")
    records=[]
    for label,targets,unmask,export,expected in [
        ('second target wins',[TARGET,SCOPED],True,False,admin),
        ('reversed targets',[SCOPED,TARGET],True,False,admin),
        ('instance environment',[TARGET],True,False,owner),
        ('project fallback',[TARGET],True,True,viewer),
        ('database override',[SCOPED],False,False,viewer),
    ]:
        grant=dict(targets=targets,unmask=unmask,export=export,query='SELECT 17.5::numeric(12, 2);',
                   reason=label,ttl='600s')
        answers=[create(url,port,grant=grant,rest=export) for url,port in zip(urls,ports)]
        assert answers[0]==answers[1],(label,answers)
        record=answers[0]
        assert record['reply']['status']==200 and record['reply']['body']['status']=='PENDING',record
        issue=record['state']['issues'][-1]
        assert issue[3]=='OPEN' and issue[6]['approval']['approvalTemplate']['flow']['roles']==[expected],issue
        records.append(dict(name='grant rule '+label,**record))

    for i,expected,expiration in [(801,admin,None),(802,admin,'172799s'),(803,owner,None),(804,viewer,'172800s')]:
        answers=[]
        for url,port in zip(urls,ports):
            kind='ACCESS_GRANT' if i==801 else 'ROLE_GRANT'
            if i==801:
                payload=dict(accessGrantId='typed-retry')
                grant=dict(issueId=str(i),targets=[TARGET,SCOPED],query='SELECT 1;',unmask=True)
                sql(url,f"""INSERT INTO access_grant(project,id,creator,payload)
                    VALUES ('alpha','typed-retry','a@example.com','{json.dumps(grant)}')""")
            else:
                role=dict(user='users/b@example.com',role=viewer,condition=dict(expression='true'))
                if expiration:
                    role['expiration']=expiration
                payload=dict(roleGrant=role)
            sql(url,f"""DELETE FROM audit_log;
                INSERT INTO issue(project,id,creator,name,type,status,payload,created_at,updated_at)
                VALUES ('alpha',{i},'a@example.com','Retry policy','{kind}','OPEN','{json.dumps(payload)}','2025-01-01','2025-01-01')""")
            def effects():
                return sql(url,"""SELECT payload FROM policy WHERE type='IAM' AND resource='projects/alpha';
                    SELECT status FROM access_grant WHERE id='typed-retry' AND project='alpha'""")
            before=effects()
            reply=call(port,dict(name=f'projects/alpha/issues/{i}'),'',
                      '/bytebase.v1.IssueService/RetryIssueApproval',{'Authorization':'Bearer '+jwt(OWNER)})
            assert reply['status']==200 and reply['body']['approvalStatus']=='PENDING',reply
            assert effects()==before
            state=json.loads(sql(url,f"""SELECT json_build_array(status,payload,
                (SELECT count(*) FROM issue_comment WHERE issue_id={i} AND project='alpha'))
                FROM issue WHERE project='alpha' AND id={i}"""))
            assert state[0]=='OPEN' and state[1]['approval']['approvalTemplate']['flow']['roles']==[expected],state
            audit=snapshot(url)['audit'] or []
            for item in audit:
                assert item['response']==reply['body']
                item['response']['updateTime']='<updated>'
            reply['body']['updateTime']='<updated>'
            answers.append(dict(reply=reply,audit=audit,state=state))
        assert answers[0]==answers[1],answers
        records.append(dict(name='retry grant rule '+str(i),**answers[0]))
    return records


def role_requests(urls,ports):
    records=[]
    viewer='roles/projectViewer'
    grant=dict(role=viewer,user='users/b@example.com')
    headers={'Authorization':'Bearer '+jwt(OWNER)}

    def state(url):
        return json.loads(sql(url,"""SELECT json_build_object(
            'issues',(SELECT json_agg(json_build_array(id,creator,name,description,status,
                payload,plan_id,ts_vector::text) ORDER BY id) FROM issue
                WHERE project='alpha' AND type='ROLE_GRANT' AND id>804),
            'events',(SELECT json_agg(json_build_array(issue_id,creator,payload) ORDER BY issue_id)
                FROM issue_comment WHERE project='alpha' AND issue_id>804),
            'policy',(SELECT payload FROM policy WHERE type='IAM' AND resource='projects/alpha'),
            'runs',(SELECT count(*) FROM review_run))"""))

    def check(label,role,expected,*,rest=False,upsert=False):
        body=dict(type='ROLE_GRANT',title='  Role request  ',description='Investigate',
                  labels=[' z','aa','z',''],roleGrant=role)
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                reply=rest_call(port,'POST','/v1/projects/alpha/issues',body,headers)
            elif upsert:
                reply=call(port,dict(issue=dict(body,name='projects/alpha/issues/999'),
                    allowMissing=True,updateMask='title'),'','/bytebase.v1.IssueService/UpdateIssue',headers)
            else:
                reply=call(port,dict(parent='projects/alpha',issue=body),'',
                    '/bytebase.v1.IssueService/CreateIssue',headers)
            after=state(url)
            audit=snapshot(url)['audit'] or []
            assert after['runs']==before['runs']==0
            if reply['status']==200:
                for entry in audit:
                    assert entry['response']==reply['body']
                for obj in [reply['body']]+[a['response'] for a in audit]:
                    obj.update(createTime='<created>',updateTime='<updated>')
                assert after['issues'][-1][6] is None
                if reply['body']['status']=='OPEN':
                    assert before['policy']==after['policy'] and before['events']==after['events']
                else:
                    assert before['policy']!=after['policy'] and after['events']
            else:
                assert before==after
            answers.append(dict(reply=reply,audit=audit,state=after))
        assert answers[0]==answers[1],(label,answers)
        record=answers[0]
        result=record['reply']
        if isinstance(expected,int):
            assert result['status']==expected,(label,result)
        else:
            assert result['status']==200 and result['body']['approvalStatus']==expected,(label,result)
            assert result['body']['status']==('DONE' if expected=='SKIPPED' else 'OPEN')
        records.append(dict(name='role request '+label,**record))

    check('missing role',{},400)
    check('missing user',dict(role=viewer),400,rest=True)
    check('malformed user',dict(grant,user='bad'),500)
    check('unknown user',dict(grant,user='users/missing@example.com'),404)
    for url in urls:
        sql(url,"""CREATE FUNCTION fail_role() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'role insert failed'; END $$;
            CREATE TRIGGER reject_role BEFORE INSERT ON issue FOR EACH ROW EXECUTE FUNCTION fail_role()""")
    check('allocation rollback',grant,500)
    for url in urls:
        sql(url,"""DROP TRIGGER reject_role ON issue;
            CREATE TRIGGER fail_finding BEFORE UPDATE OF payload ON issue FOR EACH ROW EXECUTE FUNCTION fail_role()""")
    check('failed finding',grant,'CHECKING')
    for url in urls:
        sql(url,'DROP TRIGGER fail_finding ON issue; DROP FUNCTION fail_role()')
    check('indefinite',grant,'PENDING')
    pairs=[]
    for url,port in zip(urls,ports):
        before=state(url)
        def submit(_):
            body=dict(type='ROLE_GRANT',title='Concurrent role',roleGrant=grant)
            return call(port,dict(parent='projects/alpha',issue=body),'',
                        '/bytebase.v1.IssueService/CreateIssue',headers)
        def blocked():
            assert state(url)==before
        replies=locked_requests(url,submit,blocked)
        assert all(r['status']==200 and r['body']['approvalStatus']=='PENDING' for r in replies),replies
        names=sorted(r['body']['name'] for r in replies)
        after=state(url)
        assert names[0]!=names[1] and len(after['issues'])==len(before['issues'])+2
        assert before['policy']==after['policy'] and before['events']==after['events']
        audit=snapshot(url)['audit'] or []
        assert sorted(e['response']['name'] for e in audit)==names
        pairs.append(dict(names=names,rows=after['issues'][-2:]))
    assert pairs[0]==pairs[1],pairs
    records.append(dict(name='role allocation contention',**pairs[0]))
    check('one day',dict(grant,condition=dict(expression='true'),expiration='86400s'),'PENDING',rest=True)
    check('allow missing',dict(grant,expiration='172800s'),'PENDING',upsert=True)
    for url in urls:
        sql(url,"""UPDATE setting SET value='{"maximumRoleExpiration":"3600s"}'
            WHERE name='WORKSPACE_PROFILE' AND workspace='ws-a'""")
    check('cap requires condition',grant,400)
    check('owner exempt',dict(grant,role='roles/projectOwner'),'PENDING')
    check('bounded',dict(grant,condition=dict(expression='request.time < timestamp("2025-01-01T00:00:00Z")')),'PENDING')
    for url in urls:
        sql(url,"""UPDATE setting SET value='{}' WHERE workspace='ws-a'
            AND name IN ('WORKSPACE_PROFILE','WORKSPACE_APPROVAL')""")
    check('automatic',dict(grant,condition=dict(expression='true')),'SKIPPED')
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
    with tempfile.TemporaryDirectory(prefix='bb-access-grants-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='access-grants') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/access-grants.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert state(urls[0])==state(urls[1])

            records.extend(actions(urls,[port,rust]))
        licensed=root/'licensed'
        licensed.mkdir()
        paid_go,paid_rust,key,plans=licensed_pair(source,licensed,plans=True)
        for plan in ('TEAM','ENTERPRISE'):
            data=root/plan
            data.mkdir()
            with servers(data,paid_go,paid_rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='access-grants-'+plan) as (urls,p,q):
                records.extend(actions(urls,[p,q],plan,plans[plan]))
        data=root/'requests'
        data.mkdir()
        with servers(data,paid_go,paid_rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='access-requests') as (urls,p,q):
            seed_requests(urls,plans['ENTERPRISE'])
            records.extend(creations(urls,[p,q]))
            records.extend(retry_access(urls,[p,q]))
            guard_count=guards(urls[1],q)
        data=root/'rules'
        data.mkdir()
        with servers(data,paid_go,paid_rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='access-rules') as (urls,p,q):
            seed_requests(urls,plans['ENTERPRISE'])
            records.extend(grant_rules(urls,[p,q]))
            role_web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/access-grants.mjs',
                f'http://127.0.0.1:{p}', f'http://127.0.0.1:{q}',desc,'role'],input=jwt(OWNER),text=True))
            assert len(role_web)==4 and all(a['name']==b['name'] for a,b in zip(role_web[::2],role_web[1::2]))
            web.extend(role_web)
            records.extend(role_requests(urls,[p,q]))
    summary=dict(rust_guards=guard_count,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/access-grants-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
