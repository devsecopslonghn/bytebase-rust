#!/usr/bin/env python3
"""Compare rollout responses, persisted tasks, linked issues and audits."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from verify_sessions import pg_tool
from verify_refresh import blocked
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_plan_create import change
from verify_plan_read import seed_plans
from verify_project_create import snapshot

METHOD='/bytebase.v1.RolloutService/CreateRollout'
PARENT='projects/alpha/plans/'
SHA=hashlib.sha256(b'SELECT 1;').hexdigest()


def verify(urls,ports):
    seed_plans(urls)
    for url in urls:
        sql(url,f"""CREATE FUNCTION hold_pending() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RETURN NULL; END $$;
            CREATE TRIGGER hold_pending BEFORE UPDATE ON task_run
            FOR EACH ROW WHEN (OLD.status='PENDING') EXECUTE FUNCTION hold_pending();
            INSERT INTO instance(workspace,project,resource_id,environment,metadata)
            VALUES ('ws-a','alpha','scoped','prod','{{"engine":"POSTGRES"}}');
            INSERT INTO db(instance,project,name,environment) VALUES
            ('local','alpha','a','test'),('local','alpha','b','prod'),('local','alpha','c',NULL),
            ('scoped','alpha','d',NULL);
            INSERT INTO db_group(project,resource_id,name,expression)
            VALUES ('alpha','all','All','{{"expression":"true"}}');
            INSERT INTO sheet_blob(sha256,content) VALUES (decode('{SHA}','hex'),'SELECT 1;');
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{SHA}','hex'));
            INSERT INTO plan(project,id,creator,name,description,created_at,updated_at)
            SELECT 'alpha',i,'a@example.com','Example','','2025-01-01','2025-01-02'
            FROM generate_series(201,255) i""")
    records=[]
    def check(label,i,*,targets=None,sha=SHA,stage=None,required=False,issue=None,rest=False,
              subject=OWNER,reset=True,expect=200):
        if targets is None:
            targets=['instances/local/databases/a','instances/local/databases/b']
        req=dict(parent=PARENT+str(i))
        if stage is not None:
            req['target']=stage
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        answers=[]
        for url,port in zip(urls,ports):
            config=dict(approvalInputVersion='7',specs=[change(targets=targets,sheetSha256=sha,enablePriorBackup=True)])
            seed=['DELETE FROM audit_log',f"""UPDATE project SET setting='{json.dumps(dict(requireIssueApproval=required))}' WHERE resource_id='alpha'"""]
            if reset:
                seed.append(f"""UPDATE plan SET config='{json.dumps(config)}' WHERE project='alpha' AND id={i}""")
            if issue is not None:
                seed.append(f"""INSERT INTO issue(project,id,plan_id,creator,name,type,status,payload)
                    VALUES ('alpha',{i},{i},'a@example.com','linked','DATABASE_CHANGE','OPEN','{json.dumps(issue)}')""")
            sql(url,';'.join(seed))
            reply=rest_call(port,'POST','/v1/'+req['parent']+'/rollout',req,headers) if rest else call(port,req,'',METHOD,headers)
            state=json.loads(sql(url,f"""SELECT json_build_object(
                'plan',(SELECT json_build_array(config,updated_at>'2025-01-02') FROM plan WHERE project='alpha' AND id={i}),
                'tasks',(SELECT json_agg(json_build_array(id,instance,db_name,environment,type,payload) ORDER BY id) FROM task WHERE project='alpha' AND plan_id={i}),
                'runs',(SELECT json_agg(json_build_array(r.task_id,r.creator,r.attempt,r.status,r.payload) ORDER BY r.task_id)
                    FROM task_run r JOIN task t ON r.task_id=t.id AND r.project=t.project WHERE r.project='alpha' AND t.plan_id={i}),
                'issue',(SELECT json_build_array(status,payload) FROM issue WHERE project='alpha' AND plan_id={i}),
                'events',(SELECT json_agg(json_build_array(creator,payload) ORDER BY created_at) FROM issue_comment WHERE project='alpha' AND issue_id={i}))"""))
            audit=snapshot(url)['audit']
            if reply['status']==200:
                result=reply['body']
                for entry in audit or []:
                    assert entry['response']==result,(label,entry,result)
                for data in [result]+[entry['response'] for entry in audit or []]:
                    for stage_data in data.get('stages',[]):
                        for task in stage_data.get('tasks',[]):
                            if task.get('status')=='PENDING':
                                assert task['updateTime'].endswith('Z')
                                task['updateTime']='<pending>'
                    if 'updateTime' in data:
                        data['updateTime']='<updated>'
                assert state['plan'][0]['hasRollout'] is True
            answers.append(dict(reply=reply,state=state,audit=audit))
        assert answers[0]==answers[1],(label,answers)
        assert answers[0]['reply']['status']==expect,(label,answers[0])
        records.append(dict(name=label,**answers[0]))
        return answers[0]['state']

    assert len(check('all stages',201)['tasks'])==2
    assert len(check('repeat',201,reset=False)['tasks'])==2
    assert len(check('empty target',225,stage='')['tasks'])==2
    assert len(check('one stage',202,stage='environments/test')['tasks'])==1
    assert len(check('add stage',202,stage='environments/prod',reset=False,rest=True)['tasks'])==2
    check('unknown stage',203,stage='environments/unused')
    check('invalid stage',204,stage='wrong',expect=500)
    check('no environment',205,targets=['instances/local/databases/c'],expect=400)
    check('scoped',206,targets=['projects/alpha/instances/scoped/databases/d'])
    check('noncanonical',207,targets=['instances/scoped/databases/d'],expect=400)
    check('group',208,targets=['projects/alpha/databaseGroups/all'])
    check('missing group',209,targets=['projects/alpha/databaseGroups/missing'],expect=400)
    check('missing db',210,targets=['instances/local/databases/gone'],expect=400)
    check('missing sheet',211,sha='b'*64,expect=400)
    check('missing plan',999,expect=404)
    check('project owner',212,subject=USER)
    check('unauthenticated',213,subject='',expect=401)
    check('draft',214,issue=dict(draft=True),expect=400)
    check('requires issue',215,required=True,expect=400)
    check('pending',216,required=True,issue={},expect=400)
    skip=dict(approvalFindingDone=True,approvalInputVersion='7')
    check('old decision',217,required=True,issue=dict(approval=dict(skip,approvalInputVersion='6')),expect=400)
    check('skipped',218,required=True,issue=dict(approval=skip))
    template=dict(flow=dict(roles=['roles/projectOwner']))
    for i,status in enumerate(['APPROVED','REJECTED'],219):
        approval=dict(skip,approvalTemplate=template,approvers=[dict(status=status,principal='a@example.com')])
        check(status,i,required=True,issue=dict(approval=approval),expect=200 if i==219 else 400)
    flags=[
        ('default','{}',200),
        ('valid','{"chunk-size":"200","assume-rbr":"True","nice-ratio":"0.25","max-load":"A=5,B=7"}',200),
        ('unsupported','{"unknown":"1"}',400),
        ('invalid integer','{"max-lag-millis":"invalid"}',400),
        ('overflow','{"chunk-size":"9223372036854775808"}',400),
        ('invalid bool','{"assume-master-host":"yes"}',400),
        ('invalid float','{"nice-ratio":"nice"}',400),
        ('invalid load','{"max-load":"B=none"}',400),
        ('wrong type','{"chunk-size":1000}',400),
        ('invalid object','{bad}',400),
    ]
    for i,(label,flags_json,expected) in enumerate(flags,230):
        statement='-- gh-ost = '+flags_json+'\nSELECT 1;'
        digest=hashlib.sha256(statement.encode()).hexdigest()
        for url in urls:
            sql(url,f"""INSERT INTO sheet_blob(sha256,content) VALUES (decode('{digest}','hex'),$body${statement}$body$);
                INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{digest}','hex'))""")
        check('gh-ost '+label,i,sha=digest,expect=expected)
    for url in urls:
        sql(url,"DELETE FROM policy WHERE type='IAM' AND resource='projects/alpha'")
    check('member without grant',226,subject=USER,expect=403)
    check('draft before permission',227,subject=USER,issue=dict(draft=True),expect=400)
    check('stored approval aliases',228,required=True,issue=dict(approval=dict(approval_finding_done=True,approval_input_version='7')))
    for i,mode in enumerate(['version','draft','duplicate','rollback'],221):
        answers=[]
        for url,port in zip(urls,ports):
            cfg=json.dumps(dict(approvalInputVersion='7',specs=[change(
                targets=['instances/local/databases/a','instances/local/databases/b'],sheetSha256=SHA)]))
            sql(url,f"""DELETE FROM audit_log;UPDATE project SET setting='{{}}' WHERE resource_id='alpha';
                UPDATE plan SET config='{cfg}' WHERE project='alpha' AND id={i}""")
            req=dict(parent=PARENT+str(i))
            headers={'Authorization':'Bearer '+jwt(OWNER)}
            if mode=='rollback':
                sql(url,f"""CREATE FUNCTION reject_second() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN RAISE EXCEPTION 'synthetic task failure'; END $$;
                    CREATE TRIGGER reject_second BEFORE INSERT ON task FOR EACH ROW
                    WHEN (NEW.plan_id={i} AND NEW.db_name='b') EXECUTE FUNCTION reject_second()""")
                replies=[call(port,req,'',METHOD,headers)]
                assert replies[0]['status']==500,replies
            else:
                if mode=='draft':
                    sql(url,f"""INSERT INTO issue(project,id,plan_id,creator,name,type,status) VALUES
                        ('alpha',{i},{i},'a@example.com','draft race','DATABASE_CHANGE','OPEN')""")
                with ThreadPoolExecutor(2) as pool,subprocess.Popen(
                    [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
                ) as writer:
                    writer.stdin.write(f"BEGIN; SELECT pg_backend_pid();SELECT pg_advisory_xact_lock(1005,hashtext('alpha/{i}'));\n")
                    writer.stdin.flush()
                    pid=int(writer.stdout.readline())
                    assert writer.stdout.readline()=='\n'
                    futures=[pool.submit(call,port,req,'',METHOD,headers) for _ in range(2 if mode=='duplicate' else 1)]
                    blocked(url,pid)
                    if mode=='version':
                        writer.stdin.write(f"""UPDATE plan SET config=config||'{{"approvalInputVersion":"9"}}' WHERE project='alpha' AND id={i};""")
                    if mode=='draft':
                        writer.stdin.write(f"""UPDATE issue SET payload='{{"draft":true}}' WHERE project='alpha' AND id={i};""")
                    writer.communicate("COMMIT;\n",timeout=5)
                    assert writer.returncode==0
                    replies=[f.result(timeout=10) for f in futures]
                for reply in replies:
                    assert reply['status']==(200 if mode=='duplicate' else 400),reply
            state=json.loads(sql(url,f"""SELECT json_build_array(config->'hasRollout',
                (SELECT count(*) FROM task WHERE project='alpha' AND plan_id={i}))
                FROM plan WHERE project='alpha' AND id={i}"""))
            assert state==([True,2] if mode=='duplicate' else [None,0]),state
            answers.append(dict(state=state,statuses=[r['status'] for r in replies],
                errors=[r['body'] for r in replies if r['status']==400]))
        assert answers[0]==answers[1],(mode,answers)
        records.append(dict(name=mode,**answers[0]))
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
    with tempfile.TemporaryDirectory(prefix='bb-rollout-create-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='rollout-create') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/rollout-create.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/rollout-create-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
