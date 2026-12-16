#!/usr/bin/env python3
"""Compare draft and direct issue allocation, activity, audit and contention."""
import argparse
import json
import subprocess
import tempfile
import time
from verify_rollout_automatic import SHA,SHEET,TARGET
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from concurrent.futures import ThreadPoolExecutor
from verify_org_read import seed
from verify_project_create import snapshot

METHOD='/bytebase.v1.IssueService/CreateIssue'
PARENT='projects/alpha'


def request(plan):
    return dict(parent=PARENT,issue=dict(type='DATABASE_CHANGE',draft=True,plan=f'{PARENT}/plans/{plan}',title='ignored',description='ignored',labels=[' z','aa','z','']))


def verify(urls,ports):
    seed(urls)
    create=dict(id='create',createDatabaseConfig=dict(target='instances/local',database='app'))
    change=dict(id='change',changeDatabaseConfig=dict(targets=['db']))
    for url in urls:
        for i in range(1,16):
            config=dict(specs=[create])
            if i==2:config=dict(specs=[dict(id="change",changeDatabaseConfig={})])
            if i==15:config=dict(specs=[change])
            if i==4:config['hasRollout']=True
            if i==5:config={}
            if i==6:config=dict(specs=[change,create])
            if i==7:config=dict(specs=[dict(id='git',changeDatabaseConfig=dict(release='projects/alpha/releases/example'))])
            sql(url,f"""INSERT INTO plan(id,project,creator,name,description,config,deleted)
             VALUES ({i},'alpha','a@example.com','Plan {i}','body','{json.dumps(config)}',{str(i==3).lower()})""")
    records=[]

    def check(label,i=1,*,subject=OWNER,rest=False,upsert=False,reviews=None,**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        req=request(i)
        req['issue'].update(fields)
        method=METHOD
        if upsert:
            method='/bytebase.v1.IssueService/UpdateIssue'
            req=dict(issue=dict(req['issue'],name=PARENT+'/issues/999'),allowMissing=True,updateMask='title')
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            def state():
                return json.loads(sql(url,"""SELECT coalesce(json_agg(json_build_array(id,creator,plan_id,name,description,status,type,payload,created_at=updated_at,ts_vector::text) ORDER BY id),'[]') FROM issue"""))
            before=state()
            reply=rest_call(port,'POST','/v1/'+PARENT+'/issues',req['issue'],headers) if rest else call(port,req,'',method,headers)
            audit=snapshot(url)['audit']
            after=state()
            if reviews is None:
                assert sql(url,'SELECT count(*) FROM review_run')=='0',label
            else:
                slots=json.loads(sql(url,"""SELECT coalesce(json_agg(json_build_array(i.plan_id,r.status,
                    r.attempt,r.payload->>'approvalInputVersion') ORDER BY i.plan_id),'[]')
                    FROM review_run r JOIN issue i ON i.project=r.project AND i.id=r.issue_id"""))
                assert slots==reviews,(label,slots)
            if reply['status']==200:
                result=reply['body']
                assert result['createTime']==result['updateTime']
                for entry in audit or []:
                    assert entry['response']==result
                for r in [result]+[e['response'] for e in audit or []]:
                    r.update(createTime='<time>',updateTime='<time>')
            else:
                assert after==before
            answers.append(dict(reply=reply,audit=audit,changes=[r for r in after if r not in before]))
        assert answers[0]==answers[1],(label,answers)
        if reviews is not None:
            answers[0]['reviews']=reviews
        records.append(dict(name=label,**answers[0]))
        return answers[0]['reply']

    assert check('create')['body']['name']==PARENT+'/issues/101'
    assert check('retry',labels=['other'])['body']['labels']==['aa','z']
    check('other author',subject=USER)
    assert check('REST change',2,rest=True)['body']['name']==PARENT+'/issues/102'
    for i in [3,4,5,6,7,99]:
        check('plan '+str(i),i)
    check('bad plan',plan='projects/alpha/plans/abc')
    check('empty plan',plan='')
    check('type',type='ROLE_GRANT')
    for label,kind,code,options in [
        ('role title','ROLE_GRANT',400,dict(title='  ')),
        ('role workflow license','ROLE_GRANT',403,dict(rest=True)),
        ('role upsert license','ROLE_GRANT',403,dict(upsert=True)),
        ('access uses grant service','ACCESS_GRANT',400,{}),
        ('missing type','TYPE_UNSPECIFIED',400,{}),
    ]:
        assert check(label,type=kind,draft=False,**options)['status']==code
    check('title limit',title='x'*201)
    check('anonymous',subject=None)
    check('allow missing',8,upsert=True)
    check('allow missing denial',9,upsert=True,subject=USER)
    check('member creates',9,subject=USER)
    for url in urls:
        sql(url,"""INSERT INTO plan(project,id,creator,name,description,config)
                SELECT 'alpha',n,creator,'Plan '||n,description,config
                FROM plan CROSS JOIN generate_series(18,24) n WHERE project='alpha' AND id=1;
                UPDATE project SET setting=setting||'{"forceIssueLabels":true}' WHERE resource_id='alpha'""")
    assert check('direct needs labels',18,draft=False,labels=[' ',''])['status']==400
    assert check('direct anonymous',18,draft=False,subject=None)['status']==401
    assert check('direct missing plan',99,draft=False)['status']==404
    assert check('direct conflicts with draft',1,draft=False)['body']['code']=='failed_precondition'
    result=check('direct defaults',18,draft=False,title='  ',description='')['body']
    assert (result['title'],result['description'],result['labels'])==('Plan 18','body',['aa','z'])
    assert check('direct retry',18,draft=False)['status']==409
    result=check('direct REST',19,subject=USER,rest=True,draft=False,title='  submitted  ',description='details')['body']
    assert (result['title'],result['description'])==('submitted','details')
    assert check('direct upsert',20,upsert=True,draft=False)['status']==200
    for url in urls:
        assert sql(url,"""SELECT count(*) FROM issue_comment c JOIN issue i
            ON (i.project,i.id)=(c.project,c.issue_id) WHERE i.project='alpha'
            AND i.plan_id IN (18,19,20) AND c.payload='{"reviewSubmission":{}}'
            AND c.creator=i.creator""")=='3'
        sql(url,"""UPDATE project SET setting=setting-'forceIssueLabels' WHERE resource_id='alpha'""")
        sql(url,"""CREATE FUNCTION reject_direct() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'synthetic issue failure'; END $$;
            CREATE TRIGGER reject_direct BEFORE INSERT ON issue FOR EACH ROW
            WHEN (NEW.plan_id=24) EXECUTE FUNCTION reject_direct()""")
    assert check('direct rollback',24,draft=False)['status']==500
    for url in urls:
        sql(url,"""DROP TRIGGER reject_direct ON issue;
            CREATE TRIGGER reject_activity BEFORE INSERT ON issue_comment FOR EACH ROW
            WHEN (NEW.payload ? 'reviewSubmission') EXECUTE FUNCTION reject_direct()""")
    assert check('activity failure after direct commit',24,draft=False)['status']==200
    for url in urls:
        sql(url,"DROP TRIGGER reject_activity ON issue_comment")
        assert sql(url,"""SELECT count(*) FROM issue_comment c JOIN issue i
            ON (i.project,i.id)=(c.project,c.issue_id) WHERE i.project='alpha' AND i.plan_id=24""")=='0'
    version='9007199254740993'
    for url in urls:
        sql(url,f"""CREATE FUNCTION hold_review() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RETURN NULL; END $$;
            CREATE TRIGGER hold_review BEFORE UPDATE ON review_run
              FOR EACH ROW WHEN (OLD.status='AVAILABLE' AND NEW.status='RUNNING')
              EXECUTE FUNCTION hold_review();
            INSERT INTO instance(workspace,resource_id,metadata) VALUES ('ws-a','columnar','{{"engine":"CLICKHOUSE"}}');
            INSERT INTO db(instance,project,name) VALUES ('columnar','alpha','app');
            INSERT INTO sheet_blob(sha256,content) VALUES(decode('{SHA}','hex'),'{SHEET}');
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{SHA}','hex'));
            INSERT INTO plan(project,id,creator,name,description,config)
              SELECT 'alpha',n,'a@example.com','Review','','{{"approvalInputVersion":"{version}",
              "specs":[{{"id":"s","changeDatabaseConfig":{{"targets":["{TARGET}"],"sheetSha256":"{SHA}"}}}}]}}'
              FROM generate_series(16,17) n""")
    slots=[[15,'AVAILABLE',0,None]]
    assert check('queue draft review',15,reviews=slots)['status']==200
    check('retry queued draft',15,reviews=slots)
    for url in urls:
        sql(url,"""CREATE FUNCTION fail_review() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'synthetic queue failure'; END $$;
            CREATE TRIGGER fail_review BEFORE INSERT ON review_run FOR EACH ROW EXECUTE FUNCTION fail_review()""")
    assert check('committed despite queue failure',16,reviews=slots,subject=USER)['status']==200
    for url in urls:
        sql(url,"DROP TRIGGER fail_review ON review_run")
    check('retry after queue failure',16,reviews=slots,subject=USER)
    pending=slots+[[17,'AVAILABLE',0,version]]
    assert check('direct draft review',17,reviews=pending)['status']==200
    for url in urls:
        sql(url,"""DELETE FROM review_run WHERE issue_id=(SELECT id FROM issue WHERE plan_id=15 AND project='alpha')
                AND project='alpha'; DROP TRIGGER hold_review ON review_run""")
        deadline=time.monotonic()+20
        while sql(url,"SELECT count(*) FROM review_run WHERE status='DONE'")!='1':
            assert time.monotonic()<deadline,sql(url,'SELECT status,payload FROM review_run')
            time.sleep(.1)
    check('retry completed draft',17,reviews=[[17,'DONE',0,version]])
    return records


def race(url,port):
    def submit(plan,subject):
        req=request(plan)
        if plan==21:
            req['issue']['draft']=False
        return call(port,req,'',METHOD,{'Authorization':'Bearer '+jwt(subject)})
    sql(url,"""UPDATE plan SET config=(SELECT config FROM plan WHERE project='alpha' AND id=17)
        WHERE project='alpha' AND id=10""")
    results=[]
    for pair in [[(10,OWNER),(10,OWNER)],[(11,OWNER),(11,USER)],[(12,OWNER),(13,OWNER)],[(21,OWNER),(21,OWNER)]]:
        from verify_sessions import pg_tool
        import time
        with ThreadPoolExecutor(2) as pool, subprocess.Popen(
            [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
        ) as writer:
            try:
                plan=pair[0][0]
                lock=(f"SELECT pg_advisory_xact_lock(1005,hashtext('alpha/{plan}'))" if plan==pair[1][0]
                      else "SELECT resource_id FROM project WHERE resource_id='alpha' FOR NO KEY UPDATE")
                writer.stdin.write("BEGIN; "+lock+"; SELECT pg_backend_pid();\n")
                writer.stdin.flush()
                writer.stdout.readline()
                pid=int(writer.stdout.readline())
                futures=[pool.submit(submit,*item) for item in pair]
                deadline=time.monotonic()+8
                while time.monotonic()<deadline:
                    n=sql(url,f"WITH RECURSIVE waiters AS (SELECT {pid} AS blocker UNION SELECT a.pid FROM pg_stat_activity a JOIN waiters w ON w.blocker=ANY(pg_blocking_pids(a.pid))) SELECT count(*)-1 FROM waiters")
                    if n=='2':
                        break
                    time.sleep(.02)
                assert n=='2',(pair,n)
                writer.stdin.write("COMMIT;\n")
                writer.stdin.flush()
                replies=[f.result(timeout=10) for f in futures]
            finally:
                writer.stdin.close()
                writer.wait(timeout=5)
        codes=sorted(r['status'] for r in replies)
        names=sorted(r['body']['name'] for r in replies if r['status']==200)
        results.append(dict(codes=codes,names=names))
    assert results[0]['codes']==[200,200] and len(set(results[0]['names']))==1,results
    assert results[1]['codes']==[200,409],results
    assert results[2]['codes']==[200,200] and len(set(results[2]['names']))==2,results
    assert results[3]['codes']==[200,409],results
    assert sql(url,"""SELECT count(*) FROM issue_comment c JOIN issue i
        ON (i.project,i.id)=(c.project,c.issue_id) WHERE i.project='alpha'
        AND i.plan_id=21 AND c.payload='{"reviewSubmission":{}}'""")=='1'
    assert sql(url,'SELECT count(*) FROM issue WHERE plan_id BETWEEN 10 AND 13')=='4'
    attempt=sql(url,"""SELECT r.attempt FROM review_run r JOIN issue i
        ON i.project=r.project AND i.id=r.issue_id WHERE i.project='alpha' AND i.plan_id=10""")
    assert attempt=='0',attempt
    results[0]['review_attempt']=int(attempt)
    return results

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
    with tempfile.TemporaryDirectory(prefix='bb-issue-draft-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='issue-draft') as (urls,port,rust):
            records=verify(urls,[port,rust])
            races=[race(url,p) for url,p in zip(urls,[port,rust])]
            assert races[0]==races[1],races
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/issue-draft.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(contention=races,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/issue-draft-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
