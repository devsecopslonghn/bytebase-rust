#!/usr/bin/env python3
"""Check spec revisions, conditional edits and draft activity using two metadata databases."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_plan_read import seed_plans
from verify_project_create import snapshot
from verify_plan_create import change,create
from verify_sessions import pg_tool
from verify_refresh import blocked
from concurrent.futures import ThreadPoolExecutor

METHOD='/bytebase.v1.PlanService/UpdatePlan'
NAME='projects/alpha/plans/1'


def race(url,port,req,headers):
    with ThreadPoolExecutor(1) as pool, subprocess.Popen(
        [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
    ) as writer:
        try:
            writer.stdin.write("""BEGIN; UPDATE plan SET config=config||'{"hasRollout":true}'
                WHERE project='alpha' AND id=1; SELECT pg_backend_pid();\n""")
            writer.stdin.flush()
            pid=int(writer.stdout.readline())
            future=pool.submit(call,port,req,'',METHOD,headers)
            blocked(url,pid)
            writer.stdin.write("COMMIT;\n")
            writer.stdin.flush()
            reply=future.result(timeout=10)
            assert reply['body']['code']=='failed_precondition',reply
            return reply
        finally:
            writer.stdin.close()
            writer.wait(timeout=5)


def verify(urls,ports):
    seed_plans(urls)
    for url in urls:
        sql(url,"""INSERT INTO issue(project,id,plan_id,creator,name,status,type,payload)
            VALUES ('alpha',106,1,'a@example.com','Initial','OPEN','DATABASE_CHANGE','{"draft":true}')""")
    records=[]
    old=[change('a'),change('b')]

    def check(label,specs,*,subject=OWNER,rest=False,mask='specs',freeze=False):
        headers={'Authorization':'Bearer '+jwt(subject)}
        body=dict(name=NAME,specs=specs,title='new title')
        req=dict(plan=body,updateMask=mask)
        answers=[]
        for url,port in zip(urls,ports):
            config=json.dumps(dict(specs=old,approvalInputVersion='21'))
            sql(url,f"""DELETE FROM audit_log; DELETE FROM issue_comment;
                UPDATE plan SET config='{config}',name='Initial',last_plan_editor=NULL,
                updated_at='2025-01-02T00:00:00Z' WHERE project='alpha' AND id=1;
                UPDATE issue SET name='Initial',updated_at='2025-01-02T00:00:00Z',ts_vector=NULL
                WHERE project='alpha' AND id=106""")
            if freeze:
                reply=race(url,port,req,headers)
            elif rest:
                reply=rest_call(port,'PATCH','/v1/'+NAME+'?updateMask='+mask,body,headers)
            else:
                reply=call(port,req,'',METHOD,headers)
            audit=snapshot(url)['audit']
            row=json.loads(sql(url,"""SELECT json_build_array(name,config,last_plan_editor,updated_at>'2025-01-02T00:00:00Z')
                FROM plan WHERE project='alpha' AND id=1"""))
            events=json.loads(sql(url,"""SELECT COALESCE(json_agg(json_build_array(creator,issue_id,payload)),'[]')
                FROM issue_comment WHERE project='alpha'"""))
            issue=json.loads(sql(url,"""SELECT json_build_array(name,status,payload,ts_vector::text)
                FROM issue WHERE project='alpha' AND id=106"""))
            assert sql(url,'SELECT count(*) FROM review_run')=='0'
            assert sql(url,'SELECT count(*) FROM plan_check_run')=='2'
            if reply['status']==200:
                assert row[1]['approvalInputVersion']=='22' and row[3],row
                for entry in audit or []:
                    assert entry['response']==reply['body']
                for data in [reply['body']]+[e['response'] for e in audit or []]:
                    data['updateTime']='<updated>'
            else:
                assert not row[3] and not events
            answers.append(dict(reply=reply,audit=audit,row=row,events=events,issue=issue))
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,**answers[0]))
        return answers[0]['reply']['status']

    assert check('unchanged',old)==200 and not records[-1]['events']
    assert check('reorder',old[::-1])==200 and not records[-1]['events']
    assert check('new editor',[change('c')],subject=USER)==200 and len(records[-1]['events'])==1
    assert check('REST with title',[change('d')],mask='title,specs',rest=True)==200
    check('create database',[create()])
    check('invalid spec',[])
    check('duplicate',[change('a'),change('a')])
    check('invalid mask',[change('c')],mask='specs,creator')
    check('rollout started during update',[change('c')],freeze=True)
    # Existing plan links can outlive changes to the issue workflow. Check
    # their stored generation independently of database review scheduling.
    for kind in ['ROLE_GRANT','ACCESS_GRANT']:
        payload=dict(labels=['keep'],approval=dict(approvalFindingDone=True,
            approvalInputVersion='21',approvers=[dict(principal='users/a@example.com',status='APPROVED')]))
        for label,specs,options in [
            ('changed',[change('submitted')],dict(mask='title,specs',rest=True)),
            ('unchanged',old,{}),
            ('reordered',old[::-1],dict(subject=USER)),
            ('rollout contention',[change('blocked')],dict(freeze=True)),
        ]:
            for url in urls:
                sql(url,f"""UPDATE issue SET type='{kind}',payload=$p$ {json.dumps(payload)} $p$::jsonb
                             WHERE project='alpha' AND id=106""")
            status=check(kind+' '+label,specs,**options)
            entry=records[-1]
            assert entry['issue'][:2]==['Initial','OPEN']
            assert len(entry['events'])==int(label=='changed')
            if label=='rollout contention':
                assert status!=200 and entry['issue'][2]==payload
            else:
                assert status==200 and entry['issue'][2]==dict(labels=['keep'],approval=dict(approvalInputVersion='22'))
    for url in urls:
        sql(url,"""UPDATE issue SET type='DATABASE_CHANGE',payload='{"draft":true}' WHERE project='alpha' AND id=106""")
    for url in urls:
        sql(url,"""UPDATE plan SET config='{}' WHERE project='alpha' AND id=1""")
    return records

def review_edits(urls,ports):
    from verify_plan_queue import hold_queue
    from verify_rollout_automatic import SHA,SHEET,TARGET
    from verify_task_pg import wait_for
    for url in urls:
        hold_queue(url)
        sql(url,f"""CREATE TRIGGER hold_review BEFORE UPDATE ON review_run
            FOR EACH ROW WHEN (OLD.status='AVAILABLE' AND NEW.status='RUNNING') EXECUTE FUNCTION hold_available();
            INSERT INTO instance(workspace,resource_id,metadata) VALUES ('ws-a','columnar','{{"engine":"CLICKHOUSE"}}');
            INSERT INTO db(instance,project,name) VALUES ('columnar','alpha','app');
            INSERT INTO sheet_blob(sha256,content) VALUES(decode('{SHA}','hex'),'{SHEET}');
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{SHA}','hex'));
            UPDATE plan SET config='{{"approvalInputVersion":"21"}}' WHERE project='alpha' AND id=1;
            DELETE FROM issue_comment WHERE issue_id=106""")
    records=[]
    for index,label in enumerate(['queue draft SQL','unchanged SQL','replace running review','title only']):
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            if index==2:
                sql(url,"UPDATE review_run SET status='RUNNING',replica_id='prior' WHERE issue_id=106")
            spec=change('s' if index<2 else 't',targets=[TARGET],sheet='projects/alpha/sheets/'+SHA)
            req=dict(plan=dict(name=NAME,specs=[spec],title='Renamed'),updateMask='title' if index==3 else 'specs')
            reply=call(port,req,'',METHOD,{'Authorization':'Bearer '+jwt(OWNER)})
            assert reply['status']==200,(label,reply)
            audit=snapshot(url)['audit']
            for entry in audit or []:
                assert entry['response']==reply['body']
                entry['response']['updateTime']='<updated>'
            reply['body']['updateTime']='<updated>'
            data=json.loads(sql(url,"""SELECT json_build_array(r.status,r.attempt,r.replica_id,r.payload,
                c.status,c.result,p.config,(SELECT count(*) FROM issue_comment WHERE issue_id=106))
                FROM review_run r JOIN issue i ON i.project=r.project AND i.id=r.issue_id
                JOIN plan p ON p.project=i.project AND p.id=i.plan_id
                JOIN plan_check_run c ON c.project=p.project AND c.plan_id=p.id
                WHERE i.project='alpha' AND i.id=106"""))
            version=str(22+min(index,2))
            assert data[:5]==['AVAILABLE',min(index,2),None,dict(approvalInputVersion=version),'AVAILABLE'],data
            assert data[5]['approvalInputVersion']==data[6]['approvalInputVersion']==version,data
            answers.append(dict(reply=reply,audit=audit,state=data))
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,**answers[0]))
    for url in urls:
        sql(url,'DROP TRIGGER hold_review ON review_run')
        wait_for(url,"SELECT status FROM review_run WHERE issue_id=106 AND attempt=2",'DONE')
        assert sql(url,"SELECT count(*) FROM task WHERE plan_id=1")=='0'
    # Submit an existing fixture and replace the decision while both
    # queues are paused. The prior approval must not survive a SQL edit.
    for url in urls:
        sql(url,"""CREATE TRIGGER hold_review BEFORE UPDATE ON review_run
            FOR EACH ROW WHEN (OLD.status='AVAILABLE' AND NEW.status='RUNNING') EXECUTE FUNCTION hold_available();
            UPDATE issue SET payload='{"draft":false,"labels":["keep"],"riskLevel":"LOW",
              "approval":{"approvalFindingDone":true,"approvalInputVersion":"24",
               "approvers":[{"principal":"users/a@example.com","status":"APPROVED"}]}}'
            WHERE project='alpha' AND id=106;
            DELETE FROM issue_comment WHERE project='alpha' AND issue_id=106""")
    for n,label in enumerate(['submitted SQL','submitted repeat','submitted title'],25):
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            spec=change('edited',targets=[TARGET],sheet='projects/alpha/sheets/'+SHA)
            mask='title' if n==27 else 'specs'
            req=dict(plan=dict(name=NAME,specs=[spec],title='Changed'),updateMask=mask)
            reply=call(port,req,'',METHOD,{'Authorization':'Bearer '+jwt(OWNER)})
            assert reply['status']==200,(label,reply)
            audit=snapshot(url)['audit']
            for entry in audit or []:
                assert entry['response']==reply['body']
                entry['response']['updateTime']='<updated>'
            reply['body']['updateTime']='<updated>'
            data=json.loads(sql(url,"""SELECT json_build_array(i.name,i.status,i.payload,r.status,r.attempt,
                r.replica_id,r.payload,c.status,c.result,p.config,
                (SELECT json_agg(payload ORDER BY created_at) FROM issue_comment WHERE issue_id=106))
                FROM issue i JOIN review_run r ON r.project=i.project AND r.issue_id=i.id
                JOIN plan p ON p.project=i.project AND p.id=i.plan_id
                JOIN plan_check_run c ON c.project=p.project AND c.plan_id=p.id
                WHERE i.project='alpha' AND i.id=106"""))
            version=str(min(n,26))
            assert data[2]['approval']==dict(approvalInputVersion=version),data
            assert data[2]['labels']==['keep'] and data[2]['riskLevel']=='LOW',data
            assert data[3:8]==['AVAILABLE',min(n,26)-22,None,dict(approvalInputVersion=version),'AVAILABLE'],data
            assert data[8]['approvalInputVersion']==data[9]['approvalInputVersion']==version,data
            assert len(data[10])==1 and sql(url,'SELECT count(*) FROM task WHERE plan_id=1')=='0',data
            answers.append(dict(reply=reply,audit=audit,state=data))
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,**answers[0]))
    for url,port in zip(urls,ports):
        sql(url,"""CREATE FUNCTION fail_reset() RETURNS trigger LANGUAGE plpgsql AS $$
              BEGIN RAISE EXCEPTION 'synthetic reset failure'; END $$;
            CREATE TRIGGER fail_reset BEFORE UPDATE OF payload ON issue
              FOR EACH ROW WHEN (OLD.id=106) EXECUTE FUNCTION fail_reset()""")
        def persisted():
            return sql(url,"""SELECT json_build_array(p.config,p.updated_at,i.payload,i.updated_at,c.result,
                r.payload,r.attempt,(SELECT count(*) FROM issue_comment WHERE issue_id=106))
                FROM issue i JOIN plan p ON p.project=i.project AND p.id=i.plan_id
                JOIN review_run r ON r.project=i.project AND r.issue_id=i.id
                JOIN plan_check_run c ON c.project=p.project AND c.plan_id=p.id
                WHERE i.project='alpha' AND i.id=106""")
        before=persisted()
        req=dict(plan=dict(name=NAME,specs=[change('rollback',targets=[TARGET],sheet='projects/alpha/sheets/'+SHA)]),updateMask='specs')
        reply=call(port,req,'',METHOD,{'Authorization':'Bearer '+jwt(OWNER)})
        assert reply['status']==500 and reply['body']['code']=='internal' and before==persisted(),reply
    records.append(dict(name='reset rollback',status=500,unchanged=True))
    answers=[]
    for url,port in zip(urls,ports):
        sql(url,"""DROP TRIGGER fail_reset ON issue;
            DELETE FROM audit_log;
            INSERT INTO setting(workspace,name,value) VALUES ('ws-a','WORKSPACE_APPROVAL','{}')""")
        req=dict(plan=dict(name=NAME,specs=[change('untargeted')]),updateMask='specs')
        reply=call(port,req,'',METHOD,{'Authorization':'Bearer '+jwt(OWNER)})
        assert reply['status']==200,reply
        audit=snapshot(url)['audit']
        for entry in audit or []:
            assert entry['response']==reply['body']
            entry['response']['updateTime']='<updated>'
        reply['body']['updateTime']='<updated>'
        wait_for(url,"SELECT payload#>>'{approval,approvalFindingDone}' FROM issue WHERE id=106",'true')
        wait_for(url,"SELECT attempt FROM review_run WHERE issue_id=106",'5')
        data=json.loads(sql(url,"""SELECT json_build_array(i.payload,p.config,c.status,c.result,r.status,r.attempt,r.payload)
            FROM issue i JOIN plan p ON p.project=i.project AND p.id=i.plan_id
            JOIN plan_check_run c ON c.project=p.project AND c.plan_id=p.id
            JOIN review_run r ON r.project=i.project AND r.issue_id=i.id
            WHERE i.project='alpha' AND i.id=106"""))
        assert data[0]['approval']['approvalInputVersion']==data[1]['approvalInputVersion']=='27',data
        assert data[3]['approvalInputVersion']=='26' and data[6]['approvalInputVersion']=='27',data
        assert data[4:6]==['AVAILABLE',5],data
        sql(url,'DROP TRIGGER hold_review ON review_run')
        wait_for(url,"SELECT status FROM review_run WHERE issue_id=106 AND attempt=5",'DONE')
        answers.append(dict(reply=reply,audit=audit,state=data))
    assert answers[0]==answers[1],answers
    records.append(dict(name='submitted removes targets',**answers[0]))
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
    with tempfile.TemporaryDirectory(prefix='bb-plan-specs-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-specs') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-specs.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


            records.extend(review_edits(urls,[port,rust]))

    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-specs-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
