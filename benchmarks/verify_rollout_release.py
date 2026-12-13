#!/usr/bin/env python3
"""Compare creation snapshots for versioned and non-versioned releases."""
import argparse
from datetime import datetime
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
    versions=['001','002','003','004','005','006']
    release='projects/alpha/releases/'
    for url in urls:
        for name,kind,files in [('v','VERSIONED',versions),('gone','VERSIONED',versions),
                                ('decl','DECLARATIVE',versions),('empty','VERSIONED',[]),
                                ('reordered','VERSIONED',list(reversed(versions)))]:
            payload=dict(type=kind,files=[dict(version=v,path=v+'.sql',sheetSha256=SHA) for v in files])
            sql(url,f"""INSERT INTO release(project,train,iteration,release_id,creator,deleted,payload)
                VALUES ('alpha','{name}',1,'{name}','a@example.com',{str(name=='gone').lower()},'{json.dumps(payload)}')""")
        sql(url,"""INSERT INTO revision(resource_id,instance,db_name,version,deleted_at,deleter,payload) VALUES
            ('a1','local','a','002',NULL,NULL,'{"type":"VERSIONED"}'),
            ('a2','local','a','003',NULL,NULL,'{"type":"VERSIONED"}'),
            ('a3','local','a','002','2025-01-01','old@example.com','{"type":"VERSIONED"}'),
            ('a4','local','a','005','2025-01-01','old@example.com','{"type":"VERSIONED"}'),
            ('a5','local','a','005','2025-01-02T00:00:00Z','b@example.com','{"type":"VERSIONED"}'),
            ('a6','local','a','005','2025-01-02T00:00:00Z','a@example.com','{"type":"VERSIONED"}'),
            ('a7','local','a','004',NULL,NULL,'{"type":"DECLARATIVE"}'),
            ('d1','scoped','d','001',NULL,NULL,'{"type":"VERSIONED"}'),
            ('d2','scoped','d','006','2025-01-01T12:01:01.456Z',NULL,'{"type":"VERSIONED"}')""")
    records=[]
    a='instances/local/databases/a'
    b='instances/local/databases/b'
    d='projects/alpha/instances/scoped/databases/d'
    def check(label,i,*,targets=None,key='v',stage=None,required=False,issue=None,rest=False,
              subject=OWNER,reset=True,expect=200,specs=None):
        if targets is None:
            targets=[a,b,d]
        if specs is None:
            specs=[change(targets=targets,release=release+key,enablePriorBackup=True)]
        req=dict(parent=PARENT+str(i))
        if stage is not None:
            req['target']=stage
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        answers=[]
        for url,port in zip(urls,ports):
            config=dict(approvalInputVersion='7',specs=specs)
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
                times={}
                for *_,payload in state['tasks'] or []:
                    if 'releaseState' in payload:
                        stamp=payload['releaseState']['computeTime']
                        assert stamp.endswith('Z') and datetime.fromisoformat(stamp).year>=2025
                        assert times.setdefault(payload['release'],stamp)==stamp
                        payload['releaseState']['computeTime']='<computed>'
                for data in [result]+[entry['response'] for entry in audit or []]:
                    for group in data.get('stages',[]):
                        for task in group.get('tasks',[]):
                            update=task.get('databaseUpdate',{})
                            if 'releaseState' in update:
                                assert update['releaseState']['computeTime']==times[update['release']]
                                update['releaseState']['computeTime']='<computed>'
            answers.append(dict(reply=reply,state=state,audit=audit))
        assert answers[0]==answers[1],(label,answers)
        assert answers[0]['reply']['status']==expect,(label,answers[0])
        records.append(dict(name=label,**answers[0]))
        return answers[0]['state']

    tasks=check('several databases',201)['tasks']
    snapshots={t[2]:t[-1]['releaseState'] for t in tasks}
    assert snapshots['a']['appliedCount']==2
    assert snapshots['a']['pendingRanges']==[dict(end=1),dict(start=3,end=6)]
    assert snapshots['a']['deletedRevisions']==[dict(version='005',deleter='a@example.com',deleteTime='2025-01-02T00:00:00Z')]
    assert snapshots['b']['pendingRanges']==[dict(end=6)]
    assert snapshots['d']['appliedCount']==1
    assert check('repeat preserves snapshot',201,reset=False)['tasks']==tasks
    check('stage filter',202,stage='environments/prod')
    check('group',203,targets=['projects/alpha/databaseGroups/all'])
    check('gateway',204,rest=True)
    check('file order',205,key='reordered')
    check('empty file list',206,key='empty')
    for i,key in enumerate(['gone','missing','decl'],207):
        rows=check(key,i,key=key)['tasks']
        assert all('releaseState' not in t[-1] for t in rows)
    check('approval exception',210,required=True)
    check('linked approval required',211,required=True,issue={},expect=400)
    check('linked approved',212,required=True,issue=dict(approval=dict(approvalFindingDone=True,approvalInputVersion='7')))
    check('mixed releases',213,specs=[change('a',targets=[a],release=release+'v'),
                                      change('b',targets=[b],release=release+'missing')])
    for url in urls:
        sql(url,"""INSERT INTO revision(resource_id,instance,db_name,version,payload)
            SELECT 'applied-'||v,'local','b',lpad(v::text,3,'0'),'{"type":"VERSIONED"}'
            FROM generate_series(1,6) v""")
    full=check('fully applied',214,targets=[b])['tasks'][0][-1]['releaseState']
    assert full['appliedCount']==6 and 'pendingRanges' not in full
    assert check('snapshot survives new revisions',201,reset=False)['tasks']==tasks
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
    with tempfile.TemporaryDirectory(prefix='bb-rollout-release-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='rollout-release') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/rollout-release.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/rollout-release-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
