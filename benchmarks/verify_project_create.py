#!/usr/bin/env python3
"""Compare CreateProject and its committed rows with the pinned Go server."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import tempfile
from verify_logout import auth_descriptor
from verify_login import PIN, call, jwt, servers, sql

METHOD='/bytebase.v1.ProjectService/CreateProject'


def snapshot(url):
    state=json.loads(sql(url,"""SELECT json_build_object(
        'projects',(SELECT json_agg(json_build_array(resource_id,name,setting,deleted) ORDER BY resource_id)
            FROM project WHERE workspace='ws-a'),
        'policies',(SELECT json_agg(json_build_array(resource,payload,enforce,inherit_from_parent) ORDER BY resource)
            FROM policy WHERE workspace='ws-a' AND resource_type='PROJECT'),
        'audit',(SELECT json_agg(payload - 'latency' - 'requestMetadata' ORDER BY created_at)
            FROM audit_log WHERE workspace='ws-a'))"""))
    for entry in state['audit'] or []:
        for key in ['request','response']:
            if key in entry:
                entry[key]=json.loads(entry[key])
    assert 'hidden-fixture' not in json.dumps(state)
    return state


def verify(urls,ports):
    records=[]
    def mutate(statement):
        for url in urls:
            sql(url,statement)
    def compare(name,project_id,project,status=200,rest=False,subject='a@example.com',count=1):
        def request(port):
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            path='/v1/projects?projectId='+project_id if rest else METHOD
            body=project if rest else dict(projectId=project_id,project=project)
            return call(port,body,'',path,headers)
        mutate("DELETE FROM audit_log")
        results=[]
        for port in ports:
            with ThreadPoolExecutor(max_workers=count) as executor:
                responses=list(executor.map(request,[port]*count))
            results.append(sorted(responses,key=lambda r:r['status']))
        assert results[0]==results[1] and results[0][0]['status']==status,(name,*(str(r)[:540] for r in results))
        if count>1:
            assert [r['status'] for r in results[0]]==[200]+[409]*(count-1)
        left,right=map(snapshot,urls)
        for key in left:
            if key=='audit' and count>1:
                for state in [left,right]:
                    state[key].sort(key=lambda a:a.get('status',{}).get('code',0))
            assert left[key]==right[key],(name,key,str(left[key])[-780:],str(right[key])[-780:])
        records.append(dict(name=name,status=status,calls=count,audits=len(left['audit'] or []),
                            projects=len(left['projects'] or []),policies=len(left['policies'] or []),body=results[0][0]['body']))
        return left

    compare('anonymous','anon',{},401,subject='')
    compare('role-denied','deny',{},403,subject='robot@service.bytebase.com')
    compare('no-project','empty',None,500)
    compare('bad-id','Bad',{},400)
    compare('reserved','default',{},400)
    compare('reserved-prefix','default-test',{},400)
    compare('bad-key','badkey',{'labels':{'123':'a'}},400)
    compare('bad-value','badvalue',{'labels':{'key':'two words'}},400)
    compare('too-many','many',{'labels':{f'key{i}':'a' for i in range(65)}},400)
    compare('color','color',{'issueLabels':[{'value':'blue','color':{'blue':1,'alpha':0.5}}]},400)
    compare('title','long',{'title':'a'*201},400)
    first=compare('single-char','a',{'title':'Demo'})
    assert first['policies'][0][1]['bindings'][0]['role']=='roles/projectOwner'
    compare('duplicate','a',{},409)
    rich={'title':'Synthetic','state':'DELETED','enforceIssueTitle':True,'enforceSqlReview':True,
          'labels':{'team':'Blue'},'dataClassificationConfigId':'mine','allowSelfApproval':True,
          'issueLabels':[{'value':'blue','color':{'blue':1,'alpha':1}}],'forceIssueLabels':True,
          'webhooks':[{'title':'Test','url':'https://example.invalid/hidden-fixture'}],
          'executionRetryPolicy':{'maximumRetries':3},'ciSamplingSize':7,'requirePlanCheckNoError':True}
    compare('mapping','new-project',rich)
    compare('rest','from-rest',rich,rest=True)
    compare('rest-conflict','from-rest',{},409,rest=True)
    mutate("""CREATE FUNCTION fail_owner() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN IF NEW.resource='projects/rollback' THEN RAISE EXCEPTION 'fixture rollback'; END IF; RETURN NEW; END $$;
        CREATE TRIGGER fail_owner BEFORE INSERT ON policy FOR EACH ROW EXECUTE FUNCTION fail_owner()""")
    state=compare('rollback','rollback',{},500)
    assert 'projects/rollback' not in json.dumps(state['policies'])
    assert not any(row[0]=='rollback' for row in state['projects'])
    state=compare('contention','shared',{'title':'Shared'},count=6)
    mutate("""INSERT INTO setting(workspace,name,value) VALUES ('ws-a','DATA_CLASSIFICATION',
        '{"configs":[{"id":"first"},{"id":"second"}]}')""")
    state=compare('classification','classification',{'dataClassificationConfigId':'mine'})
    assert next(row[2] for row in state['projects'] if row[0]=='classification')['dataClassificationConfigId']=='first'
    return records,state


def restore_tests(urls,ports):
    records=[]
    def mutate(statement):
        for url in urls:
            sql(url,statement)

    mutate("""INSERT INTO workspace(resource_id) VALUES ('restore-outside');
        INSERT INTO project(resource_id,name,workspace,deleted,setting) VALUES
        ('outside','Outside','restore-outside',true,'{}'),
        ('archived','Archived','ws-a',true,'{"allowRequestRole":true}'),
        ('restored','Rest','ws-a',true,'{}'),('failure','Error','ws-a',true,'{}'),
        ('busy','Concurrent','ws-a',true,'{}'),('limited','Granted','ws-a',true,'{}');
        INSERT INTO role(workspace,resource_id,name,description,permissions) VALUES
        ('ws-a','restore-role','Restore','','{"permissions":["bb.projects.undelete"]}');
        INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
        ('ws-a','PROJECT','projects/limited','IAM','{"bindings":[{"role":"roles/restore-role","members":["serviceAccounts/robot@service.bytebase.com"]}]}');
        CREATE FUNCTION fail_restore() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN IF NEW.resource_id='failure' THEN RAISE EXCEPTION 'fixture update failure'; END IF; RETURN NEW; END $$;
        CREATE TRIGGER fail_restore BEFORE UPDATE ON project FOR EACH ROW EXECUTE FUNCTION fail_restore()""")

    def compare(name,resource,status=200,rest=False,subject='a@example.com',count=1):
        mutate("DELETE FROM audit_log")
        def request(port):
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            path='/v1/'+resource+':undelete' if rest else '/bytebase.v1.ProjectService/UndeleteProject'
            body={'name':'projects/outside' if rest else resource}
            return call(port,body,'',path,headers)
        results=[]
        for port in ports:
            with ThreadPoolExecutor(max_workers=count) as executor:
                results.append(list(executor.map(request,[port]*count)))
        assert results[0]==results[1] and all(r['status']==status for r in results[0]),(name,*(str(v)[:520] for v in results))
        left,right=map(snapshot,urls)
        for key in left:
            assert left[key]==right[key],(name,key,str(left[key])[-620:],str(right[key])[-620:])
        if status==200:
            assert results[0][0]['body']['state']=='ACTIVE'
            assert results[0][0]['body']['name']==resource
            assert len(left['audit'])==count
        for url in urls:
            assert sql(url,"SELECT deleted FROM project WHERE resource_id='outside'")=='t'
        records.append(dict(name=name,status=status,calls=count,audits=len(left['audit'] or []),body=results[0][0]['body']))

    compare('anonymous','projects/archived',401,subject='')
    compare('denied','projects/archived',403,subject='robot@service.bytebase.com')
    compare('project-grant','projects/limited',subject='robot@service.bytebase.com')
    compare('workspace-isolation','projects/outside',404)
    compare('missing','projects/missing',404)
    compare('malformed','bad',400)
    compare('archived','projects/archived')
    compare('active','projects/archived')
    compare('rest-path-wins','projects/restored',rest=True)
    compare('failure','projects/failure',500)
    compare('contention','projects/busy',count=6)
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
    with tempfile.TemporaryDirectory(prefix='bb-create-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='project-create') as (urls,port,rust):
            records,state=verify(urls,[port,rust])
            for url in urls:
                sql(url,"""INSERT INTO project(workspace,resource_id,name,deleted) VALUES
                    ('ws-a','restore-json','Archived',true),('ws-a','restore-binary','Archived',true)""")
            desc=auth_descriptor(source,args.go,root)
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/project-create.mjs',
                f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
            left,right=map(snapshot,urls)
            assert left==right
            state=left
            restore=restore_tests(urls,[port,rust])
    dest=Path('benchmarks/results')
    (dest/'project-create-cases.json').write_text(json.dumps(dict(cases=records,state=state,web=web),indent=2)+'\n')
    (dest/'project-create-restore.json').write_text(json.dumps(restore,indent=2)+'\n')
    summary=dict(restore_cases=len(restore),restore_calls=sum(r['calls'] for r in restore),source=PIN,web_calls=len(web)*2,cases=len(records),calls=sum(r['calls'] for r in records),status='passed',services_cleaned=True)
    (dest/'project-create-summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
