#!/usr/bin/env python3
"""Compare plan lookup, review state, check counts and rollout summaries."""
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


def seed_plans(urls):
    seed(urls)
    for url in urls:
        sql(url,"""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','hidden','Hidden');
        UPDATE setting SET value='{"environments":[{"id":"test"},{"id":"prod"}]}' WHERE workspace='ws-a' AND name='ENVIRONMENT';
        INSERT INTO plan(project,id,creator,name,description,created_at,updated_at)
        SELECT 'alpha',i,'a@example.com','Plan '||i,'sample','2025-01-01T00:00:00Z','2025-01-02T00:00:00.123456Z'
        FROM generate_series(1,6) i;
        UPDATE plan SET deleted=true WHERE id=2;
        UPDATE plan SET config='{"specs":[{"id":"s1","changeDatabaseConfig":{"targets":["instances/local/databases/demo"],"sheetSha256":"abc","enablePriorBackup":true}},{"id":"s2","changeDatabaseConfig":{"release":"projects/alpha/releases/test"}}]}' WHERE id=3;
        UPDATE plan SET last_plan_editor='b@example.com',config='{"specs":[{"id":"s3","createDatabaseConfig":{"target":"instances/local","database":"demo","environment":"environments/prod","owner":"owner","characterSet":"UTF8"}}]}' WHERE id=4;
        UPDATE plan SET config='{"hasRollout":true}' WHERE id IN (5,6);
        INSERT INTO issue(project,id,plan_id,creator,name,status,type,payload) VALUES
        ('alpha',104,4,'a@example.com','draft','OPEN','DATABASE_CHANGE','{"draft":true}'),
        ('alpha',105,5,'a@example.com','submitted','DONE','DATABASE_CHANGE','{"approval":{"approvalFindingDone":true}}');
        INSERT INTO plan_check_run(project,id,plan_id,status,result) VALUES
        ('alpha',1,5,'DONE','{"results":[{"status":"WARNING"},{"status":"ERROR"},{"status":"WARNING"},{"status":"SUCCESS"}]}'),
        ('alpha',2,3,'FAILED','{"error":"private-result"}');
        INSERT INTO instance(workspace,resource_id,metadata) VALUES ('ws-a','local','{"engine":"POSTGRES"}');
        INSERT INTO task(project,id,plan_id,instance,environment,type,payload)
        SELECT 'alpha',i,5,'local',env,'DATABASE_UPDATE',payload::jsonb FROM (VALUES
        (1,'prod','{}'),(2,'prod','{}'),(3,'test','{}'),(4,'test','{"skipped":true}'),(5,'gone','{}'),
        (6,'test','{}'),(7,'prod','{}'),(8,'test','{}')) t(i,env,payload);
        INSERT INTO task_run(project,id,task_id,attempt,status) VALUES
        ('alpha',1,1,0,'FAILED'),('alpha',2,1,1,'DONE'),('alpha',3,2,0,'DONE'),
        ('alpha',4,3,0,'CANCELED'),('alpha',5,4,0,'FAILED'),('alpha',6,6,0,'FAILED'),
        ('alpha',7,8,0,'DONE')""")

def verify(urls,ports):
    seed_plans(urls)
    records=[]

    def check(label,i=1,*,name=None,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        name=name or f'projects/alpha/plans/{i}'
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            reply=rest_call(port,'GET','/v1/'+name,None,headers) if rest else call(port,dict(name=name),'','/bytebase.v1.PlanService/GetPlan',headers)
            assert sql(url,'SELECT count(*) FROM audit_log')=='0'
            assert 'private-result' not in json.dumps(reply)
            answers.append(reply)
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,reply=answers[0]))
        return answers[0]

    for i in range(1,7):
        assert check('get '+str(i),i)['status']==200
    check('REST rollout',5,rest=True)
    check('REST specs',3,rest=True)
    check('member',subject=USER)
    check('anonymous',subject=None)
    check('missing',99)
    check('invalid id','text')
    check('bad name',name='projects/alpha/plans')
    check('foreign',name='projects/outside/plans/1')
    check('hidden',name='projects/hidden/plans/1',subject=USER)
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
    with tempfile.TemporaryDirectory(prefix='bb-plan-read-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-read') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-read.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
