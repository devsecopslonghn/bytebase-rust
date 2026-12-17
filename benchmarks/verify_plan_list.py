#!/usr/bin/env python3
"""Compare plan visibility, CEL filters and pagination against Go."""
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
from urllib.parse import urlencode


def verify(urls,ports):
    seed_plans(urls)
    for url in urls:
        sql(url,"""INSERT INTO plan(project,id,creator,name,description,created_at,updated_at,deleted,config)
        SELECT 'alpha',i,'b@example.com','Test_% '||i,'sample','2025-02-01T00:00:00Z','2025-02-01T00:00:00Z',i=9,config::jsonb FROM (VALUES
        (7,'{"specs":[{"createDatabaseConfig":{}}]}'),
        (8,'{"specs":[{"changeDatabaseConfig":{"targets":["instances/local/databases/demo"]}}]}'),
        (9,'{"specs":[{"createDatabaseConfig":{}}]}'),
        (10,'{"specs":[{"changeDatabaseConfig":{"release":"projects/alpha/releases/test"}},{"createDatabaseConfig":{}}]}')
        ) t(i,config);
        INSERT INTO task(project,id,plan_id,instance,environment,type,payload)
        VALUES ('alpha',11,6,'local','prod','DATABASE_UPDATE','{}')""")
    records=[]

    def check(label,*,parent='projects/alpha',subject=OWNER,rest=False,**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            if rest:
                reply=rest_call(port,'GET','/v1/'+parent+'/plans?'+urlencode(fields),None,headers)
            else:
                reply=call(port,dict(parent=parent,**fields),'','/bytebase.v1.PlanService/ListPlans',headers)
            assert sql(url,'SELECT count(*) FROM audit_log')=='0'
            answers.append(reply)
        assert answers[0]==answers[1],(label,[str(x)[:350] for x in answers])
        records.append(dict(name=label,reply=answers[0]))
        return answers[0]

    plans=check('list')['body']['plans']
    assert [int(p['name'].split('/')[-1]) for p in plans]==[9,6,5,4,3,2,1]
    check('member',subject=USER)
    check('hidden',parent='projects/hidden',subject=USER)
    check('anonymous',subject=None)
    check('foreign',parent='projects/outside')
    check('wildcard',parent='projects/-')
    check('bad parent',parent='alpha')
    check('negative',pageSize=-1)
    check('oversize',pageSize=2000)
    check('token',pageToken='!')
    first=check('first',pageSize=3)
    second=check('second',pageSize=3,pageToken=first['body']['nextPageToken'],rest=True)
    last=check('last',pageSize=3,pageToken=second['body']['nextPageToken'])
    assert first['body']['plans']+second['body']['plans']+last['body']['plans']==plans
    check('REST filtered',rest=True,filter='has_rollout == true')
    for f in [
        'creator == "users/a@example.com"', 'creator == "b@example.com"', 'creator == "users/"',
        'has_rollout == true', 'has_rollout == false','has_rollout == "true"',
        'has_release == true','has_release == false','has_release == 1',
        'release == "projects/alpha/releases/test"','release == "bad"',
        'title == "Plan 1"', 'title.contains("pLaN")','title.contains("_%")',
        'state == "STATE_ACTIVE" && has_rollout == true','state == "DELETED"','state == "bad"',
        'spec_type == "change_database_config"','spec_type == "create_database_config"','spec_type == "bad"',
        'create_time >= "2025-01-02T00:00:00Z"','create_time <= "2025-01-01T00:00:00Z"',
        'task_status in ["CANCELED","DONE"]','task_status in ["NOT_STARTED"]','task_status in ["SKIPPED"]',
        'task_status in ["STATUS_UNSPECIFIED"]','task_status in []','task_status in [1]',
        'title in ["a"]','creator.contains("a")','unknown == "x"','state != "ACTIVE"',
        'has_release == true || has_rollout == true',
    ]:
        check(f,filter=f)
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
    with tempfile.TemporaryDirectory(prefix='bb-plan-list-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-list') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-list.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-list-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
