#!/usr/bin/env python3
"""Compare metadata edits, draft synchronization and plan audit."""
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

METHOD='/bytebase.v1.PlanService/UpdatePlan'


def verify(urls,ports):
    seed_plans(urls)
    for url in urls:
        sql(url,"""INSERT INTO plan(project,id,creator,name,description,created_at,updated_at)
            VALUES ('hidden',7,'a@example.com','Plan 7','sample','2025-01-01T00:00:00Z','2025-01-02T00:00:00Z'),
                   ('hidden',8,'b@example.com','Plan 8','sample','2025-01-01T00:00:00Z','2025-01-02T00:00:00Z');
            CREATE FUNCTION simulate_submission() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.name='simulate submission' THEN RETURN NULL; END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER simulate_submission BEFORE UPDATE ON issue
            FOR EACH ROW EXECUTE FUNCTION simulate_submission()""")
    records=[]

    def check(label,i=1,*,mask='title',subject=OWNER,rest=False,title='  New title  ',enforce=False,project="alpha",**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        name=f'projects/{project}/plans/{i}'
        body=dict(name=name,title=title,**fields)
        req=dict(plan=body)
        if mask is not None:
            req['updateMask']=mask
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,f"""DELETE FROM audit_log;
                UPDATE project SET setting=setting||'{{"enforceIssueTitle":{json.dumps(enforce)}}}' WHERE resource_id='alpha';
                UPDATE plan SET name='Plan '||id,description='sample',deleted=(id=2),updated_at='2025-01-02T00:00:00Z';
                UPDATE issue SET name='Initial',description='before',status=CASE WHEN id=104 THEN 'OPEN' ELSE 'DONE' END,
                ts_vector=NULL,updated_at='2025-01-02T00:00:00Z'""")
            path='/v1/'+name+('?updateMask='+mask if mask else '')
            reply=rest_call(port,'PATCH',path,body,headers) if rest else call(port,req,'',METHOD,headers)
            audit=snapshot(url)['audit']
            plans=json.loads(sql(url,"""SELECT json_agg(json_build_array(id,name,description,deleted,last_plan_editor,updated_at>'2025-01-02T00:00:00Z') ORDER BY id) FROM plan"""))
            issues=json.loads(sql(url,"""SELECT json_agg(json_build_array(id,name,description,status,ts_vector::text,updated_at>'2025-01-02T00:00:00Z') ORDER BY id) FROM issue"""))
            assert sql(url,'SELECT count(*) FROM issue_comment')=='0'
            if reply['status']==200:
                result=reply['body']
                for entry in audit or []:
                    assert entry['response']==result
                for r in [result]+[e['response'] for e in audit or []]:
                    r['updateTime']='<updated>'
            else:
                assert not any(r[-1] for r in plans+issues)
            answers.append(dict(reply=reply,audit=audit,plans=plans,issues=issues))
        assert answers[0]==answers[1],(label,[str(x)[:1600] for x in answers])
        records.append(dict(name=label,**answers[0]))
        return answers[0]['reply']['status']

    assert check('title')==200
    check('description',mask='description',description='  text  ')
    check('delete',mask='state',state='DELETED')
    check('restore',2,mask='state',state='ACTIVE')
    check('blank',title='  ')
    check('enforced',title='  ',enforce=True)
    check('draft metadata',4,mask='title,description',description='new body')
    check('draft delete',4,mask='state',state='DELETED')
    assert check('rollback after plan update',4,title='simulate submission')==409
    assert check('creator without project role',8,project='hidden',subject=USER)==200
    assert check('noncreator without project role',7,project='hidden',subject=USER)==403
    check('outside workspace',project='outside')
    check('submitted',5,mask='title,state',state='DELETED')
    check('REST draft',4,rest=True)
    check('REST inferred',rest=True,mask=None)
    check('release',3,mask='specs')
    check('create database',4,mask='specs')
    check('rollout',5,mask='specs')
    check('member',subject=USER)
    check('anonymous',subject=None)
    check('invalid',mask='creator')
    check('missing mask',mask=None)
    check('missing',99)
    check('invalid ID','abc')
    check('length',title='é'*201)
    check('description length',mask='description',description='a'*10001)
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
    with tempfile.TemporaryDirectory(prefix='bb-plan-edit-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-edit') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-edit.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-edit-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
