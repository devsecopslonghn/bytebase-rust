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
    for url in urls:
        sql(url,"""UPDATE plan SET config='{}' WHERE project='alpha' AND id=1""")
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


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-specs-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
