#!/usr/bin/env python3
"""Compare plan check cancellation, audit, stale updates and replica signals."""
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
from verify_sessions import pg_tool
from verify_refresh import blocked
from concurrent.futures import ThreadPoolExecutor
import os
import re

METHOD='/bytebase.v1.PlanService/CancelPlanCheckRun'
NAME='projects/alpha/plans/5/planCheckRun'


def attempt(url,port,name,subject,rest,stale,project):
    headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}

    def cancel():
        if rest:
            return rest_call(port,'POST','/v1/'+name+':cancel',{},headers)
        return call(port,dict(name=name),'',METHOD,headers)

    with ThreadPoolExecutor(1) as pool, subprocess.Popen(
        [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
        text=True,env=dict(os.environ,LC_ALL='C'),
    ) as listener:
        listener.stdin.write("LISTEN bytebase_signal;\n")
        if stale:
            listener.stdin.write("""BEGIN; UPDATE plan_check_run SET result='{"approvalInputVersion":"8"}' WHERE project='alpha' AND id=1;\n""")
        listener.stdin.write("SELECT pg_backend_pid();\n")
        listener.stdin.flush()
        pid=int(listener.stdout.readline())
        if stale:
            future=pool.submit(cancel)
            blocked(url,pid)
            listener.stdin.write("COMMIT;\n")
            listener.stdin.flush()
            reply=future.result(timeout=10)
        else:
            reply=cancel()
        output,_=listener.communicate("SELECT 1;\n",timeout=5)
        assert listener.returncode==0,output
        signals=[json.loads(m) for m in re.findall(r'payload "({.*})"',output)]
    return dict(reply=reply,signals=signals,audit=snapshot(url)['audit'],
        row=json.loads(sql(url,f"""SELECT json_build_array(status,result,updated_at>'2025-01-01T00:00:00Z') FROM plan_check_run WHERE project='{project}' AND id=1""")))


def verify(urls,ports):
    seed_plans(urls)
    # Keep AVAILABLE out of the scheduler's active-project queue.
    for url in urls:
        sql(url,"""INSERT INTO plan(project,id,creator,name,description)
            VALUES ('archived',5,'a@example.com','Archive','');
            INSERT INTO plan_check_run(project,id,plan_id,status)
            VALUES ('archived',1,5,'AVAILABLE')""")
    records=[]

    def check(label,*,name=NAME,subject=OWNER,status='RUNNING',version=7,rest=False,stale=False):
        project='archived' if status=='AVAILABLE' else 'alpha'
        if project=='archived':
            name=NAME.replace('alpha',project)
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,f"""DELETE FROM audit_log;
              UPDATE plan_check_run SET status='{status}',updated_at='2025-01-01T00:00:00Z',
              result='{{"approvalInputVersion":"{version}"}}' WHERE project='{project}' AND id=1""")
            answers.append(attempt(url,port,name,subject,rest,stale,project))
        assert answers[0]==answers[1],(label,answers)
        answer=answers[0]
        records.append(dict(name=label,**answer))
        if answer['reply']['status']==200:
            expected=dict(type='CANCEL_PLAN_CHECK_RUN',project=project,uid='1')
            if version:
                expected['approvalInputVersion']=str(version)
            assert answer['signals']==[expected] and answer['row'][0]=='CANCELED',answer
        else:
            assert not answer['signals'] and answer['row'][0]==status,answer
        return answer['reply']

    assert check('running')['status']==200
    assert check('available',status='AVAILABLE',version=0)['status']==200
    assert check('REST',rest=True)['status']==200
    for status in ['FAILED','DONE','CANCELED']:
        check(status,status=status)
    check('missing',name=NAME.replace('/5/','/6/'))
    check('foreign',name=NAME.replace('alpha','outside'))
    check('invalid',name=NAME.replace('/5/','/test/'))
    check('bad suffix',name=NAME[:-1])
    check('anonymous',subject=None)
    check('member',subject=USER)
    check('hidden',subject=USER,name=NAME.replace('alpha','hidden'))
    assert check('concurrent change',stale=True)['body']['code']=='failed_precondition'
    for url in urls:
        sql(url,"UPDATE plan_check_run SET status='DONE' WHERE project='alpha' AND id=1")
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
    with tempfile.TemporaryDirectory(prefix='bb-plan-check-cancel-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-check-cancel') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-check-cancel.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-check-cancel-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
