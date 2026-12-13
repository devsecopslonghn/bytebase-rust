#!/usr/bin/env python3
"""Check post-commit plan approval evaluation with real workers."""
import argparse
from contextlib import ExitStack
from verify_sessions import pg_tool
import json
import subprocess
import tempfile
import time
from pathlib import Path
from verify_login import PIN,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_org_read import OWNER
from verify_plan_read import seed_plans
from verify_plan_create import change


def conflicts(urls):
    # Block the commit between the observations and locked revalidation.
    changes=[
        ('rerun', "UPDATE plan_check_run SET updated_at=now() WHERE project='alpha' AND id=301"),
        ('version',"""UPDATE plan SET config=config||'{"approvalInputVersion":"8"}' WHERE project='alpha' AND id=302"""),
        ('decision',"""UPDATE issue SET payload='{"approval":{"approvalInputVersion":"4"}}' WHERE project='alpha' AND id=303"""),
        ('labels',"""UPDATE issue SET payload='{"labels":["edited"]}' WHERE project='alpha' AND id=304"""),
    ]
    with ExitStack() as stack:
        writers=[]
        for url in urls:
            writer=stack.enter_context(subprocess.Popen(
                [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            writer.stdin.write("SELECT pg_backend_pid();\n")
            for i in range(301,305):
                writer.stdin.write(f"SELECT pg_advisory_lock(1005,hashtext('alpha/{i}'));\n")
            writer.stdin.flush()
            pid=int(writer.stdout.readline())
            for _ in changes:
                assert writer.stdout.readline()=='\n'
            writers.append((url,pid,writer))
            sql(url,"""INSERT INTO plan(project,id,name,description,creator,config)
                SELECT 'alpha',i,'race','','a@example.com',
                '{"approvalInputVersion":"7","specs":[{"id":"s","changeDatabaseConfig":{"targets":["instances/local/databases/a"]}}]}'
                FROM generate_series(301,305) i;
                INSERT INTO issue(project,id,plan_id,creator,name,status,type)
                SELECT 'alpha',i,i,'a@example.com','race','OPEN','DATABASE_CHANGE' FROM generate_series(301,305) i;
                INSERT INTO plan_check_run(project,id,plan_id,status,result)
                SELECT 'alpha',i,i,'AVAILABLE','{"approvalInputVersion":"7"}' FROM generate_series(301,305) i""")
        # Go dispatch order is concurrent. Identify the blocked key independently.
        for url,pid,writer in writers:
            remaining=set(range(301,305))
            deadline=time.monotonic()+15
            while remaining:
                key=sql(url,f"""SELECT i FROM generate_series(301,304) i JOIN pg_locks l
                    ON l.locktype='advisory' AND l.classid=1005 AND l.objid=hashtext('alpha/'||i)::oid
                    WHERE NOT l.granted AND {pid}=ANY(pg_blocking_pids(l.pid)) LIMIT 1""")
                assert time.monotonic()<deadline,remaining
                if not key:
                    time.sleep(.05)
                    continue
                i=int(key)
                remaining.remove(i)
                sql(url,changes[i-301][1])
                writer.stdin.write(f"SELECT pg_advisory_unlock(1005,hashtext('alpha/{i}'));\n")
                writer.stdin.flush()
                assert writer.stdout.readline().strip()=='t'
            writer.communicate(timeout=5)
            assert writer.returncode==0
    for url in urls:
        deadline=time.monotonic()+10
        while sql(url,"SELECT count(*) FROM patches WHERE id=305")!='1':
            assert time.monotonic()<deadline
            time.sleep(.1)
        # Only the injected decision and label edits may patch these issues.
        assert sql(url,"SELECT string_agg(id::text,',' ORDER BY id) FROM patches WHERE id BETWEEN 301 AND 304")=='303,304'
    records=[]
    for i,(label,_) in enumerate(changes,301):
        answers=[json.loads(sql(url,f"SELECT payload FROM issue WHERE project='alpha' AND id={i}")) for url in urls]
        assert answers[0]==answers[1] and 'riskLevel' not in answers[0],(label,answers)
        records.append(dict(name='concurrent '+label,payload=answers[0]))
    return records


def verify(urls,ports):
    seed_plans(urls)
    finished=dict(approvalFindingDone=True,approvalInputVersion='7',
        approvalTemplate=dict(flow=dict(roles=['roles/owner'])))
    cases=[
        ('submitted',{},{}),
        ('version zero',{},{}),
        ('draft',{},dict(draft=True)),
        ('keep current',{},dict(approval=finished,riskLevel='HIGH')),
        ('old version',{},dict(approval=dict(finished,approvalInputVersion='6'),riskLevel='HIGH')),
        ('stale check',dict(approvalInputVersion='8'),{}),
        ('failed check',dict(specs=[change(targets=['projects/alpha/databaseGroups/gone'])]),{}),
        ('keep metadata',{},dict(labels=['red','blue'],draft=False)),
        ('missing sheet',dict(specs=[change(targets=['instances/local/databases/a'],sheetSha256='a'*64)]),{}),
        ('rollout started',dict(hasRollout=True),{}),
        ('pending',{},dict(approval=dict(approvalInputVersion='7'))),
    ]
    for url in urls:
        sql(url, "INSERT INTO setting(workspace,name,value) VALUES ('ws-a','WORKSPACE_APPROVAL','{}')")
        seed=["""INSERT INTO workspace(resource_id) VALUES ('ws-missing');
            INSERT INTO project(workspace,resource_id,name) VALUES ('ws-missing','missing','Missing');
            INSERT INTO plan(project,id,name,description,creator) VALUES ('missing',222,'Missing','','a@example.com');
            INSERT INTO issue(project,id,plan_id,name,creator,type,status) VALUES ('missing',222,222,'Missing','a@example.com','DATABASE_CHANGE','OPEN');
            INSERT INTO plan_check_run(project,id,plan_id,status) VALUES ('missing',222,222,'AVAILABLE');
            UPDATE project SET setting='{"requireIssueApproval":true}' WHERE resource_id='alpha';
            INSERT INTO db(instance,project,name) VALUES ('local','alpha','a');
            CREATE TABLE patches(id bigint,payload jsonb);
            CREATE FUNCTION trace_finding() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN INSERT INTO patches VALUES (NEW.id,NEW.payload); RETURN NEW; END $$;
            CREATE TRIGGER trace_finding AFTER UPDATE OF payload ON issue
                FOR EACH ROW EXECUTE FUNCTION trace_finding()"""]
        for i,(label,extra,payload) in enumerate(cases,201):
            version={} if i==202 else dict(approvalInputVersion='7')
            config=json.dumps(dict(version,**extra))
            seed.append(f"""INSERT INTO plan(project,id,name,description,creator,config)
                VALUES ('alpha',{i},'{label}','','a@example.com','{config}');
                INSERT INTO issue(project,id,plan_id,name,status,type,creator,payload,updated_at)
                VALUES ('alpha',{i},{i},'{label}','OPEN','DATABASE_CHANGE','a@example.com','{json.dumps(payload)}','2025-01-01');
                INSERT INTO plan_check_run(project,id,plan_id,status,result)
                VALUES ('alpha',{i},{i},'AVAILABLE','{json.dumps(version)}')""")
        sql(url,';'.join(seed))
    for url in urls:
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            if sql(url,"SELECT count(*) FROM patches WHERE id>=201")=='6':
                break
            time.sleep(.2)
        else:
            raise AssertionError(sql(url,"SELECT json_agg(p) FROM patches p"))
    records=[]
    for i,(label,_,_) in enumerate(cases,201):
        rows=[json.loads(sql(url,f"""SELECT json_build_array(i.payload,i.updated_at>'2025-01-01',r.status,
            (SELECT count(*) FROM patches WHERE id=i.id))
            FROM issue i JOIN plan_check_run r ON r.project=i.project AND i.plan_id=r.plan_id
            WHERE i.project='alpha' AND i.id={i}""")) for url in urls]
        assert rows[0]==rows[1],(label,rows)
        expected=i in (201,202,205,208,209,211)
        assert rows[0][1]==expected and rows[0][3]==int(expected),(label,rows)
        records.append(dict(name=label,state=rows[0]))
    records+=conflicts(urls)
    for url in urls:
        assert sql(url,"SELECT status FROM plan_check_run WHERE project='missing'")=='DONE'
        assert sql(url,"SELECT payload FROM issue WHERE project='missing'")=='{}'
    records.append(dict(name='missing workspace approval',payload={}))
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
    with tempfile.TemporaryDirectory(prefix='bb-plan-finding-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='plan-finding') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/plan-finding.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-finding-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
