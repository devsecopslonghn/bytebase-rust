#!/usr/bin/env python3
"""Compare direct issue decisions, resubmission, status batches and rollout handoff."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import tempfile

from verify_issue_edit import wait_for_rollout_activity
from verify_login import PIN, call, jwt, pg_tool, servers, sql
from verify_logout import auth_descriptor
from verify_org_read import OWNER, USER, seed
from verify_project_create import snapshot
from verify_refresh import blocked
from verify_roles import rest_call
from verify_rollout_automatic import SHA, SHEET, TARGET
from verify_task_pg import wait_for

PARENT = 'projects/alpha'
ROOT = '/bytebase.v1.IssueService/'
ROBOT = 'robot@service.bytebase.com'


def name(i):
    return f'{PARENT}/issues/{i}'


def setup(urls):
    seed(urls)
    for url in urls:
        sql(url, """UPDATE setting SET value='{"environments":[{"id":"test"},{"id":"prod"}]}' WHERE name='ENVIRONMENT';
            UPDATE project SET setting='{"requireIssueApproval":true}' WHERE resource_id='alpha'""")
        sql(url, f"""INSERT INTO instance(workspace,resource_id,environment,metadata)
            VALUES ('ws-a','columnar','test','{{"engine":"CLICKHOUSE"}}');
            INSERT INTO db(instance,project,name) VALUES ('columnar','alpha','app');
            INSERT INTO sheet_blob(sha256,content) VALUES(decode('{SHA}','hex'),'{SHEET}');
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{SHA}','hex'));
            INSERT INTO plan(project,id,creator,name,description,config)
            SELECT 'alpha',i,'b@example.com','Plan','','{{"approvalInputVersion":"7"}}'
              FROM generate_series(1,32) i;
            INSERT INTO issue(project,id,plan_id,creator,name,type,status,payload,created_at,updated_at)
            SELECT 'alpha',i,i,'b@example.com','Review','DATABASE_CHANGE','OPEN',
              '{{"approval":{{"approvalFindingDone":true,"approvalInputVersion":"7",
                "approvalTemplate":{{"flow":{{"roles":["roles/workspaceAdmin"]}}}}}}}}',
              '2026-01-01Z','2026-01-01Z' FROM generate_series(1,32) i;
            UPDATE issue SET creator='a@example.com' WHERE id IN (2,31,32);
            UPDATE plan SET last_plan_editor='a@example.com' WHERE id=3;
            UPDATE issue SET payload=payload||'{{"draft":true}}' WHERE id=4;
            UPDATE issue SET payload='{{}}' WHERE id=5;
            UPDATE issue SET payload='{{"approval":{{}}}}' WHERE id=6;
            UPDATE issue SET payload='{{"approval":{{"approvalFindingDone":true}}}}' WHERE id=7;
            UPDATE plan SET config='{{"approvalInputVersion":"8"}}' WHERE id=8;
            UPDATE issue SET payload=jsonb_set(payload,'{{approval,approvalTemplate,flow,roles}}',
                '["roles/workspaceAdmin","roles/projectOwner"]') WHERE id=9;
            UPDATE plan SET config=config||'{{"specs":[{{"id":"s","changeDatabaseConfig":{{
                "targets":["{TARGET}"],"sheetSha256":"{SHA}"}}}}]}}' WHERE id=10;
            UPDATE issue SET status='DONE' WHERE id=16;
            CREATE FUNCTION hold_decision_task() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RETURN NULL; END $$;
            CREATE TRIGGER hold_decision_task BEFORE UPDATE ON task_run FOR EACH ROW
                WHEN (NEW.status='RUNNING') EXECUTE FUNCTION hold_decision_task()""")


def state(url):
    return json.loads(sql(url, """SELECT json_build_object(
        'issues',(SELECT json_agg(json_build_array(id,status,payload,updated_at>'2026-01-01Z')
            ORDER BY id) FROM issue WHERE project='alpha'),
        'events',(SELECT json_agg(json_build_array(issue_id,creator,payload) ORDER BY issue_id,created_at)
            FROM issue_comment WHERE project='alpha'),
        'grants',(SELECT json_agg(json_build_array(id,status,payload,
            CASE WHEN expire_time='2099-01-01Z' THEN 'fixed'
                 WHEN abs(extract(epoch FROM (expire_time-updated_at))-600.5)<1 THEN 'renewed'
                 WHEN expire_time IS NULL THEN 'none' ELSE 'unexpected' END) ORDER BY id)
            FROM access_grant WHERE project='alpha'),
        'policy',(SELECT payload FROM policy WHERE workspace='ws-a' AND resource='projects/alpha'
            AND type='IAM' AND resource_type='PROJECT'),
        'tasks',(SELECT json_agg(json_build_array(plan_id,instance,db_name,type) ORDER BY plan_id)
            FROM task WHERE project='alpha'),
        'reviews',(SELECT json_agg(json_build_array(issue_id,status,attempt,payload) ORDER BY issue_id)
            FROM review_run WHERE project='alpha'))"""))


def verify(urls, ports):
    setup(urls)
    records = []

    def both(stmt):
        for url in urls:
            sql(url, stmt)

    def check(label, action, i, status=200, actor=OWNER, rest=False, race=False):
        batch = action == 'batch'
        method = 'BatchUpdateIssuesStatus' if batch else action.title() + 'Issue'
        headers = {'Authorization': 'Bearer ' + jwt(actor)} if actor else {}
        req = i if batch else dict(name=name(i), comment=label)
        results = []
        for url, port in zip(urls, ports):
            sql(url, 'DELETE FROM audit_log')
            before = state(url)
            if rest:
                path = PARENT + '/issues:batchUpdateStatus' if batch else req['name'] + ':' + action
                body = {k: v for k, v in req.items() if k not in ('name', 'parent')}
                reply = rest_call(port, 'POST', '/v1/' + path, body, headers)
            elif race:
                with subprocess.Popen([pg_tool('psql'), '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', url],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as writer:
                    if race == 'iam':
                        writer.stdin.write("""BEGIN;
                            SELECT pg_backend_pid();
                            DO $$ BEGIN PERFORM pg_advisory_xact_lock(1008,hashtext('ws-a/PROJECT/projects/alpha')); END $$;
                            UPDATE policy SET payload=jsonb_set(payload,'{bindings}',
                                (payload->'bindings')||'[{"role":"roles/external","members":["users/a@example.com"]}]')
                                WHERE workspace='ws-a' AND resource='projects/alpha' AND type='IAM';
                            SELECT 1;
                        \n""")
                    else:
                        writer.stdin.write("BEGIN; SELECT pg_backend_pid(); UPDATE issue SET payload=jsonb_set(payload,'{approval,approvalInputVersion}','\"8\"') WHERE id=11; SELECT 1;\n")
                    writer.stdin.flush()
                    pid = int(writer.stdout.readline())
                    assert writer.stdout.readline().strip() == '1'
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        pending = pool.submit(call, port, req, '', ROOT + method, headers)
                        blocked(url, pid)
                        writer.communicate('COMMIT;\n', timeout=5)
                        reply = pending.result(timeout=10)
            else:
                reply = call(port, req, '', ROOT + method, headers)
            assert reply['status'] == status, (label, reply)
            if i == 10:
                wait_for_rollout_activity(url, 10)
            after = state(url)
            audit = snapshot(url)['audit']
            if status == 200 and not batch:
                assert audit[0]['response'] == reply['body'], audit
                for obj in (reply['body'], audit[0]['response']):
                    assert obj.pop('updateTime')
            if status != 200 and not race:
                assert before == after, label
            if race == 'iam':
                assert any(b['role']=='roles/external' for b in after['policy']['bindings'])
                assert after['issues'][27][1]=='DONE'
            elif race:
                assert before['events'] == after['events']
                assert after['issues'][10][2]['approval']['approvalInputVersion'] == '8'
            results.append((reply, audit, after))
        left, right = results
        for index, key in enumerate(('reply', 'audit', 'state')):
            assert left[index] == right[index], (label, key, left[index], right[index])
        records.append(dict(name=label, reply=left[0], audit=left[1]))
        return left[2]

    check('anonymous', 'approve', 1, 401, '')
    check('missing', 'approve', 1000, 404)
    check('role denial', 'reject', 1, 403, USER)
    check('self denial', 'approve', 2, 403)
    check('last editor', 'approve', 3, 400)
    check('editor rejection', 'reject', 3)
    check('draft', 'approve', 4, 400)
    check('missing approval', 'approve', 5, 500)
    check('finding', 'approve', 6, 400)
    check('missing template', 'approve', 7, 500)
    check('stale plan', 'approve', 8, 400)
    check('not rejected', 'request', 1, 400, USER)
    check('reject', 'reject', 1, rest=True)
    check('rejected', 'approve', 1, 400)
    check('creator required', 'request', 1, 403)
    check('resubmit', 'request', 1, actor=USER, rest=True)
    check('approve', 'approve', 1, rest=True)
    check('approved', 'reject', 1, 400)
    check('changed under lock', 'approve', 11, 400, race=True)
    check('step one', 'approve', 9)
    check('wrong step', 'approve', 9, 403)
    both("""UPDATE project SET setting='{"requireIssueApproval":true,"allowSelfApproval":true,"allowLastPlanEditorApproval":true}'
        WHERE resource_id='alpha'""")
    check('second reject', 'reject', 9, actor=USER)
    check('keep earlier vote', 'request', 9, actor=USER)
    check('step two', 'approve', 9, actor=USER)
    approved = check('rollout after vote', 'approve', 10)
    assert approved['tasks'] == [[10, 'columnar', 'app', 'DATABASE_MIGRATE']]

    def batch(ids, status='CANCELED'):
        return dict(parent=PARENT, issues=[name(i) for i in ids], status=status, reason='lifecycle')

    check('batch denial', 'batch', batch([12]), 403, ROBOT)
    check('batch draft', 'batch', batch([12, 4]), 400)
    check('batch done', 'batch', batch([12, 16]), 400)
    check('batch absent', 'batch', batch([12, 101]), 400)
    both("""CREATE FUNCTION stop_issue_write() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'fixture issue failure'; END $$;
        CREATE TRIGGER stop_issue_write BEFORE UPDATE ON issue FOR EACH ROW
            WHEN (NEW.id=15) EXECUTE FUNCTION stop_issue_write()""")
    check('failed approval write', 'approve', 15, 500)
    check('atomic status rollback', 'batch', batch([14, 15]), 500)
    both("""CREATE TRIGGER drop_event BEFORE INSERT ON issue_comment FOR EACH ROW
        WHEN (NEW.issue_id=17) EXECUTE FUNCTION stop_issue_write()""")
    committed = check('postcommit event failure', 'reject', 17)
    assert committed['issues'][16][2]['approval']['approvers'][0]['status']=='REJECTED'
    assert not any(e[0]==17 for e in committed['events'])
    check('empty batch', 'batch', batch([]), 500)
    check('mixed parents', 'batch', dict(batch([12]), issues=[name(12),'projects/archived/issues/1']), 400)
    check('deduplicated', 'batch', batch([13, 12, 13]), rest=True)
    check('reopen', 'batch', batch([12], 'OPEN'))
    check('finish', 'batch', batch([12, 13], 'DONE'))
    both("""UPDATE issue SET plan_id=NULL,type='ACCESS_GRANT',
            payload=payload||jsonb_build_object('accessGrantId','grant-'||id) WHERE (id BETWEEN 18 AND 23 AND id<>20) OR id=29;
        INSERT INTO access_grant(id,project,creator,status,expire_time,payload)
            SELECT 'grant-'||id,'alpha','b@example.com','PENDING',
            CASE WHEN id=19 THEN '2099-01-01Z'::timestamptz ELSE NULL END,
            jsonb_build_object('issueId',id::text) ||
            CASE WHEN id=19 THEN '{}'::jsonb ELSE '{"requestedDuration":"600.500s"}'::jsonb END
            FROM issue WHERE id BETWEEN 18 AND 23 AND id<>20;
        CREATE TRIGGER fail_activation BEFORE UPDATE ON access_grant FOR EACH ROW
            WHEN (NEW.id='grant-21') EXECUTE FUNCTION stop_issue_write();
        CREATE TRIGGER fail_close BEFORE UPDATE ON issue FOR EACH ROW
            WHEN (NEW.id=22 AND NEW.status='DONE') EXECUTE FUNCTION stop_issue_write();
        UPDATE issue SET plan_id=NULL,type='ROLE_GRANT', payload=payload||jsonb_build_object(
            'roleGrant',jsonb_build_object('role','roles/projectViewer','user',
                CASE WHEN id=26 THEN 'users/nobody@example.com' ELSE 'users/b@example.com' END,
                'condition',jsonb_build_object('expression',CASE WHEN id=27 THEN 'false' ELSE 'true' END)))
            WHERE id BETWEEN 24 AND 28""")
    check('access denial', 'approve', 18, 403, USER)
    access = check('access refresh', 'approve', 18, rest=True)
    assert access['issues'][17][1]=='DONE' and access['grants'][0][1::2]==['ACTIVE','renewed']
    assert check('absolute expiry', 'approve', 19)['grants'][1][3]=='fixed'
    for i, label in [(29,'missing grant'),(21,'failed activation'),(22,'failed close')]:
        partial = check(label, 'approve', i)
        assert partial['issues'][i-1][1]=='OPEN'
        assert partial['issues'][i-1][2]['approval']['approvers'][0]['status']=='APPROVED'
    assert [row[1] for row in partial['grants'][2:4]]==['PENDING','ACTIVE']
    assert check('access rejected', 'reject', 23)['grants'][4][1]=='PENDING'
    check('role grant denial', 'approve', 24, 403, USER)
    created = check('new role binding', 'approve', 24)
    assert created['issues'][23][1]=='DONE'
    assert created['policy']['bindings'][-1]['condition']['description']=='#24'
    merged = check('matching role binding', 'approve', 25)
    assert merged['policy']['bindings'][-1]['members']==['users/b@example.com']*2
    assert check('missing role principal', 'approve', 26)['issues'][25][1]=='OPEN'
    split = check('different role condition', 'approve', 27)
    assert split['policy']['bindings'][-1]['condition']['description']=='#27'
    check('preserve concurrent policy patch', 'approve', 28, race='iam')
    return records


def cancel_approved(urls, ports, root):
    """Follow a final vote through automatic rollout to a real blocked PostgreSQL update."""
    from contextlib import ExitStack
    import hashlib
    from verify_pg_preview import target
    from verify_task_pg import seed as seed_pg
    from verify_task_pg_retry import hold
    from verify_task_run_cancel import METHOD
    script = 'UPDATE public.accounts SET balance=18 WHERE id=1;'
    sha = hashlib.sha256(script.encode()).hexdigest()
    results = []
    with ExitStack() as stack:
        for index, (url, port) in enumerate(zip(urls, ports)):
            folder = root / str(index)
            folder.mkdir()
            number = stack.enter_context(target(folder))
            managed = f'postgresql://preview@/alpha?host={folder}&port={number}'
            sql(managed, 'CREATE TABLE accounts(id integer PRIMARY KEY,balance integer); INSERT INTO accounts VALUES(1,42)')
            seed_pg(url, number)
            sql(url, f"""DROP TRIGGER hold_decision_task ON task_run;
                INSERT INTO sheet_blob(sha256,content) VALUES(decode('{sha}','hex'),'{script}');
                INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{sha}','hex'));
                UPDATE plan SET config=config||'{{"specs":[{{"id":"s","changeDatabaseConfig":{{
                    "targets":["instances/local/databases/alpha"],"sheetSha256":"{sha}"}}}}]}}' WHERE id=20;
                INSERT INTO review_run(project,issue_id,status,payload)
                    VALUES ('alpha',20,'DONE','{{"approvalInputVersion":"7"}}')""")
            lock = hold(stack, managed)
            headers = {'Authorization': 'Bearer ' + jwt(OWNER)}
            vote = call(port, dict(name=name(20), comment='launch'), '', ROOT + 'ApproveIssue', headers)
            assert vote['status'] == 200, vote
            wait_for(url, """SELECT count(*) FROM task_run r JOIN task t ON t.project=r.project AND t.id=r.task_id
                WHERE t.plan_id=20 AND r.status='RUNNING'""", '1')
            task, run = sql(url, """SELECT t.id,r.id FROM task t JOIN task_run r ON t.project=r.project AND t.id=r.task_id
                WHERE t.plan_id=20""").split('|')
            wait_for(managed, f"""SELECT count(*) FROM pg_stat_activity
                WHERE application_name='bytebase-taskrun-{run}' AND wait_event_type='Lock'""", '1')
            prefix = PARENT + '/plans/20/rollout/stages/prod/tasks/'
            req = dict(parent=prefix + '-', taskRuns=[prefix + task + '/taskRuns/' + run])
            canceled = call(port, req, '', METHOD, headers)
            assert canceled['status'] == 200, canceled
            wait_for(url, f'SELECT status FROM task_run WHERE id={run}', 'CANCELED')
            wait_for(managed, f"SELECT count(*) FROM pg_stat_activity WHERE application_name='bytebase-taskrun-{run}'", '0')
            lock.communicate('ROLLBACK;\n', timeout=5)
            assert lock.returncode == 0 and sql(managed, 'SELECT balance FROM accounts') == '42'
            audit = snapshot(url)['audit']
            assert len(audit) == 2 and audit[0]['response'] == vote['body']
            for obj in [vote['body'], audit[0]['response']]:
                assert obj.pop('updateTime')
            logs = json.loads(sql(url, f"""SELECT json_agg(payload-'replicaId' ORDER BY created_at)
                FROM task_run_log WHERE task_run_id={run}"""))
            results.append(dict(name='cancel approved migration', vote=vote, cancel=canceled, logs=logs, audit=audit))
    assert results[0] == results[1], results
    return results[0]


def main():
    parser = argparse.ArgumentParser()
    for key in ('source', 'go-binary', 'binary'):
        parser.add_argument('--' + key, required=True, type=Path)
    args = parser.parse_args()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=args.source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=args.source, check=True)
    with tempfile.TemporaryDirectory(prefix='bb-votes-') as tmp:
        root = Path(tmp)
        with servers(root, args.go_binary.resolve(), args.binary.resolve(), prefix='issue-decisions') as (urls, go, rust):
            records = verify(urls, [go, rust])
            descriptor = auth_descriptor(args.source.resolve(), 'go', root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent / 'connect-web-client/issue-decisions.mjs',
                f'http://127.0.0.1:{go}', f'http://127.0.0.1:{rust}', descriptor], input=jwt(), text=True))
            assert state(urls[0]) == state(urls[1])
            records.append(cancel_approved(urls, [go,rust], root))
    summary = dict(source=PIN, cases=len(records), web_calls=len(web), status='passed', services_cleaned=True)
    Path('benchmarks/results/issue-decisions-cases.json').write_text(
        json.dumps(dict(summary=summary, cases=records, web=web), indent=2) + '\n')
    print(summary)


if __name__ == '__main__':
    main()
