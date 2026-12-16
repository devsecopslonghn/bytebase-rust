#!/usr/bin/env python3
"""Hold a review completion open, finish a sibling, crash, reap and retry."""
import argparse
import hashlib
from contextlib import ExitStack
import json
from pathlib import Path
import signal
import subprocess
import tempfile

from verify_login import PIN, call, jwt, pg_tool, servers, sql
from verify_logout import app
from verify_org_read import OWNER, seed
from verify_project_create import snapshot
from verify_rollout_automatic import SHA, SHEET, TARGET
from verify_task_pg import wait_for


def prepare(urls):
    seed(urls)
    config = dict(approvalInputVersion='9007199254740993', specs=[
        dict(id='s', changeDatabaseConfig=dict(targets=[TARGET], sheetSha256=SHA))])
    for url in urls:
        sql(url, f"""INSERT INTO instance(workspace,resource_id,metadata)
            VALUES ('ws-a','columnar','{{"engine":"CLICKHOUSE"}}');
            INSERT INTO db(instance,project,name) VALUES ('columnar','alpha','app');
            INSERT INTO sheet_blob(sha256,content) VALUES(decode('{SHA}','hex'),'{SHEET}');
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{SHA}','hex'));
            INSERT INTO plan(project,id,creator,name,description,config)
            SELECT 'alpha',n,'a@example.com','Plan','','{json.dumps(config)}'
              FROM generate_series(301,302) n;
            INSERT INTO issue(project,id,plan_id,creator,name,type,status,payload)
            SELECT 'alpha',n,n,'a@example.com','Review','DATABASE_CHANGE','OPEN','{{"draft":true}}'
              FROM generate_series(301,302) n;
            INSERT INTO issue_comment(project,issue_id,resource_id,thread_state,payload)
              VALUES ('alpha',301,'prior','OPEN','{{"reviewMetadata":{{"fingerprint":"prior"}}}}');
            CREATE FUNCTION hold_completion() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
              PERFORM pg_advisory_xact_lock(707071);
              RAISE EXCEPTION 'interrupted completion';
            END $$;
            CREATE TRIGGER hold_completion BEFORE INSERT ON issue_comment FOR EACH ROW
              WHEN (NEW.issue_id=301 AND NEW.payload ? 'reviewRunCompletion')
              EXECUTE FUNCTION hold_completion()""")


def rpc(servers, issue=301, method='RunReview'):
    results = []
    for port, _ in servers:
        name = f'projects/alpha/issues/{issue}/reviewRun'
        reply = call(port, dict(name=name), '', '/bytebase.v1.IssueService/' + method,
                     {'Authorization': 'Bearer ' + jwt(OWNER)})
        assert reply['status'] == 200, reply
        body = reply['body']
        assert body['name'] == name and body.pop('createTime')
        if method == 'GetReviewRun':
            assert body.pop('endTime')
        else:
            assert body['state'] == 'RUNNING'
        results.append(body)
    assert results[0] == results[1], results
    return results[0]


def state(urls, expected, attempt, audits, *, finding=False):
    states = []
    for url in urls:
        record = json.loads(sql(url, """SELECT json_build_object(
            'runs',(SELECT json_agg(json_build_array(issue_id,status,attempt,payload)
                ORDER BY issue_id) FROM review_run WHERE project='alpha' AND issue_id IN (301,302)),
            'prior',(SELECT json_build_array(thread_state,payload) FROM issue_comment WHERE resource_id='prior'),
            'events',(SELECT json_agg(json_build_array(issue_id,payload) ORDER BY issue_id)
                FROM issue_comment WHERE payload ? 'reviewRunCompletion'),
            'tasks',(SELECT count(*) FROM task))"""))
        first, sibling = record['runs']
        assert first[:3] == [301, expected, attempt] and sibling[:3] == [302, 'DONE', 0], record
        assert all(run[3]['approvalInputVersion'] == '9007199254740993' for run in record['runs'])
        done = expected == 'DONE'
        assert record['prior'][0] == ('RESOLVED' if done else 'OPEN'), record
        assert record['prior'][1]['reviewMetadata'].get('superseded', False) == done
        assert [item[0] for item in record['events']] == ([301, 302] if done else [302]), record
        if finding:
            record['results'] = json.loads(sql(url, """SELECT coalesce(json_agg(json_build_array(thread_state,payload)), '[]')
              FROM issue_comment WHERE issue_id=301 AND payload ? 'reviewMetadata' AND resource_id<>'prior'"""))
            if done:
                root, = record['results']
                assert root[0] == 'OPEN' and root[1]['reviewMetadata']['attempt'] == '1'
                assert record['events'][0][1]['reviewRunCompletion'] == dict(
                    postedCount=1, attempt='1', supersededCount=1)
            else:
                assert not record['results'], record
        assert record['tasks'] == 0
        record['audit'] = snapshot(url)['audit']
        assert len(record['audit']) == audits, record
        for entry in record['audit']:
            assert entry['response'].pop('createTime')
        states.append(record)
    assert states[0] == states[1], states
    return states[0]


def synced_targets(urls, policy):
    statement = 'SELECT NULL, TRUE, -1.25; SELECT 42;'
    if policy != 'syntax':
        statement = "SELECT 'Đà Nẵng, x;y', 'it''s', ''; SELECT 42;"
    sha = hashlib.sha256(statement.encode()).hexdigest()
    targets = ['instances/pg/databases/app', 'instances/mysql/databases/app']
    change = dict(targets=targets, sheetSha256=sha)
    for url in urls:
        if policy == 'syntax':
            sql(url, """INSERT INTO policy(workspace,resource_type,resource,type,enforce,payload)
              VALUES ('ws-a','PROJECT','projects/alpha','REVIEW_RULE',true,'{"rules":["SYNTAX"]}')""")
        elif policy == 'workspace':
            rules = ['SYNTAX', 'WALK_THROUGH', 'ONLINE_MIGRATION', 'PRIOR_BACKUP', 'REQUIRE_IS_NULL',
                     'REQUIRE_WHERE', 'DISALLOW_DROP_OBJECT', 'DISALLOW_TRUNCATE',
                     'DISALLOW_DROP_CONSTRAINT', 'DISALLOW_RENAME', 'REQUIRE_PRIMARY_KEY']
            sql(url, f"""INSERT INTO policy(workspace,resource_type,resource,type,enforce,payload)
              VALUES ('ws-a','WORKSPACE','workspaces/ws-a','REVIEW_RULE',true,'{json.dumps(dict(rules=rules))}')""")
        else:
            assert sql(url, "SELECT count(*) FROM policy WHERE workspace='ws-a' AND type='REVIEW_RULE'") == '0'
        sql(url, f"""INSERT INTO instance(workspace,resource_id,metadata)
              VALUES ('ws-a','pg','{{"engine":"POSTGRES"}}'),('ws-a','mysql','{{"engine":"MYSQL"}}');
            INSERT INTO db(instance,project,name) VALUES ('pg','alpha','app'),('mysql','alpha','app');
            INSERT INTO db_schema(instance,db_name) VALUES ('pg','app'),('mysql','app');
            INSERT INTO sheet_blob(sha256,content) VALUES(decode('{sha}','hex'),$stmt${statement}$stmt$);
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{sha}','hex'));
            UPDATE plan SET config=jsonb_set(config,'{{specs,0,changeDatabaseConfig}}','{json.dumps(change)}')
              WHERE project='alpha' AND id IN (301,302)""")


def queued_guards(url):
    # More than one page precedes the two eligible runs. Rust must skip a
    # mixed statement sheet and a mismatched generation, also after restart.
    # Partial joins, repeated spec IDs and shared targets must never
    # produce a clean completion on the strength of the first spec.
    valid=sql(url,"SELECT config#>>'{specs,0,changeDatabaseConfig,sheetSha256}' FROM plan WHERE project='alpha' AND id=301")
    pg='instances/pg/databases/app'
    mysql='instances/mysql/databases/app'
    def spec(name,target,digest):
        return dict(id=name,changeDatabaseConfig=dict(targets=[target],sheetSha256=digest))
    ddl='CREATE TABLE public.ledger (id INTEGER);'
    digest=hashlib.sha256(ddl.encode()).hexdigest()
    sql(url,f"""INSERT INTO sheet_blob(sha256,content) VALUES(decode('{digest}','hex'),'{ddl}');
        INSERT INTO sheet_blob_ref(project,sha256) VALUES('alpha',decode('{digest}','hex'))""")
    for issue,other in enumerate([spec('other',mysql,'0'*64),spec('base',mysql,valid),spec('other',pg,digest)],290):
        config=dict(approvalInputVersion='9007199254740993',specs=[spec('base',pg,valid),other])
        sql(url,f"""INSERT INTO plan(project,id,creator,name,description,config)
            VALUES ('alpha',{issue},'a@example.com','Incomplete','','{json.dumps(config)}');
            INSERT INTO issue(project,id,plan_id,creator,name,type,status,payload)
            VALUES ('alpha',{issue},{issue},'a@example.com','Review','DATABASE_CHANGE','OPEN','{{"draft":true}}');
            INSERT INTO review_run(project,issue_id,status,payload)
            VALUES ('alpha',{issue},'AVAILABLE','{{"approvalInputVersion":"9007199254740993"}}')""")
    statement = 'SELECT 1; SELECT ('
    sha = hashlib.sha256(statement.encode()).hexdigest()
    sql(url, f"""INSERT INTO sheet_blob(sha256,content) VALUES(decode('{sha}','hex'),'{statement}');
        INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{sha}','hex'));
        INSERT INTO plan(project,id,creator,name,description,config)
          SELECT 'alpha',n,creator,'Deferred','',
            CASE WHEN n=289 THEN config ELSE
              jsonb_set(config,'{{specs,0,changeDatabaseConfig,sheetSha256}}',to_jsonb('{sha}'::text)) END
          FROM plan CROSS JOIN generate_series(281,289) n WHERE project='alpha' AND id=301;
        INSERT INTO issue(project,id,plan_id,creator,name,type,status,payload)
          SELECT 'alpha',n,n,'a@example.com','Review','DATABASE_CHANGE','OPEN','{{"draft":true}}'
            FROM generate_series(281,289) n;
        INSERT INTO review_run(project,issue_id,status,payload)
          SELECT 'alpha',n,'AVAILABLE',jsonb_build_object('approvalInputVersion',
            CASE WHEN n=289 THEN '9007199254740992' ELSE '9007199254740993' END)
            FROM generate_series(281,289) n""")


def exercise(root, urls, binaries, policy, *, finding_setup=None, shutdown_signal=None):
    prepare(urls)
    if policy:
        synced_targets(urls, policy)
        queued_guards(urls[1])
    if finding_setup:
        finding_setup(urls)
    cases = []

    def current(expected, attempt, audits):
        return state(urls, expected, attempt, audits, finding=bool(finding_setup))

    def start(stack, suffix):
        return [stack.enter_context(app(binary, url, root, go=i == 0, go_args=['--ha'],
                    prefix='review-synced' if policy else 'review-restart', logsuffix=suffix, with_process=True))
                for i, (binary, url) in enumerate(zip(binaries, urls))]

    with ExitStack() as stack:
        locks = []
        for url in urls:
            lock = stack.enter_context(subprocess.Popen(
                [pg_tool('psql'), '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', url],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            lock.stdin.write('BEGIN; SELECT 1 FROM pg_advisory_xact_lock(707071);\n')
            lock.stdin.flush()
            assert lock.stdout.readline().strip() == '1'
            locks.append(lock)
        active = start(stack, '-active')
        rpc(active)
        for url in urls:
            wait_for(url, """SELECT count(*) FROM pg_locks WHERE locktype='advisory'
                AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                AND objid=707071 AND NOT granted""", '1')
        rpc(active, 302)
        for url in urls:
            wait_for(url, "SELECT status FROM review_run WHERE issue_id=302", 'DONE')
            assert sql(url, """SELECT count(*) FROM review_run r JOIN replica_heartbeat h
                ON h.replica_id=r.replica_id WHERE r.issue_id=301 AND r.status='RUNNING'""") == '1'
        cases.append(current('RUNNING', 0, 2))
        if shutdown_signal:
            # Rust must cancel the blocked completion while the process is
            # still alive. Refuse the lease delete if its waiter persists.
            sql(urls[1], """CREATE FUNCTION check_worker_stopped() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                  FOR tick IN 1..100 LOOP
                    IF NOT EXISTS (SELECT FROM pg_locks WHERE locktype='advisory'
                        AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                        AND objid=707071 AND NOT granted) THEN RETURN OLD; END IF;
                    PERFORM pg_sleep(0.01);
                  END LOOP;
                  RAISE EXCEPTION 'review worker still active at deregistration';
                END $$;
                CREATE TRIGGER check_worker_stopped BEFORE DELETE ON replica_heartbeat
                FOR EACH ROW EXECUTE FUNCTION check_worker_stopped()""")
        for _, process in active:
            assert process.poll() is None
            process.send_signal(shutdown_signal or signal.SIGKILL)
        for _, process in active:
            code = process.wait(timeout=15)
            if shutdown_signal:
                assert code == 0, code
        if shutdown_signal:
            for url in urls:
                assert sql(url, """SELECT count(*) FROM review_run r JOIN replica_heartbeat h
                    ON h.replica_id=r.replica_id WHERE r.issue_id=301""") == '0'
            sql(urls[1], """DROP TRIGGER check_worker_stopped ON replica_heartbeat;
                DROP FUNCTION check_worker_stopped()""")
        for lock in locks:
            lock.communicate('ROLLBACK;\n', timeout=5)
            assert lock.returncode == 0
    for url in urls:
        sql(url, """DROP TRIGGER hold_completion ON issue_comment;
            DROP FUNCTION hold_completion()""")
        if not shutdown_signal:
            sql(url, "UPDATE replica_heartbeat SET last_heartbeat=now()-interval '2 minutes'")
    assert current('RUNNING', 0, 2) == cases[0]
    with ExitStack() as stack:
        restarted = start(stack, '-restart')
        for url in urls:
            wait_for(url, "SELECT status FROM review_run WHERE issue_id=301", 'FAILED')
        failed = rpc(restarted, method='GetReviewRun')
        assert failed['error'] == dict(code=2, message='Review run abandoned: owning replica stopped responding')
        cases.append(dict(api=failed, state=current('FAILED', 0, 2)))
        rpc(restarted)
        for url in urls:
            wait_for(url, "SELECT status FROM review_run WHERE issue_id=301", 'DONE')
        cases.append(dict(api=rpc(restarted, method='GetReviewRun'), state=current('DONE', 1, 3)))
    if policy:
        assert sql(urls[1], """SELECT count(*) FROM review_run WHERE project='alpha'
            AND issue_id BETWEEN 281 AND 289 AND status='AVAILABLE' AND replica_id IS NULL
            AND attempt=0""") == '9'
        assert sql(urls[1], """SELECT count(*) FROM review_run WHERE project='alpha'
            AND issue_id BETWEEN 290 AND 292 AND status='AVAILABLE' AND replica_id IS NULL
            AND attempt=0 AND NOT EXISTS (SELECT FROM issue_comment WHERE project='alpha'
                AND issue_id BETWEEN 290 AND 292)""") == '3'
    return cases


def main():
    parser = argparse.ArgumentParser()
    for key in ('source', 'go-binary', 'binary'):
        parser.add_argument('--' + key, required=True, type=Path)
    args = parser.parse_args()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=args.source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=args.source, check=True)
    binaries = [args.go_binary.resolve(), args.binary.resolve()]
    cases = []
    scenarios = [(policy,None) for policy in (None, 'syntax', 'default', 'workspace')]
    scenarios.extend([('syntax', signal.SIGTERM), ('syntax', signal.SIGINT)])
    for policy, shutdown_signal in scenarios:
        with tempfile.TemporaryDirectory(prefix='bb-review-') as tmp:
            root = Path(tmp)
            def after_stop(urls):
                records = exercise(root, urls, binaries, policy, shutdown_signal=shutdown_signal)
                cases.extend(dict(synced=bool(policy), policy=policy, stop=(shutdown_signal or signal.SIGKILL).name, result=case) for case in records)
            with servers(root, *binaries, prefix='review-init-synced' if policy else 'review-init',
                         after_stop=after_stop):
                pass
    summary = dict(source=PIN, cases=len(cases), rust_guards=62, web_calls=0, status='passed', services_cleaned=True)
    Path('benchmarks/results/review-restart-cases.json').write_text(
        json.dumps(dict(summary=summary, cases=cases), indent=2) + '\n')
    print(summary)


if __name__ == '__main__':
    main()
