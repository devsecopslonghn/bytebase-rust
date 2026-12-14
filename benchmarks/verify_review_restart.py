#!/usr/bin/env python3
"""Hold a review completion open, finish a sibling, crash, reap and retry."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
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


def state(urls, expected, attempt, audits):
    states = []
    for url in urls:
        record = json.loads(sql(url, """SELECT json_build_object(
            'runs',(SELECT json_agg(json_build_array(issue_id,status,attempt,payload)
                ORDER BY issue_id) FROM review_run WHERE project='alpha'),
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
        assert record['tasks'] == 0
        record['audit'] = snapshot(url)['audit']
        assert len(record['audit']) == audits, record
        for entry in record['audit']:
            assert entry['response'].pop('createTime')
        states.append(record)
    assert states[0] == states[1], states
    return states[0]


def exercise(root, urls, binaries):
    prepare(urls)
    cases = []

    def start(stack, suffix):
        return [stack.enter_context(app(binary, url, root, go=i == 0, go_args=['--ha'],
                    prefix='review-restart', logsuffix=suffix, with_process=True))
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
        cases.append(state(urls, 'RUNNING', 0, 2))
        for _, process in active:
            assert process.poll() is None
            process.kill()
            process.wait(timeout=10)
        for lock in locks:
            lock.communicate('ROLLBACK;\n', timeout=5)
            assert lock.returncode == 0
    for url in urls:
        sql(url, """DROP TRIGGER hold_completion ON issue_comment;
            DROP FUNCTION hold_completion();
            UPDATE replica_heartbeat SET last_heartbeat=now()-interval '2 minutes';""")
    assert state(urls, 'RUNNING', 0, 2) == cases[0]
    with ExitStack() as stack:
        restarted = start(stack, '-restart')
        for url in urls:
            wait_for(url, "SELECT status FROM review_run WHERE issue_id=301", 'FAILED')
        failed = rpc(restarted, method='GetReviewRun')
        assert failed['error'] == dict(code=2, message='Review run abandoned: owning replica stopped responding')
        cases.append(dict(api=failed, state=state(urls, 'FAILED', 0, 2)))
        rpc(restarted)
        for url in urls:
            wait_for(url, "SELECT status FROM review_run WHERE issue_id=301", 'DONE')
        cases.append(dict(api=rpc(restarted, method='GetReviewRun'), state=state(urls, 'DONE', 1, 3)))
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
    with tempfile.TemporaryDirectory(prefix='bb-review-') as tmp:
        root = Path(tmp)
        with servers(root, *binaries, prefix='review-init',
                     after_stop=lambda urls: cases.extend(exercise(root, urls, binaries))):
            pass
    summary = dict(source=PIN, cases=len(cases), web_calls=0, status='passed', services_cleaned=True)
    Path('benchmarks/results/review-restart-cases.json').write_text(
        json.dumps(dict(summary=summary, cases=cases), indent=2) + '\n')
    print(summary)


if __name__ == '__main__':
    main()
