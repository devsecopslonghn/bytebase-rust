#!/usr/bin/env python3
"""Compare instance discovery, ownership and database refresh with the pinned server."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor
from verify_org_read import OWNER, USER, seed
from verify_pg_preview import target
from verify_project_create import snapshot
from verify_refresh import blocked
from verify_roles import rest_call
from verify_sessions import pg_tool
from verify_task_pg import admin_metadata, wait_for


LOCAL = 'instances/local'
PRIVATE = 'projects/alpha/instances/private'
EMPTY = 'instances/empty'
VISIBLE = ['alpha', 'postgres', 'team db', 'zulu']


def state(url):
    instances = json.loads(sql(url, """SELECT json_object_agg(resource_id,metadata-'dataSources')
        FROM instance WHERE workspace='ws-a'"""))
    for meta in instances.values():
        if stamp := meta.get('lastSyncTime'):
            elapsed = datetime.now(timezone.utc) - datetime.fromisoformat(stamp[:19] + '+00:00')
            assert stamp.endswith('Z') and abs(elapsed.total_seconds()) < 180
            meta['lastSyncTime'] = 'recent'
    rows = json.loads(sql(url, """SELECT json_agg(json_build_array(instance,name,project,deleted,
        metadata-'lastSyncTime'-'syncStatus') ORDER BY instance,name) FROM db"""))
    assert sql(url, 'SELECT count(*) FROM sync_history') == '0'
    return dict(instances=instances, rows=rows, audit=snapshot(url)['audit'])


def verify(urls, ports, targets):
    seed(urls)
    for url, (number, managed) in zip(urls, targets):
        sql(managed, """CREATE TABLE ledger(id integer PRIMARY KEY);
            CREATE ROLE analyst NOINHERIT CREATEDB;
            CREATE ROLE reporter LOGIN VALID UNTIL '2030-01-02 03:04:05+00';
            CREATE ROLE alloydbhidden""")
        config = json.loads(admin_metadata(number))
        local = json.dumps(dict(config, syncDatabases=dict(databases=['alpha', 'team db']),
                                version='old', roles=[dict(name='old')]))
        private = json.dumps(dict(config, syncDatabases=dict(databases=['alpha'])))
        sql(url, f"""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','default-ws-a','Default')
            ON CONFLICT DO NOTHING;
            INSERT INTO instance(workspace,project,resource_id,environment,metadata,deleted) VALUES
            ('ws-a',NULL,'local','prod',$m${local}$m$,false),
            ('ws-a','alpha','private','prod',$m${private}$m$,false),
            ('ws-a',NULL,'empty','prod','{{"engine":"POSTGRES"}}',false),
            ('ws-a',NULL,'gone','prod','{{"engine":"POSTGRES"}}',true);
            INSERT INTO db(instance,project,name,deleted,metadata) VALUES
            ('local','alpha','alpha',true,'{{"labels":{{"team":"keep"}}}}'),
            ('local','alpha','zulu',false,'{{}}'),('local','alpha','missing',false,'{{}}');
            DELETE FROM audit_log""")
    cases = []

    def check(label, name=LOCAL, *, subject=OWNER, batch=None, parent=None, full=False, rest=False, expected=None):
        headers = {'Authorization': 'Bearer '+jwt(subject)} if subject else {}
        req = dict(name=name, enableFullSync=full)
        method = 'SyncInstance'
        path = name+':sync'
        if batch is not None:
            method = 'BatchSyncInstances'
            req = dict(requests=[dict(name=n, enableFullSync=full) for n in batch])
            path = 'instances:batchSync'
            if parent is not None:
                path = parent+'/'+path
                req['parent'] = parent
        answers = []
        for url, port in zip(urls, ports):
            before = state(url)
            if rest:
                reply = rest_call(port, 'POST', '/v1/'+path,
                                  {k: v for k, v in req.items() if k not in ('parent', 'name')}, headers)
            else:
                reply = call(port, req, '', '/bytebase.v1.InstanceService/'+method, headers)
            after = state(url)
            assert not after['audit'], after
            if reply['status'] != 200 and label != 'partial failure':
                assert before == after, (label, before, after)
            answers.append(dict(reply=reply, state=after))
        go, rust = answers
        assert go == rust, (label, go, rust)
        if expected is not None:
            assert go['reply']['status'] == expected, (label, go)
        cases.append(dict(label=label, **go))
        return go

    check('anonymous', subject=None, expected=401)
    check('denied', subject=USER, expected=403)
    check('invalid', 'bad')
    check('missing', 'instances/no-such')
    check('wrong scope', 'instances/private')
    check('deleted', 'instances/gone', expected=404)
    check('missing admin', EMPTY)
    check('empty batch', batch=[], expected=500)
    check('empty scoped batch', batch=[], parent='projects/alpha')
    check('invalid parent', batch=[PRIVATE], parent='projects/-')
    check('mismatch', batch=[LOCAL, PRIVATE], expected=400)
    check('batch denied', batch=[LOCAL], subject=USER, expected=403)
    first = check('partial failure', batch=[LOCAL, EMPTY], expected=500)
    local = first['state']['instances']['local']
    assert local['version'] != 'old' and [r['name'] for r in local['roles']] == ['analyst', 'preview', 'reporter']
    assert first['state']['rows'] == [
        ['local', 'alpha', 'alpha', False, {'labels': {'team': 'keep'}}],
        ['local', 'missing', 'alpha', True, {}],
        ['local', 'team db', 'default-ws-a', False, {}],
        ['local', 'zulu', 'alpha', True, {}]]
    assert check('filtered', rest=True, expected=200)['reply']['body']['databases'] == VISIBLE
    check('project owner', PRIVATE, subject=USER)
    check('scoped batch', batch=[PRIVATE], parent='projects/alpha', rest=True, expected=200)
    for url in urls:
        wait_for(url, 'SELECT count(*) FROM db_schema', '3')
        assert sql(url, "SELECT count(*) FROM db_schema WHERE raw_dump LIKE '%ledger%'") == '2'
    for _, managed in targets:
        sql(managed, 'ALTER TABLE ledger ADD COLUMN memo text')
    check('full sync', batch=[LOCAL], full=True, rest=True, expected=200)
    for url in urls:
        wait_for(url, "SELECT count(*) FROM db_schema WHERE instance='local' AND raw_dump LIKE '%memo%'", '1')
        assert sql(url, "SELECT count(*) FROM db_schema WHERE instance='private' AND raw_dump LIKE '%memo%'") == '0'
    check('project full', PRIVATE, rest=True, full=True, expected=200)
    for url in urls:
        wait_for(url, "SELECT count(*) FROM db_schema WHERE raw_dump LIKE '%memo%'", '2')
    changes = []
    for url, port in zip(urls, ports):
        with subprocess.Popen([pg_tool('psql'), '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', url],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as writer:
            writer.stdin.write("""BEGIN; UPDATE instance SET metadata=metadata||'{"title":"concurrent"}'
                WHERE resource_id='local' RETURNING pg_backend_pid();\n""")
            writer.stdin.flush()
            pid = int(writer.stdout.readline())
            with ThreadPoolExecutor(1) as pool:
                pending = pool.submit(call, port, dict(name=LOCAL), '', '/bytebase.v1.InstanceService/SyncInstance',
                                      {'Authorization': 'Bearer '+jwt(OWNER)})
                blocked(url, pid)
                writer.communicate('COMMIT;\n', timeout=5)
                reply = pending.result(timeout=10)
                assert reply['status'] == 200, reply
                after = state(url)
                assert after['instances']['local']['title'] == 'concurrent'
                changes.append(after)
    assert changes[0] == changes[1], changes
    cases.append(dict(label='preserve concurrent edit', state=changes[0]))
    return cases


def creation(urls, ports, targets):
    def normalize(value, number):
        if isinstance(value, list):
            for item in value:
                normalize(item, number)
        if isinstance(value, dict):
            for key, item in value.items():
                if key == 'port':
                    assert item == number
                    value[key] = 'managed'
                elif key == 'lastSyncTime':
                    elapsed = datetime.now(timezone.utc) - datetime.fromisoformat(item[:19] + '+00:00')
                    assert item.endswith('Z') and abs(elapsed.total_seconds()) < 180
                    value[key] = 'recent'
                else:
                    normalize(item, number)

    cases = []
    for ident, method in [('registered', 'CreateInstance'), ('implicit', 'UpdateInstance')]:
        answers = []
        for url, port, (number, _) in zip(urls, ports, targets):
            sql(url, 'DELETE FROM audit_log')
            admin = dict(id='admin', type='ADMIN', host='127.0.0.1', port=number,
                         username='preview', password='synthetic-pg-fixture')
            instance = dict(engine='POSTGRES', title='Discovery', dataSources=[admin],
                            syncDatabases=dict(databases=['alpha']))
            if method == 'CreateInstance':
                req = dict(instanceId=ident, instance=instance)
            else:
                instance['name'] = 'instances/'+ident
                req = dict(instance=instance, updateMask='title', allowMissing=True)
            reply = call(port, req, '', '/bytebase.v1.InstanceService/'+method, {'Authorization': 'Bearer '+jwt(OWNER)})
            assert reply['status'] == 200 and reply['body'].get('lastSyncTime'), reply['status']
            result = dict(reply=reply, audit=snapshot(url)['audit'])
            assert result['audit'] and 'synthetic-pg-fixture' not in json.dumps(result)
            assert sql(url, f"SELECT name FROM db WHERE instance='{ident}' AND NOT deleted") == 'alpha'
            normalize(result, number)
            answers.append(result)
        assert answers[0] == answers[1], answers
        cases.append(dict(label=method+' discovery', **answers[0]))
    for url in urls:
        wait_for(url, """SELECT count(*) FROM db_schema WHERE instance IN ('implicit','registered')
                       AND raw_dump LIKE '%memo%'""", '2')
    return cases


def main():
    parser = argparse.ArgumentParser()
    for key in ('source', 'go-binary', 'binary'):
        parser.add_argument('--' + key, required=True, type=Path)
    args = parser.parse_args()
    source = args.source.resolve()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=source, check=True)
    with tempfile.TemporaryDirectory(prefix='bb-ins-sync-') as tmp, ExitStack() as stack:
        root = Path(tmp)
        targets = []
        for side in ('a', 'b'):
            (root / side).mkdir()
            port = stack.enter_context(target(root / side))
            targets.append((port, f'postgresql://preview@/alpha?host={root}/{side}&port={port}'))
        binaries = [args.go_binary.resolve(), args.binary.resolve()]

        with servers(root, *binaries, prefix='instance-sync') as (urls, go, rust):
            cases = verify(urls, (go, rust), targets)
            desc = auth_descriptor(source, 'go', root)
            web = json.loads(subprocess.check_output([
                'node', Path(__file__).parent/'connect-web-client/instance-sync.mjs',
                f'http://127.0.0.1:{go}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            cases.extend(creation(urls, (go, rust), targets))
    summary = dict(source=PIN, cases=len(cases), web_calls=len(web), status='passed', services_cleaned=True)
    Path('benchmarks/results/instance-sync-cases.json').write_text(
        json.dumps(dict(summary=summary, cases=cases, web=web), indent=2) + '\n')
    print(summary)


if __name__ == '__main__':
    main()
