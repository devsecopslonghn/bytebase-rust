#!/usr/bin/env python3
"""Check on-demand and queued PostgreSQL schema synchronization on isolated servers."""
import argparse
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
from verify_refresh import blocked
from verify_sessions import pg_tool
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import tempfile
import time

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import app, auth_descriptor
from verify_org_read import OWNER, USER, seed as seed_org
from verify_pg_preview import target
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_task_pg import admin_metadata, wait_for

NAME = 'instances/local/databases/alpha'
SCOPED = 'projects/alpha/instances/private/databases/alpha'
MISSING_SOURCE = 'instances/empty/databases/alpha'


def state(url):
    records = json.loads(sql(url, """SELECT json_agg(json_build_array(d.instance,d.name,
        d.metadata,s.metadata,s.raw_dump,s.config,s.synced_at IS NOT NULL) ORDER BY d.instance,d.name)
        FROM db d LEFT JOIN db_schema s ON s.instance=d.instance AND s.db_name=d.name"""))
    for row in records:
        if stamp := row[2].get('lastSyncTime'):
            elapsed = datetime.now(timezone.utc) - datetime.fromisoformat(stamp[:19] + '+00:00')
            assert stamp.endswith('Z') and abs(elapsed.total_seconds()) < 180
            row[2]['lastSyncTime'] = 'recent'
    assert sql(url, 'SELECT count(*) FROM sync_history') == '0'
    assert sql(url, 'SELECT count(*) FROM changelog') == '0'
    return records


def verify(urls, ports, targets, rust_log):
    seed_org(urls)
    for url, (port, managed) in zip(urls, targets):
        sql(managed, 'CREATE TABLE ledger(id bigint PRIMARY KEY, amount numeric(10,2))')
        meta = admin_metadata(port)
        sql(url, f"""DELETE FROM policy WHERE type='IAM' AND resource='projects/alpha';
            INSERT INTO instance(workspace,project,resource_id,environment,metadata) VALUES
            ('ws-a',NULL,'local','prod',$m${meta}$m$),
            ('ws-a','alpha','private','prod',$m${meta}$m$),
            ('ws-a',NULL,'empty','prod','{{"engine":"POSTGRES"}}');
            INSERT INTO db(instance,project,name,metadata) VALUES
            ('local','alpha','alpha','{{"labels":{{"team":"aa"}},"syncError":"old"}}'),
            ('private','alpha','alpha','{{}}'),('empty','alpha','alpha','{{}}');
            INSERT INTO db_schema(instance,db_name,config)
            VALUES ('local','alpha','{{"name":"preserve"}}')""")
    cases = []

    def check(label, name=NAME, *, subject=OWNER, rest=False, parent=None, names=None, expected=None):
        batch = parent is not None
        req = dict(parent=parent, names=names) if batch else dict(name=name)
        method = 'BatchSyncDatabases' if batch else 'SyncDatabase'
        headers = {'Authorization': 'Bearer '+jwt(subject)} if subject else {}
        answers = []
        for url, port in zip(urls, ports):
            sql(url, 'DELETE FROM audit_log')
            before = state(url)
            if rest:
                path = parent+'/databases:batchSync' if batch else name+':sync'
                reply = rest_call(port, 'POST', '/v1/'+path, dict(names=names) if batch else {}, headers)
            else:
                reply = call(port, req, '', '/bytebase.v1.DatabaseService/'+method, headers)
            audit = sorted(snapshot(url)['audit'] or [], key=lambda r: r['parent'])
            after = state(url) if not batch or reply['status'] != 200 else None
            if reply['status'] != 200:
                assert before == after, (label, before, after)
            answers.append(dict(reply=reply, audit=audit, state=after))
        go, rust = answers
        assert go == rust, (label, go, rust)
        assert not go['audit'], label
        if expected is not None:
            assert go['reply']['status'] == expected, (label, go)
        cases.append(dict(label=label, **go))
        return go

    check('anonymous', subject=None, expected=401)
    check('denied', subject=USER, expected=403)
    check('invalid name', 'bad')
    check('missing', NAME+'-missing')
    check('wrong owner', 'instances/private/databases/alpha')
    check('missing admin', MISSING_SOURCE)
    check('empty batch', parent='instances/local', names=[])
    check('invalid parent', parent='projects/alpha', names=[NAME])
    check('batch denial', parent='-', names=[NAME, SCOPED], subject=USER, expected=403)
    check('mismatch', parent='instances/local', names=[NAME, SCOPED])
    first = check('synchronous', expected=200)
    local = first['state'][1]
    assert local[2]['labels'] == {'team': 'aa'} and 'syncError' not in local[2]
    assert local[5] == {'name': 'preserve'} and local[6] and 'ledger' in local[4]
    check('gateway scoped', SCOPED, rest=True, expected=200)
    for _, managed in targets:
        sql(managed, """CREATE INDEX z_amount ON ledger(amount DESC NULLS LAST, id ASC NULLS FIRST);
            CREATE UNIQUE INDEX a_identifier ON ledger(id DESC, amount);
            COMMENT ON TABLE ledger IS 'Owner''s ledger 東京';
            COMMENT ON COLUMN ledger.amount IS 'Price; it''s net';""")
    indexed = check('standalone indexes', expected=200)['state'][1]
    ledger = indexed[3]['schemas'][0]['tables'][0]
    assert ledger['comment']=="Owner's ledger 東京"
    assert ledger['columns'][1]['comment']=="Price; it's net"
    assert "Owner''s ledger 東京" in indexed[4] and "Price; it''s net" in indexed[4]
    indexes = indexed[3]['schemas'][0]['tables'][0]['indexes']
    assert [i['name'] for i in indexes] == ['a_identifier','ledger_pkey','z_amount']
    assert indexes[0]['unique'] and 'isConstraint' not in indexes[0]
    assert indexes[1]['primary'] and indexes[1]['isConstraint']
    assert indexes[2]['descending'] == [True,False] and 'unique' not in indexes[2]
    assert 'CREATE INDEX "z_amount" ON "public"."ledger" (amount DESC NULLS LAST, id NULLS FIRST);' in indexed[4]
    for _, managed in targets:
        sql(managed, """ALTER TABLE ledger ADD CONSTRAINT aa_amount UNIQUE (amount, id) DEFERRABLE INITIALLY DEFERRED;
            ALTER TABLE ledger ADD CONSTRAINT z_id UNIQUE (id) DEFERRABLE INITIALLY IMMEDIATE""")
    keyed = check('unique and standalone keys', expected=200)['state'][1]
    indexes = keyed[3]['schemas'][0]['tables'][0]['indexes']
    assert [i['name'] for i in indexes]==['a_identifier','aa_amount','ledger_pkey','z_amount','z_id']
    assert indexes[1]['deferrable'] and indexes[1]['initiallyDeferred'] and indexes[1]['isConstraint']
    assert indexes[-1]['deferrable'] and 'initiallyDeferred' not in indexes[-1]
    from verify_schema_export import invoke
    for label, opts in [
        ('indexed table',dict(params=dict(type='TABLE',schema='public',object='ledger'))),
        ('indexed database',dict(params=dict(type='DATABASE'),rest=True)),
        ('indexed SDL',dict(params={},sdl=True)),
        ('indexed zip',dict(params=dict(format='MULTI_FILE'),sdl=True,rest=True))]:
        replies = [invoke(port,name=NAME,**opts) for port in ports]
        assert replies[0]==replies[1], (label,replies)
        assert replies[0]['status']==200 and 'DEFERRABLE INITIALLY DEFERRED' in str(replies[0]['body'])
        assert 'amount DESC NULLS LAST, id NULLS FIRST' in str(replies[0]['body'])
        for url in urls:
            assert state(url)[1]==keyed and sql(url,'SELECT count(*) FROM audit_log')=='0'
        cases.append(dict(label=label,reply=replies[0]))
    dump=keyed[4]
    assert dump.index('PRIMARY KEY') < dump.index('UNIQUE (amount, id) DEFERRABLE INITIALLY DEFERRED;') < dump.index('UNIQUE (id) DEFERRABLE;') < dump.index('CREATE UNIQUE INDEX')
    for _, managed in targets:
        sql(managed, """ALTER TABLE ledger DROP CONSTRAINT aa_amount, DROP CONSTRAINT z_id;
            DROP INDEX z_amount, a_identifier;
            COMMENT ON COLUMN ledger.amount IS NULL;
            COMMENT ON TABLE ledger IS NULL""")
    assert check('removed indexes', rest=True, expected=200)['state'][1] == local
    for _, managed in targets:
        sql(managed, """CREATE TABLE prices(code varchar(16), currency text, price numeric(12,2),
            active boolean, issued date, touched timestamp(3), expires timestamptz,
            PRIMARY KEY (currency, code, issued, active, price, touched, expires))""")
    scalar = check('mixed scalar primary key', expected=200)['state'][1]
    prices = next(t for t in scalar[3]['schemas'][0]['tables'] if t['name']=='prices')
    index, = prices['indexes']
    assert index['primary'] and index['expressions']==['currency','code','issued','active','price','touched','expires']
    assert index['opclassNames']==['text_ops','text_ops','date_ops','bool_ops','numeric_ops','timestamp_ops','timestamptz_ops']
    assert all(not c.get('nullable') for c in prices['columns'])
    for label,opts in [('mixed key SQL',dict(params=dict(type='DATABASE'),rest=True)),
                       ('mixed key SDL',dict(params={},sdl=True))]:
        replies=[invoke(port,name=NAME,**opts) for port in ports]
        assert replies[0]==replies[1] and replies[0]['status']==200,(label,replies)
        assert 'PRIMARY KEY (currency, code, issued, active, price, touched, expires)' in str(replies[0]['body'])
        cases.append(dict(label=label,reply=replies[0]))
    for _, managed in targets:
        sql(managed,'DROP TABLE prices')
    assert check('remove mixed key',expected=200)['state'][1]==local
    managed=targets[1][1]
    sql(managed, 'CREATE TABLE special(code text COLLATE "C" PRIMARY KEY)')
    before=state(urls[1])
    reply=call(ports[1],dict(name=NAME),'','/bytebase.v1.DatabaseService/SyncDatabase',
               {'Authorization':'Bearer '+jwt(OWNER)})
    assert reply['status']==501 and reply['body']['code']=='unimplemented',reply
    assert state(urls[1])==before
    sql(managed,'DROP TABLE special')
    # Reverse creation order so that OID order differs from the exported
    # table order. Use only the isolated synthetic PostgreSQL server log.
    names = [f'sync_{i:02d}' for i in range(16)]
    for _, managed in targets:
        sql(managed, ';'.join(f'CREATE TABLE {name}(id integer PRIMARY KEY, value_{i} integer DEFAULT {i})'
                              for i, name in reversed(list(enumerate(names)))))
    managed = targets[1][1]
    offset = rust_log.stat().st_size
    many = check('17 tables in reverse creation order', expected=200)
    with rust_log.open('rb') as stream:
        stream.seek(offset)
        reads = sum(b'execute ' in line and b'SELECT a.attname,a.attnum,' in line for line in stream)
    assert reads == 3, reads
    cases[-1]['rust_column_queries'] = reads
    tables = many['state'][1][3]['schemas'][0]['tables']
    assert [t['name'] for t in tables] == ['ledger'] + names
    for i, table in enumerate(tables[1:]):
        key, value = table['columns']
        assert key['name'] == 'id' and value['name'] == f'value_{i}' and value['default'] == str(i)
        assert table['indexes'][0]['name'] == table['name']+'_pkey'
    # Overflow in the last batch must leave the previous projection intact.
    extra = ', '.join(f'ADD COLUMN more_{i} integer' for i in range(127))
    sql(managed, 'ALTER TABLE sync_15 '+extra)
    before = state(urls[1])
    reply = call(ports[1], dict(name=NAME), '', '/bytebase.v1.DatabaseService/SyncDatabase',
                 {'Authorization':'Bearer '+jwt(OWNER)})
    assert reply['status']==501 and reply['body']['code']=='unimplemented', reply
    assert state(urls[1]) == before
    for _, managed in targets:
        sql(managed, 'DROP TABLE '+','.join(names))
    assert check('restore single table after column overflow', expected=200)['state'][1] == local
    # A large comment must not silently disappear from the restore SQL.
    managed = targets[1][1]
    sql(managed, "COMMENT ON COLUMN ledger.amount IS '"+'x'*1025+"'")
    before = state(urls[1])
    reply = call(ports[1], dict(name=NAME), '', '/bytebase.v1.DatabaseService/SyncDatabase',
                 {'Authorization':'Bearer '+jwt(OWNER)})
    assert reply['status']==501 and reply['body']['code']=='unimplemented', reply
    assert state(urls[1]) == before
    sql(managed, 'COMMENT ON COLUMN ledger.amount IS NULL')
    # A user trigger cannot be represented by the current Rust dump.
    managed = targets[1][1]
    sql(managed, """CREATE TRIGGER reject_projection BEFORE UPDATE ON ledger
        FOR EACH ROW EXECUTE FUNCTION pg_catalog.suppress_redundant_updates_trigger()""")
    before = state(urls[1])
    reply = call(ports[1], dict(name=NAME), '', '/bytebase.v1.DatabaseService/SyncDatabase',
                 {'Authorization':'Bearer '+jwt(OWNER)})
    assert reply['status']==501 and reply['body']['code']=='unimplemented',reply
    assert state(urls[1])==before
    sql(managed, 'DROP TRIGGER reject_projection ON ledger')
    # Block the upsert only after the worker has read the managed catalog.
    # A concurrent writer commits a fresher projection before releasing it.
    with ExitStack() as stack:
        pending = []
        for url, port, (_, managed) in zip(urls, ports, targets):
            sql(managed, 'ALTER TABLE ledger ADD COLUMN memo text')
            writer = stack.enter_context(subprocess.Popen(
                [pg_tool('psql'), '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', url],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            stack.callback(lambda process=writer: process.stdin.close() if not process.stdin.closed else None)
            writer.stdin.write("BEGIN; UPDATE db_schema SET synced_at=now()+interval '1 day' "
                               "WHERE instance='local' RETURNING pg_backend_pid();\n")
            writer.stdin.flush()
            pid = int(writer.stdout.readline())
            sql(url, 'DELETE FROM audit_log')
            pool = stack.enter_context(ThreadPoolExecutor(1))
            future = pool.submit(rest_call, port, 'POST', '/v1/'+NAME+':sync', {},
                                 {'Authorization': 'Bearer '+jwt(OWNER)})
            blocked(url, pid)
            writer.communicate('COMMIT;\n', timeout=5)
            reply = future.result(timeout=10)
            assert reply['status'] == 200 and state(url)[1] == local
            pending.append(dict(reply=reply, audit=snapshot(url)['audit']))
            sql(url, "UPDATE db_schema SET synced_at=NULL WHERE instance='local'")
        assert pending[0] == pending[1], pending
        cases.append(dict(label='stale projection under contention', **pending[0]))
    check('queued', parent='instances/local', names=[NAME, NAME], rest=True, expected=200)
    check('queued scoped', parent='projects/alpha/instances/private', names=[SCOPED], expected=200)
    check('queued error', parent='-', names=[MISSING_SOURCE], expected=200)
    for url in urls:
        wait_for(url, "SELECT count(*) FROM db_schema WHERE raw_dump LIKE '%memo%'", '2')
        wait_for(url, "SELECT metadata->>'syncStatus' FROM db WHERE instance='empty'", 'SYNC_STATUS_FAILED')
    left, right = map(state, urls)
    assert left == right, (left, right)
    assert left[0][2]['syncError'] and left[1][5] == {'name': 'preserve'}
    cases.append(dict(label='queued results', state=left))
    for method, suffix in [('GetDatabaseSchema', 'schema'), ('GetDatabaseMetadata', 'metadata')]:
        answers = []
        for url, port in zip(urls, ports):
            sql(url, "DELETE FROM audit_log; DELETE FROM db_schema WHERE instance='private'")
            req = dict(name=SCOPED+'/'+suffix)
            reply = call(port, req, '', '/bytebase.v1.DatabaseService/'+method, {'Authorization': 'Bearer '+jwt(OWNER)})
            assert reply['status'] == 200 and 'memo' in json.dumps(reply['body']), reply
            assert not snapshot(url)['audit']
            answers.append(dict(reply=reply, state=state(url)))
        assert answers[0] == answers[1], (method, answers)
        cases.append(dict(label=method+' cache miss', **answers[0]))
    return cases


def interrupted(root, binaries, urls, targets):
    def start(stack, suffix):
        return [stack.enter_context(app(binary, url, root, go=i == 0, go_args=['--ha'],
                prefix='database-sync', logsuffix=suffix, with_process=True))
                for i, (binary, url) in enumerate(zip(binaries, urls))]

    def enqueue(port, name):
        reply = call(port, dict(parent='-', names=[name]), '',
                     '/bytebase.v1.DatabaseService/BatchSyncDatabases',
                     {'Authorization': 'Bearer '+jwt(OWNER)})
        assert reply['status'] == 200, reply

    with ExitStack() as stack:
        locks = []
        for url, (_, managed) in zip(urls, targets):
            sql(managed, 'ALTER TABLE ledger ADD COLUMN interrupted int')
            sql(url, """CREATE FUNCTION hold_refresh() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN PERFORM pg_advisory_xact_lock(707075); RAISE EXCEPTION 'aborted refresh'; END $$;
                CREATE TRIGGER hold_refresh BEFORE INSERT OR UPDATE ON db_schema
                FOR EACH ROW WHEN (NEW.instance='local') EXECUTE FUNCTION hold_refresh()""")
            writer = stack.enter_context(subprocess.Popen(
                [pg_tool('psql'), '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', url],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            writer.stdin.write('BEGIN; SELECT 1 FROM pg_advisory_xact_lock(707075);\n')
            writer.stdin.flush()
            assert writer.stdout.readline().strip() == '1'
            locks.append(writer)
        waiting = """SELECT count(*) FROM pg_locks WHERE locktype='advisory'
            AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
            AND objid=707075 AND NOT granted"""
        for url in urls:
            sql(url, """INSERT INTO replica_heartbeat VALUES
                ('sync-a',now()),('sync-b',now())""")
        processes = start(stack, '-active')
        # NewLicenseService starts with one cached replica for 30s. First
        # demonstrate successful queued work in that window on both servers.
        started = time.monotonic()
        for port, _ in processes:
            enqueue(port, SCOPED)
        for url in urls:
            wait_for(url, """SELECT count(*) FROM db_schema WHERE instance='private'
                AND raw_dump LIKE '%interrupted%'""", '1')
        while time.monotonic() - started < 32:
            for url in urls:
                sql(url, """UPDATE replica_heartbeat SET last_heartbeat=now()
                    WHERE replica_id IN ('sync-a','sync-b')""")
            time.sleep(4)
        for _, managed in targets:
            sql(managed, 'ALTER TABLE ledger ADD COLUMN during_limit int')
        for port, _ in processes:
            enqueue(port, NAME)
            reply = call(port, dict(name=SCOPED), '', '/bytebase.v1.DatabaseService/SyncDatabase',
                         {'Authorization': 'Bearer '+jwt(OWNER)})
            assert reply['status'] == 200, reply
        # Cover a complete checker tick while two extra unlicensed replicas
        # are live. The synchronous RPC must bypass this background guard.
        time.sleep(12)
        for backend, url in zip(('go', 'rust'), urls):
            active = sql(url, """SELECT count(*) FROM replica_heartbeat
                WHERE last_heartbeat > now()-interval '30 seconds'""")
            assert int(active) >= 2, (backend, active)
            assert sql(url, waiting) == '0', (backend, active, 'dispatched while over replica limit')
            assert 'during_limit' in state(url)[2][4]
            assert not snapshot(url)['audit']
            sql(url, """UPDATE replica_heartbeat SET last_heartbeat=now()-interval '1 hour'
                        WHERE replica_id IN ('sync-a','sync-b')""")
        # No resubmission. The cached count expires after 30 seconds.
        deadline = time.monotonic() + 50
        for url in urls:
            while sql(url, waiting) != '1':
                assert time.monotonic() < deadline, 'queued sync lost after replica expiry'
                time.sleep(.4)
        for _, process in processes:
            assert process.poll() is None
            process.kill()
            process.wait(timeout=10)
        for writer in locks:
            writer.communicate('ROLLBACK;\n', timeout=5)
            assert writer.returncode == 0
    # Expire the killed process in each isolated fixture before the restart.
    # The previous phase already exercised the real count cache lifetime.
    for url in urls:
        sql(url, """DROP TRIGGER hold_refresh ON db_schema; DROP FUNCTION hold_refresh();
            DELETE FROM db_schema WHERE instance='private';
            UPDATE replica_heartbeat SET last_heartbeat=now()-interval '1 hour'""")
    with ExitStack() as stack:
        processes = start(stack, '-restart')
        for port, _ in processes:
            enqueue(port, SCOPED)
        # An unrelated completed refresh proves the restarted queue has drained.
        for url in urls:
            wait_for(url, "SELECT count(*) FROM db_schema WHERE instance='private' AND raw_dump LIKE '%interrupted%'", '1')
            assert 'interrupted' not in state(url)[1][4]
        for port, _ in processes:
            enqueue(port, NAME)
        for url in urls:
            wait_for(url, "SELECT count(*) FROM db_schema WHERE raw_dump LIKE '%interrupted%'", '2')
        go, rust = map(state, urls)
        assert go == rust, (go, rust)
        return [dict(label='startup replica cache', queued=True),
                dict(label='replica expiry resumes queue', direct=True, blocked=True),
                dict(label='restart and explicit resubmission', state=go)]


def main():
    parser = argparse.ArgumentParser()
    for key in ('source', 'go-binary', 'binary'):
        parser.add_argument('--' + key, required=True, type=Path)
    parser.add_argument('--catalog-only', action='store_true',
        help='Run the catalog and queue comparisons during development. Omit the timed replica and restart fixture.')
    args = parser.parse_args()
    source = args.source.resolve()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=source, check=True)
    with tempfile.TemporaryDirectory(prefix='bb-db-sync-') as tmp, ExitStack() as stack:
        root = Path(tmp)
        targets = []
        for side in ('a', 'b'):
            (root / side).mkdir()
            port = stack.enter_context(target(root / side, log_statements=side=='b'))
            targets.append((port, f'postgresql://preview@/alpha?host={root}/{side}&port={port}'))
        binaries = [args.go_binary.resolve(), args.binary.resolve()]

        def after_stop(urls):
            cases.extend(interrupted(root, binaries, urls, targets))

        with servers(root, *binaries, prefix='database-sync', after_stop=None if args.catalog_only else after_stop) as (urls, go, rust):
            cases = verify(urls, (go, rust), targets, root/'b'/'target.log')
            desc = auth_descriptor(source, 'go', root)
            web = json.loads(subprocess.check_output([
                'node', Path(__file__).parent/'connect-web-client/database-sync.mjs',
                f'http://127.0.0.1:{go}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
    summary = dict(source=PIN, cases=len(cases), web_calls=len(web), rust_guards=4, status='passed', services_cleaned=True)
    report = Path('benchmarks/results/database-sync-cases.json')
    if args.catalog_only:
        summary['scope'] = 'catalog-only'
        report = report.with_name('database-sync-catalog-only.json')
    report.write_text(
        json.dumps(dict(summary=summary, cases=cases, web=web), indent=2) + '\n')
    print(summary)


if __name__ == '__main__':
    main()
