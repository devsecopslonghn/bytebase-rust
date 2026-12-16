"""Observe the first real periodic sync tick using the HA fixture servers."""
from contextlib import ExitStack
import os
from pathlib import Path
from verify_mysql_preview import target as mysql_target
from verify_mariadb_preview import target as maria_target
from datetime import datetime, timezone
import json
import time

from verify_login import sql
from verify_pg_preview import target
from verify_task_pg import admin_metadata, wait_for


def observe(url):
    state = json.loads(sql(url, """SELECT json_build_object(
        'instances',(SELECT json_object_agg(resource_id,metadata-'dataSources') FROM instance
            WHERE resource_id LIKE 'scheduled-%'),
        'databases',(SELECT json_agg(json_build_array(instance,name,project,deleted,metadata)
            ORDER BY instance,name) FROM db WHERE instance LIKE 'scheduled-%'),
        'schemas',(SELECT json_agg(json_build_array(instance,db_name,metadata,raw_dump)
            ORDER BY instance,db_name) FROM db_schema WHERE instance LIKE 'scheduled-%'),
        'changes',(SELECT count(*) FROM changelog),
        'history',(SELECT count(*) FROM sync_history),
        'audit',(SELECT count(*) FROM audit_log))"""))
    for meta in list(state['instances'].values()) + [r[-1] for r in state['databases']]:
        if stamp := meta.get('lastSyncTime'):
            if stamp == '2099-01-01T00:00:00Z':
                continue
            elapsed = datetime.now(timezone.utc) - datetime.fromisoformat(stamp[:19]+'+00:00')
            assert stamp.endswith('Z') and abs(elapsed.total_seconds()) < 120
            meta['lastSyncTime'] = 'recent'
    return state


def prepare(url, number, mysql_port, maria_port):
    config = json.loads(admin_metadata(number))
    config.update(activation=True, syncInterval='60s', syncDatabases=dict(databases=['alpha','zulu']))
    mysql = json.loads(admin_metadata(mysql_port))
    mysql.update(engine='MYSQL', activation=True, syncInterval='60s',
                 syncDatabases=dict(databases=['alpha','team db']))
    maria = json.loads(admin_metadata(maria_port))
    maria.update(engine='MARIADB', activation=True, syncInterval='60s',
                 syncDatabases=dict(databases=['alpha']))
    base = json.dumps(config)
    disabled = json.dumps(dict(config, syncInterval='0s'))
    future = json.dumps(dict(config, lastSyncTime='2099-01-01T00:00:00Z'))
    sql(url, f"""UPDATE replica_heartbeat SET last_heartbeat=now()-interval '2 minutes'
            WHERE replica_id='rolling-restart';
        INSERT INTO project(workspace,resource_id,name,deleted) VALUES ('ws-a','archived','Archived',true);
        INSERT INTO instance(workspace,resource_id,project,metadata) VALUES
            ('ws-a','scheduled-maria','alpha','{json.dumps(maria)}'),
            ('ws-a','scheduled-maria-disabled','alpha','{json.dumps(dict(maria,syncInterval="0s"))}'),
            ('ws-a','scheduled-mysql','alpha','{json.dumps(mysql)}'),
            ('ws-a','scheduled-mysql-disabled','alpha','{json.dumps(dict(mysql,syncInterval="0s"))}'),
            ('ws-a','scheduled-live','alpha','{base}'),
            ('ws-a','scheduled-disabled','alpha','{disabled}'),
            ('ws-a','scheduled-archived','archived','{base}'),
            ('ws-a','scheduled-future','alpha','{future}');
        INSERT INTO db(instance,project,name,metadata) VALUES
            ('scheduled-mysql','alpha','team db','{{"lastSyncTime":"2099-01-01T00:00:00Z"}}'),
            ('scheduled-live','alpha','zulu','{{"lastSyncTime":"2099-01-01T00:00:00Z"}}'),
            ('scheduled-live','alpha','missing','{{}}'),
            ('scheduled-disabled','alpha','alpha','{{}}'),
            ('scheduled-archived','archived','alpha','{{}}'),
            ('scheduled-future','alpha','alpha','{{}}');
        INSERT INTO db(instance,project,name,metadata)
            SELECT 'scheduled-future','alpha','retained-'||n,
                '{{"lastSyncTime":"2099-01-01T00:00:00Z"}}'::jsonb
            FROM generate_series(1,257) n;
        CREATE TABLE scheduled_events (at_time timestamptz, held boolean);
        CREATE FUNCTION observe_schedule() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          INSERT INTO scheduled_events SELECT clock_timestamp(),EXISTS(
            SELECT FROM pg_locks WHERE locktype='advisory' AND classid=0 AND objid=1003
            AND objsubid=1 AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()));
          RETURN NEW;
        END $$;
        CREATE TRIGGER observe_schedule AFTER UPDATE ON instance FOR EACH ROW
            WHEN (NEW.resource_id IN ('scheduled-live','scheduled-mysql','scheduled-maria')) EXECUTE FUNCTION observe_schedule()""")


def periodic(root, urls, started):
    # Seed after the HA checks and observe the same servers at fifteen minutes.
    with ExitStack() as stack:
        for side, url in zip(('go','rust'),urls):
            path = root / ('periodic-'+side)
            path.mkdir()
            number = stack.enter_context(target(path))
            sql(f'postgresql://preview@/alpha?host={path}&port={number}',
                'CREATE TABLE periodic(id integer PRIMARY KEY)')
            mysql_path = root / ('mysql-'+side)
            mysql_path.mkdir()
            prefix = Path(os.environ.get('BB_MYSQL_PREFIX','/usr')).resolve()
            mysql_port = stack.enter_context(mysql_target(mysql_path, prefix))
            maria_path = root / ('maria-'+side)
            maria_path.mkdir()
            maria_prefix = Path(os.environ.get('BB_MARIADB_PREFIX','/usr')).resolve()
            maria_port = stack.enter_context(maria_target(maria_path, maria_prefix))
            prepare(url, number, mysql_port, maria_port)
        time.sleep(max(0, 890-(time.monotonic()-started)))
        before = list(map(observe,urls))
        assert before[0] == before[1] and before[0]['schemas'] is None, before
        assert 'lastSyncTime' not in before[0]['instances']['scheduled-live']
        deadline = started + 970
        states = []
        for side,url in zip(('go','rust'),urls):
            while sql(url, 'SELECT count(*) FROM scheduled_events') == '0':
                assert time.monotonic() < deadline, 'missing periodic tick'
                time.sleep(1)
            try:
                wait_for(url, "SELECT count(*) FROM db_schema WHERE instance LIKE 'scheduled-%'", '4')
            except AssertionError as error:
                # Report identities only. Connection settings and raw dumps stay private.
                targets=sql(url, """SELECT i.resource_id, i.metadata ? 'lastSyncTime',
                    d.name, d.deleted, s.instance IS NOT NULL
                    FROM instance i LEFT JOIN db d ON d.instance=i.resource_id AND d.name='alpha'
                    LEFT JOIN db_schema s ON s.instance=d.instance AND s.db_name=d.name
                    WHERE i.resource_id LIKE 'scheduled-%' ORDER BY i.resource_id""")
                raise AssertionError((side,targets)) from error
            assert sql(url, """SELECT count(*),bool_and(held AND at_time>=pg_postmaster_start_time()
                         + interval '15 minutes') FROM scheduled_events""") == '3|t'
            state = observe(url)
            assert state['instances']['scheduled-live']['lastSyncTime'] == 'recent'
            assert state['instances']['scheduled-mysql']['lastSyncTime'] == 'recent'
            assert state['instances']['scheduled-maria']['lastSyncTime'] == 'recent'
            for key in ('scheduled-maria-disabled','scheduled-mysql-disabled','scheduled-disabled','scheduled-future','scheduled-archived'):
                assert state['instances'][key] == before[0]['instances'][key]
            assert [r[:2] for r in state['schemas']] == [['scheduled-future','alpha'],['scheduled-live','alpha'],['scheduled-maria','alpha'],['scheduled-mysql','alpha']]
            assert all('periodic' in r[-1] for r in state['schemas'][:2])
            assert state['schemas'][2][2]['schemas']==[{}]
            assert 'EXPLICIT_DEFAULTS_FOR_TIMESTAMP' in state['schemas'][2][-1]
            assert state['schemas'][3][2]['schemas']==[{}]
            assert 'FOREIGN_KEY_CHECKS' in state['schemas'][3][-1]
            assert any(r[:2]==['scheduled-mysql','team db'] and not r[3] and
                       r[4]['lastSyncTime']=='2099-01-01T00:00:00Z' for r in state['databases'])
            assert any(r[:4] == ['scheduled-live','missing','alpha',True] for r in state['databases'])
            retained = [row for row in state['databases'] if row[1].startswith('retained-')]
            assert len(retained) == 257 and all(not row[3] and row[4] == {
                'lastSyncTime':'2099-01-01T00:00:00Z'} for row in retained)
            for key in ('changes','history','audit'):
                assert state[key] == before[0][key]
            states.append(state)
        assert states[0] == states[1], states
        return dict(before=before[0], after=states[0])
