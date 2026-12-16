#!/usr/bin/env python3
"""Compare PostgreSQL transactional schema changes, partial commits and history."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, pg_tool, servers, sql
from verify_logout import app
from verify_org_read import OWNER, seed as seed_org
from verify_pg_preview import target
from verify_project_create import snapshot as project_state
from verify_task_pg import add, admin_metadata, seed, task_sql, wait_for
from verify_task_pg_recovery import barrier
from verify_task_versioned import schedule, log_view


def snapshot(url, managed, run):
    data = json.loads(sql(url, f"""SELECT json_build_object(
        'run',(SELECT json_build_array(status,result) FROM task_run WHERE id={run}),
        'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at,ctid)
                FROM task_run_log WHERE task_run_id={run}),
        'projection',(SELECT json_build_array(metadata,raw_dump,config,synced_at IS NOT NULL)
                FROM db_schema WHERE db_name='alpha' AND instance='local'),
        'sync',(SELECT count(*) FROM sync_history),
        'history',(SELECT json_agg(json_build_array(c.status,c.payload,s.metadata,s.raw_dump)
                    ORDER BY c.created_at) FROM changelog c LEFT JOIN sync_history s
                    ON c.sync_history=s.resource_id))"""))
    data['rows'] = sql(managed, 'SELECT * FROM accounts ORDER BY id')
    data['columns'] = sql(managed, """SELECT attname FROM pg_attribute WHERE attrelid='accounts'::regclass
        AND attnum>0 AND NOT attisdropped ORDER BY attnum""").splitlines()
    return data


def exercise(urls, ports, targets):
    seed_org(urls)
    for url, (port, managed) in zip(urls, targets):
        seed(url, port)
        sql(url, """DELETE FROM changelog;
            UPDATE project SET setting='{"postgresDatabaseTenantMode":true}' WHERE resource_id='alpha'""")
        sql(managed, 'CREATE ROLE ddl_owner; ALTER DATABASE alpha OWNER TO ddl_owner; GRANT CREATE ON SCHEMA public TO ddl_owner')
    statements = [
        'CREATE TABLE public.accounts(id integer PRIMARY KEY, amount integer NOT NULL);'
        ' INSERT INTO public.accounts(id,amount) VALUES(1,10);',
        "ALTER TABLE public.accounts ADD COLUMN note text;"
        " UPDATE public.accounts SET note='initial; value' WHERE id=1;",
        'ALTER TABLE public.accounts DROP COLUMN note;'
        ' CREATE TABLE public.aborted(a int,b int,PRIMARY KEY (a,b));'
        ' ALTER TABLE public.accounts ADD COLUMN failed int;'
        ' INSERT INTO public.accounts(id,amount) VALUES(1,20);',
        '-- txn-mode=off\nALTER TABLE public.accounts ADD COLUMN retained integer;'
        ' INSERT INTO public.accounts(id,amount) VALUES(1,30);',
        'UPDATE public.accounts SET retained=40 WHERE id=1;',
        'ALTER TABLE public.accounts RENAME COLUMN retained TO balance;'
        ' ALTER TABLE public.accounts ALTER COLUMN balance SET NOT NULL;',
        'CREATE TABLE IF NOT EXISTS public.accounts(id int);'
        ' ALTER TABLE public.accounts ADD COLUMN IF NOT EXISTS balance integer;'
        ' ALTER TABLE public.accounts ALTER COLUMN balance DROP NOT NULL;',
        'CREATE TABLE public.invoices(id bigint NOT NULL CONSTRAINT invoice_number PRIMARY KEY, customer uuid NOT NULL,'
        ' paid boolean DEFAULT false, payment numeric(14,2), credits decimal(8), code varchar(64),'
        ' issued date, updated timestamptz(3), created timestamp, priority integer DEFAULT 3 NOT NULL);'
        " INSERT INTO public.invoices(id,customer,paid,payment,credits,code)"
        " VALUES(1,'00000000-0000-0000-0000-000000000001',TRUE,35.15,12,'PG');",
        'CREATE TABLE public.clients(id uuid PRIMARY KEY, label character varying(31));'
        " ALTER TABLE public.invoices ADD COLUMN memo text DEFAULT 'it''s; ready';"
        ' ALTER TABLE public.invoices ALTER COLUMN priority SET DEFAULT 7;'
        ' ALTER TABLE public.clients ADD COLUMN expires timestamp(0) with time zone;'
        ' CREATE TABLE public.journal(id bigint, tenant integer, seq smallint NOT NULL, CONSTRAINT journal_by_tenant PRIMARY KEY (tenant,id));'
        ' INSERT INTO public.journal(id,tenant,seq) VALUES(1,10,1),(1,20,2);'
        ' ALTER TABLE public.journal DROP COLUMN seq;'
        ' ALTER TABLE public.journal DROP COLUMN IF EXISTS seq;'
        ' ALTER TABLE public.journal ADD COLUMN info text;'
        " UPDATE public.journal SET info='active' WHERE id=1;",
        "COMMENT ON TABLE public.accounts IS 'O''Brien; ledger';"
        " COMMENT ON COLUMN public.accounts.amount IS 'in cents';"
        ' CREATE INDEX ix_balance ON public.accounts USING btree (balance DESC NULLS LAST, id ASC NULLS FIRST);'
        ' CREATE UNIQUE INDEX by_amount ON public.accounts (amount, id DESC);'
        ' ALTER TABLE public.clients RENAME TO customers;'
        ' ALTER TABLE public.invoices ALTER COLUMN priority SET DEFAULT 9;'
        ' ALTER TABLE public.invoices ALTER COLUMN paid DROP DEFAULT;'
        ' ALTER TABLE public.accounts ALTER COLUMN amount TYPE bigint;'
        ' ALTER TABLE public.customers RENAME CONSTRAINT clients_pkey TO customers_pkey;'
        ' DROP TABLE public.journal;'
        ' CREATE TABLE public.accounts(id integer);',
        "COMMENT ON TABLE public.accounts IS 'O''Brien; ledger';"
        " COMMENT ON COLUMN public.accounts.amount IS 'in cents';"
        ' CREATE INDEX ix_balance ON public.accounts USING btree (balance DESC NULLS LAST, id ASC NULLS FIRST);'
        ' CREATE UNIQUE INDEX by_amount ON public.accounts (amount, id DESC);'
        ' ALTER TABLE public.clients RENAME TO customers;'
        ' ALTER TABLE public.invoices ALTER COLUMN priority SET DEFAULT 9;'
        ' ALTER TABLE public.invoices ALTER COLUMN paid DROP DEFAULT;'
        ' ALTER TABLE public.accounts ALTER COLUMN amount TYPE bigint;'
        ' ALTER TABLE public.customers RENAME CONSTRAINT clients_pkey TO customers_pkey;'
        ' DROP TABLE public.journal;'
        ' DROP TABLE IF EXISTS public.journal RESTRICT;',
        'COMMENT ON TABLE public.accounts IS NULL;'
        ' COMMENT ON COLUMN public.accounts.amount IS NULL;'
        ' DROP INDEX public.by_amount RESTRICT;'
        ' DROP INDEX IF EXISTS public.missing_idx;'
        ' CREATE TABLE public.prices(code VARCHAR(8) PRIMARY KEY, currency TEXT, amount NUMERIC(12, 2), updated TIMESTAMP(3));'
        " INSERT INTO public.prices(code,currency,amount,updated) VALUES ('item','VND',12.50,'2024-02-29 12:00:00.123');"
        ' CREATE TABLE public.recent(id INT, tenant BIGINT, note TEXT, enabled BOOLEAN, issued DATE,'
        ' price NUMERIC(12, 2), code VARCHAR(8), changed TIMESTAMP(3), CONSTRAINT recent_id PRIMARY KEY (id));'
        ' ALTER TABLE public.recent DROP CONSTRAINT recent_id RESTRICT;'
        ' INSERT INTO public.recent(id,tenant) VALUES (1,2),(1,2);'
        ' ALTER TABLE public.recent ADD CONSTRAINT recent_by_tenant PRIMARY KEY (tenant, id);',
        'COMMENT ON TABLE public.accounts IS NULL;'
        ' COMMENT ON COLUMN public.accounts.amount IS NULL;'
        ' DROP INDEX public.by_amount RESTRICT;'
        ' DROP INDEX IF EXISTS public.missing_idx;'
        ' CREATE TABLE public.prices(code VARCHAR(8) PRIMARY KEY, currency TEXT, amount NUMERIC(12, 2), updated TIMESTAMP(3));'
        " INSERT INTO public.prices(code,currency,amount,updated) VALUES ('item','VND',12.50,'2024-02-29 12:00:00.123');"
        ' CREATE TABLE public.recent(id INT, tenant BIGINT, note TEXT, enabled BOOLEAN, issued DATE,'
        ' price NUMERIC(12, 2), code VARCHAR(8), changed TIMESTAMP(3), CONSTRAINT recent_id PRIMARY KEY (id));'
        ' ALTER TABLE public.recent DROP CONSTRAINT recent_id RESTRICT;'
        " INSERT INTO public.recent(id,tenant,price,code,changed) VALUES (1,2,17.5,'abc','2024-02-29 12:30:01.234'),(1,3,NULL,NULL,NULL);"
        ' ALTER TABLE public.recent ADD CONSTRAINT recent_by_tenant PRIMARY KEY (tenant, id);',
        'ALTER TABLE public.recent DROP CONSTRAINT recent_by_tenant RESTRICT;'
        ' INSERT INTO public.recent(id,tenant) VALUES (1,2);'
        ' INSERT INTO public.accounts(id,amount) VALUES (1,20);',
        'ALTER TABLE public.recent DROP CONSTRAINT IF EXISTS recent_by_tenant;'
        ' ALTER TABLE public.recent DROP CONSTRAINT IF EXISTS recent_by_tenant RESTRICT;'
        ' INSERT INTO public.recent(id,tenant) VALUES (1,2);',
        'ALTER TABLE public.recent DROP COLUMN note RESTRICT;'
        ' ALTER TABLE public.recent DROP CONSTRAINT recent_by_tenant;',
        'ALTER TABLE public.accounts ADD CONSTRAINT uq_amount UNIQUE (amount) DEFERRABLE INITIALLY DEFERRED;'
        ' INSERT INTO public.accounts(id,amount) VALUES (2,10);',
        'ALTER TABLE public.accounts ADD CONSTRAINT uq_amount UNIQUE (amount) DEFERRABLE INITIALLY DEFERRED;'
        ' INSERT INTO public.accounts(id,amount) VALUES (2,10);'
        ' UPDATE public.accounts SET amount=20 WHERE id=2;'
        ' DELETE FROM public.accounts WHERE id=2;',
    ]
    cases = []
    for plan, statement in enumerate(statements, 1):
        run = 100+plan
        with ExitStack() as stack:
            locks = []
            if plan == 11:
                # Let the rename execute and block the subsequent DROP. Neither the
                # renamed relation nor the new projection may become visible yet.
                for _, managed in targets:
                    lock = stack.enter_context(subprocess.Popen(
                        [pg_tool('psql'), '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', managed],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
                    lock.stdin.write('BEGIN; LOCK TABLE public.journal IN ACCESS SHARE MODE; SELECT 1;\n')
                    lock.stdin.flush()
                    assert lock.stdout.readline().strip() == '1'
                    locks.append(lock)
            for url, port in zip(urls, ports):
                sql(url, 'DELETE FROM audit_log;' + task_sql(plan, statement))
                reply = schedule(port, plan, OWNER)
                assert reply['status'] == 200 and reply['body'] == {}, reply
            if plan == 11:
                for url, (_, managed) in zip(urls, targets):
                    wait_for(managed, """SELECT count(*) FROM pg_locks
                        WHERE relation='public.journal'::regclass AND mode='AccessExclusiveLock'
                        AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                        AND NOT granted""", '1')
                    assert sql(managed, """SELECT string_agg(tablename,',' ORDER BY tablename)
                        FROM pg_tables WHERE schemaname='public'""") == 'accounts,clients,invoices,journal'
                    assert sql(url, f"SELECT status FROM task_run WHERE id={run}") == 'RUNNING'
                    assert sql(url, """SELECT raw_dump FROM db_schema WHERE instance='local'
                        AND db_name='alpha'""") == cases[-1]['projection'][1].strip()
                for lock in locks:
                    lock.communicate('ROLLBACK;\n', timeout=5)
                    assert lock.returncode == 0
        states = []
        for url, port, (_, managed) in zip(urls, ports, targets):
            wait_for(url, f'SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={plan}', '1')
            data = snapshot(url, managed, run)
            if plan == 1:
                data['owner']=sql(managed,"SELECT tableowner FROM pg_tables WHERE schemaname='public' AND tablename='accounts'")
                assert data['owner']=='ddl_owner',data
                sql(url,"UPDATE project SET setting='{}' WHERE resource_id='alpha'")
            if plan == 11:
                data['blocked_drop_checked'] = True
            data['view'] = log_view(url, port, plan, run)
            data['audit'] = project_state(url)['audit']
            if plan >= 8:
                data['invoice'] = sql(managed, 'SELECT paid,payment,credits,code FROM invoices')
                assert data['invoice'] == 't|35.15|12|PG'
                columns = 'priority,paid' if plan == 8 else 'priority,paid,memo'
                data['omitted'] = sql(managed, f"""BEGIN;
                    INSERT INTO invoices(id,customer) VALUES (2,'00000000-0000-0000-0000-000000000002')
                    RETURNING {columns}; ROLLBACK;""")
                expected_default = 3 if plan == 8 else 7 if plan <= 10 else 9
                assert data['omitted'] == ('3|f' if plan == 8 else
                        "7|f|it's; ready" if plan <= 10 else "9||it's; ready"), data['omitted']
                assert sql(managed, "SELECT priority FROM invoices WHERE id=1") == '3'
                if plan >= 9:
                    assert sql(managed, "SELECT memo FROM invoices WHERE id=1") == "it's; ready"
                table = next(t for ns in data['projection'][0]['schemas'] if ns['name']=='public'
                             for t in ns['tables'] if t['name']=='invoices')
                assert table['indexes'][0]['name']=='invoice_number'
                assert 'CONSTRAINT "invoice_number" PRIMARY KEY (id)' in data['projection'][1]
                defaults = {c['name']:c['default'] for c in table['columns'] if 'default' in c}
                expected_defaults = dict(priority=str(expected_default))
                if plan <= 10:
                    expected_defaults['paid']='false'
                if plan >= 9:
                    expected_defaults['memo']="'it''s; ready'::text"
                assert defaults==expected_defaults,defaults
                assert f'"priority" integer DEFAULT {expected_default} NOT NULL' in data['projection'][1]
            if plan >= 3:
                assert sql(managed, "SELECT to_regclass('public.aborted') IS NULL") == 't'
            if plan == 9:
                data['journal'] = sql(managed, 'SELECT * FROM journal ORDER BY tenant')
                assert data['journal'] == '1|10|active\n1|20|active'
                schema = next(s for s in data['projection'][0]['schemas'] if s['name']=='public')
                table = next(t for t in schema['tables'] if t['name']=='journal')
                assert table['indexes'][0]['name']=='journal_by_tenant'
                assert table['indexes'][0]['expressions'] == ['tenant','id']
            if plan >= 10:
                accounts = next(t for ns in data['projection'][0]['schemas'] if ns['name']=='public'
                                for t in ns['tables'] if t['name']=='accounts')
                commented = plan in (11,12)
                assert accounts.get('comment') == ("O'Brien; ledger" if commented else None)
                amount = next(c for c in accounts['columns'] if c['name']=='amount')
                assert amount.get('comment') == ('in cents' if commented else None)
                assert ("O''Brien; ledger" in data['projection'][1]) == commented
                actual = sql(managed, """SELECT obj_description(attrelid,'pg_class'),col_description(attrelid,attnum)
                    FROM pg_attribute WHERE attrelid='public.accounts'::regclass AND attname='amount'""")
                assert actual == ("O'Brien; ledger|in cents" if commented else '|')
                by_name = {idx['name']:idx for idx in accounts.get('indexes', [])}
                assert ('ix_balance' in by_name) == (plan>=11)
                assert ('by_amount' in by_name) == (plan in (11,12))
                if plan >= 11:
                    assert by_name['ix_balance']['descending']==[True,False]
                    assert 'CREATE INDEX "ix_balance" ON "public"."accounts" (balance DESC NULLS LAST, id NULLS FIRST);' in data['projection'][1]
                if plan in (11,12):
                    assert by_name['by_amount']['unique'] and 'isConstraint' not in by_name['by_amount']
                names = sorted(t['name'] for ns in data['projection'][0]['schemas']
                               if ns['name']=='public' for t in ns.get('tables', []))
                expected = ['accounts', 'clients', 'invoices', 'journal'] if plan==10 else [
                    'accounts', 'customers', 'invoices']
                if plan==12:
                    assert sql(managed, "SELECT to_regclass('public.prices') IS NULL")=='t'
                if plan>=13:
                    expected.extend(['prices','recent'])
                    prices = next(t for ns in data['projection'][0]['schemas'] if ns['name']=='public'
                                  for t in ns['tables'] if t['name']=='prices')
                    assert prices['indexes'][0]['opclassNames']==['text_ops']
                    assert prices['indexes'][0]['expressions']==['code']
                    data['prices']=sql(managed, 'SELECT * FROM prices')
                    assert data['prices']=='item|VND|12.50|2024-02-29 12:00:00.123'
                    data['recent'] = sql(managed, 'SELECT id,tenant FROM recent ORDER BY tenant')
                    keyed = plan <= 14
                    assert data['recent']==('1|2\n1|3' if keyed else '1|2\n1|2\n1|3')
                    assert ('CONSTRAINT "recent_by_tenant" PRIMARY KEY (tenant, id)' in data['projection'][1]) == keyed
                    recent = next(t for ns in data['projection'][0]['schemas'] if ns['name']=='public'
                                  for t in ns['tables'] if t['name']=='recent')
                    assert bool(recent.get('indexes')) == keyed
                    assert [c['name'] for c in recent['columns']]==['id','tenant','note','enabled','issued','price','code','changed']
                    assert [c['type'] for c in recent['columns'][2:]] == [
                        'text','boolean','date','numeric(12,2)','character varying(8)','timestamp(3) without time zone']
                    data['typed'] = sql(managed, "SELECT price,code,changed FROM recent WHERE price IS NOT NULL")
                    assert data['typed']=='17.50|abc|2024-02-29 12:30:01.234'
                    assert all(c['nullable'] for c in recent['columns'][2:])
                    assert sql(managed, "SELECT count(*) FROM pg_constraint WHERE conrelid='recent'::regclass AND contype='p'")==str(int(keyed))
                assert names==expected, (plan, names)
                current = 'clients' if plan==10 else 'customers'
                relation = next(t for ns in data['projection'][0]['schemas'] if ns['name']=='public'
                                for t in ns['tables'] if t['name']==current)
                assert relation['indexes'][0]['name']==current+'_pkey'
                assert f'CONSTRAINT "{current}_pkey" PRIMARY KEY' in data['projection'][1]
                assert sql(managed, "SELECT string_agg(tablename,',' ORDER BY tablename) "
                            "FROM pg_tables WHERE schemaname='public'")==','.join(expected)
                data['amount_type']=sql(managed,'SELECT pg_typeof(amount) FROM accounts')
                assert data['amount_type']==('integer' if plan==10 else 'bigint')
                assert '"amount" '+data['amount_type']+' NOT NULL' in data['projection'][1]
                if plan==10:
                    assert sql(managed, 'SELECT count(*) FROM journal')=='2'
            states.append(data)
        go, rust = states
        assert go == rust, (plan, go, rust)
        assert len(go['audit']) == 1
        if plan == 17:
            assert any(log.get('transactionControl',{}).get('type')=='COMMIT'
                       and 'uq_amount' in log['transactionControl'].get('error','') for log in go['logs']), go['logs']
            assert 'uq_amount' not in go['projection'][1]
            assert go['rows']==cases[-1]['rows']
        if plan == 18:
            assert 'CONSTRAINT "uq_amount" UNIQUE (amount) DEFERRABLE INITIALLY DEFERRED;' in go['projection'][1]
            assert go['rows']==cases[-1]['rows']
        status = 'FAILED' if plan in (3, 4, 10, 12, 14, 16, 17) else 'DONE'
        assert go['run'][0] == go['history'][-1][0] == status
        assert go['sync'] == 1 + plan - int(plan >= 5)
        assert len(go['history']) == 1 + plan
        assert go['history'][4 if plan == 5 else plan][2:] == go['projection'][:2]
        assert go['columns'] == ['id', 'amount'] + (['note'] if plan >= 2 else []) + (
            ['balance'] if plan >= 6 else ['retained'] if plan >= 4 else [])
        if plan == 5:
            assert go['history'][-1][2:] == [None, None]
            assert go['rows'] == '1|10|initial; value|40'
        cases.append(go)
    return cases


def interrupted(root, urls, targets, binaries):
    def start(stack, suffix):
        return [stack.enter_context(app(binary, url, root, go=i == 0, go_args=['--ha'],
                prefix='ddl-restart', logsuffix=suffix, with_process=True))[1]
                for i, (binary, url) in enumerate(zip(binaries, urls))]

    with ExitStack() as stack:
        locks = []
        for url in urls:
            barrier(url, 2)
            lock = stack.enter_context(subprocess.Popen(
                [pg_tool('psql'), '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', url],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            lock.stdin.write('BEGIN; SELECT 1 FROM pg_advisory_xact_lock(707070);\n')
            lock.stdin.flush()
            assert lock.stdout.readline().strip() == '1'
            locks.append(lock)
        processes = start(stack, '-active')
        for url in urls:
            add(url, 19, 'ALTER TABLE public.accounts ADD COLUMN durable integer DEFAULT 6;'
                ' ALTER TABLE public.accounts ALTER COLUMN balance SET DATA TYPE bigint;'
                ' ALTER TABLE public.customers DROP CONSTRAINT customers_pkey RESTRICT;'
                ' ALTER TABLE public.customers RENAME TO durable_clients;'
                ' CREATE TABLE public.durable_keys(id UUID, revision INT, remark TEXT, valid BOOL, received DATE, CONSTRAINT original_key PRIMARY KEY (id));'
                ' ALTER TABLE public.durable_keys DROP CONSTRAINT IF EXISTS original_key RESTRICT;'
                ' ALTER TABLE public.durable_keys ADD PRIMARY KEY (remark, valid, received, revision, id);'
                ' CREATE INDEX IF NOT EXISTS ix_revision ON public.durable_keys(id DESC, revision);')
        for url in urls:
            wait_for(url, """SELECT count(*) FROM pg_locks WHERE locktype='advisory'
                AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                AND objid=707070 AND NOT granted""", '1')
            assert sql(url, "SELECT status FROM task_run WHERE id=19") == 'RUNNING'
        for process in processes:
            assert process.poll() is None
            process.kill()
            process.wait(timeout=10)
        for lock in locks:
            lock.communicate('ROLLBACK;\n', timeout=5)
            assert lock.returncode == 0
    for url in urls:
        sql(url, """DROP TRIGGER pause_worker ON changelog;
            DROP FUNCTION pause_worker();
            UPDATE replica_heartbeat SET last_heartbeat=now()-interval '2 minutes'""")
    with ExitStack() as stack:
        start(stack, '-restart')
        states = []
        for url, (_, managed) in zip(urls, targets):
            wait_for(url, 'SELECT status FROM task_run WHERE id=19', 'FAILED')
            data = snapshot(url, managed, 19)
            assert data['run'][1] == dict(detail='Task run abandoned: owning replica stopped responding')
            assert data['columns'][-1] == 'durable'
            assert sql(managed,'SELECT pg_typeof(balance),balance FROM accounts')=='bigint|40'
            assert '"balance" bigint' in data['projection'][1]
            durable = next(t for ns in data['projection'][0]['schemas'] if ns['name']=='public'
                           for t in ns['tables'] if t['name']=='durable_keys')
            assert [(c['name'],c['type']) for c in durable['columns'][2:]] == [
                ('remark','text'),('valid','boolean'),('received','date')]
            assert next(idx for idx in durable['indexes'] if idx.get('primary'))['expressions']==['remark','valid','received','revision','id']
            assert 'PRIMARY KEY (remark, valid, received, revision, id)' in data['projection'][1]
            assert 'CREATE INDEX "ix_revision" ON "public"."durable_keys" (id DESC, revision);' in data['projection'][1]
            assert 'uq_amount' in data['projection'][1]
            assert 'original_key' not in data['projection'][1]
            assert sql(managed, "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='durable_keys'::regclass AND contype='p'")=='PRIMARY KEY (remark, valid, received, revision, id)'
            assert sql(managed, "SELECT to_regclass('public.durable_clients') IS NOT NULL "
                       "AND to_regclass('public.customers') IS NULL")=='t'
            assert '"public"."durable_clients"' in data['projection'][1]
            assert 'customers_pkey' not in data['projection'][1]
            assert sql(managed, "SELECT count(*) FROM pg_constraint WHERE conrelid='durable_clients'::regclass AND contype='p'")=='0'
            assert sql(managed, 'SELECT durable FROM accounts')=='6'
            assert data['sync'] == 19 and '"durable" integer DEFAULT 6' in data['projection'][1]
            assert data['history'][-1][0] == 'PENDING' and data['history'][-1][2:] == [None, None]
            states.append(data)
        assert states[0] == states[1], states
        return states[0]



def execute_preview(urls,ports,targets,reset=False):
    from verify_database_metadata import PREVIEW_CREATE, PREVIEW_EDIT
    from copy import deepcopy
    from verify_database_metadata import ID, NOTE, TYPED_COLUMNS, model, diff_call, defaults
    seed_org(urls)
    initial=model(ID,TYPED_COLUMNS[0])
    source=model()
    if reset:
        source['schemas'][0].update(owner='pg_database_owner',comment='standard public schema')
    fields=model(('id','bigint',False),TYPED_COLUMNS[0],('active','boolean',False),NOTE,*TYPED_COLUMNS[1:])
    name='instances/local/databases/zulu'
    records=[]
    for url,(number,managed),port in zip(urls,targets,ports):
        managed=managed.replace('/alpha?', '/zulu?')
        sql(url,f"""INSERT INTO instance(workspace,resource_id,environment,metadata)
            VALUES ('ws-a','local','prod',$m${admin_metadata(number)}$m$);
            INSERT INTO db(instance,project,name) VALUES ('local','alpha','zulu');
            INSERT INTO changelog(instance,db_name,status) VALUES ('local','zulu','DONE')""")
        sql(url,f"""INSERT INTO db_schema(instance,db_name,metadata)
            VALUES ('local','zulu','{json.dumps(source)}')""")

        def apply_preview(plan,statement):
            sql(url,task_sql(plan,statement)+
                f"UPDATE task SET db_name='zulu' WHERE project='alpha' AND id={plan}")
            assert schedule(port,plan,OWNER)['status']==200
            wait_for(url,f"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={plan}",'1')
            state=json.loads(sql(url,f"""SELECT json_build_object(
                'run',(SELECT json_build_array(status,result) FROM task_run WHERE task_id={plan}),
                'projection',(SELECT json_build_array(metadata,raw_dump) FROM db_schema WHERE db_name='zulu'),
                'history',(SELECT json_build_array(c.status,h.metadata,h.raw_dump) FROM changelog c
                    JOIN sync_history h ON h.resource_id=c.sync_history ORDER BY c.created_at DESC LIMIT 1))"""))
            assert state['run'][0]==state['history'][0]=='DONE',state
            assert state['projection']==state['history'][1:]
            return state

        if reset:
            initial['schemas'][0].update(owner='pg_database_owner',comment='standard public schema')
        reply=diff_call(port,'DiffMetadata',name,dict(targetMetadata=initial),OWNER,False)
        assert reply['status']==200,reply
        create=reply['body']['diff']
        assert create==PREVIEW_CREATE,create
        sql(url,'DELETE FROM audit_log')
        if reset:
            reply=diff_call(port,'DiffSchema',name,
                dict(schema='CREATE TABLE public.reports (id integer NOT NULL, price decimal(12, 2));'),
                OWNER,False)
            assert reply['status']==200,reply
            create=reply['body']['diff']
            assert create==PREVIEW_CREATE+';\nCOMMENT ON SCHEMA "public" IS NULL',create
        created=apply_preview(1,create)
        if reset:
            commands=json.loads(sql(url,"""SELECT json_agg(payload->'commandExecute' ORDER BY created_at)
                FROM task_run_log WHERE payload->>'type'='COMMAND_EXECUTE'"""))
            end=len(PREVIEW_CREATE)+1
            assert commands==[dict(range=dict(end=end)),dict(range=dict(start=end,end=len(create)))],commands
            assert sql(managed,"""SELECT obj_description(oid,'pg_namespace') IS NULL
                FROM pg_namespace WHERE nspname='public'""")=='t'
            assert 'comment' not in created['projection'][0]['schemas'][0]
            assert 'COMMENT ON SCHEMA' not in created['projection'][1]
            created['commands']=commands
        assert '"price" numeric(12,2)' in created['projection'][1]
        sql(managed,"INSERT INTO public.reports VALUES (2147483647, 1234.50)")
        desired=deepcopy(created['projection'][0])
        desired['schemas'][0]['tables'][0]['columns']=fields['schemas'][0]['tables'][0]['columns']
        desired=defaults(desired,active='true',note="'O''Brien'::text")
        reply=diff_call(port,'DiffMetadata',name,dict(targetMetadata=desired),OWNER,False)
        assert reply['status']==200,reply
        statement=reply['body']['diff']
        assert statement==PREVIEW_EDIT,statement
        state=apply_preview(2,statement)
        assert '"id" bigint NOT NULL' in state['projection'][1]
        columns=state['projection'][0]['schemas'][0]['tables'][0]['columns']
        assert [(c['name'],c['type'],c['nullable']) for c in [columns[1],*columns[4:]]]==list(TYPED_COLUMNS),columns
        assert sql(managed,"SELECT price,num_nonnulls(sku,sold,updated) FROM reports")=='1234.50|0'
        assert sql(managed,"SELECT active,note FROM reports")=="t|O'Brien"
        assert sql(managed,"SELECT pg_typeof(id),id FROM reports")=='bigint|2147483647'
        assert sql(managed,"BEGIN; INSERT INTO reports VALUES (2147483648) RETURNING id; ROLLBACK;")=='2147483648'
        records.append(dict(create=create,created=created,preview=statement,state=state,audit=project_state(url)['audit']))
    assert records[0]==records[1],records
    return records[0]


def main():
    parser = argparse.ArgumentParser()
    for key in ('source', 'go-binary', 'binary'):
        parser.add_argument('--' + key, required=True, type=Path)
    parser.add_argument('--preview-only', action='store_true')
    args = parser.parse_args()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=args.source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=args.source, check=True)
    with tempfile.TemporaryDirectory(prefix='bb-ddl-') as tmp, ExitStack() as stack:
        root = Path(tmp)
        targets = []
        for side in ('a', 'b'):
            (root / side).mkdir()
            port = stack.enter_context(target(root / side))
            targets.append((port, f'postgresql://preview@/alpha?host={root}/{side}&port={port}'))
        binaries = [args.go_binary.resolve(), args.binary.resolve()]
        cases = []

        def after_stop(urls):
            cases.append(interrupted(root, urls, targets, binaries))

        if not args.preview_only:
            with servers(root, *binaries, prefix='task-ddl', after_stop=after_stop) as (urls, go, rust):
                cases.extend(exercise(urls, [go, rust], targets))
        preview=root/'preview'
        preview.mkdir()
        with servers(preview,*binaries,prefix='task-type-preview') as (urls,go,rust):
            cases.append(execute_preview(urls,[go,rust],targets))
        clean=root/'schema-reset'
        clean.mkdir()
        clean_targets=[]
        for side in ('a','b'):
            (clean/side).mkdir()
            port=stack.enter_context(target(clean/side))
            clean_targets.append((port,f'postgresql://preview@/alpha?host={clean}/{side}&port={port}'))
        with servers(clean,*binaries,prefix='task-schema-reset') as (urls,go,rust):
            cases.append(execute_preview(urls,[go,rust],clean_targets,reset=True))
    summary = dict(source=PIN, cases=len(cases), status='passed', web_calls=0, services_cleaned=True)
    if args.preview_only:
        print(dict(summary,scope='preview-only'))
        return
    Path('benchmarks/results/task-ddl-cases.json').write_text(
        json.dumps(dict(summary=summary, cases=cases), indent=2) + '\n')
    print(summary)


if __name__ == '__main__':
    main()
