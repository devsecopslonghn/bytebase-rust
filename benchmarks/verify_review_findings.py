#!/usr/bin/env python3
"""Compare rule findings across retries, anchor movement and supersession."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from verify_database_metadata import PREVIEW_CREATE, PREVIEW_EDIT
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor
from verify_org_read import OWNER
from verify_project_create import snapshot
from verify_review_restart import exercise, prepare, rpc, synced_targets
from verify_task_pg import wait_for


DELETE = 'DELETE FROM public.accounts;'
UPDATE = 'UPDATE public.accounts SET "amount"=0;'
PARENT = 'projects/alpha/issues/302'
MYSQL_FILTER = ('UPDATE accounts SET amount=0 WHERE NOT ((id IN (1,-2) XOR NOT amount  =  NULL)'
                ' OR (NULL<=>id AND id NOT IN (4, 5)));')
MYSQL_FIX = MYSQL_FILTER.replace('amount  =  NULL', 'amount<=>NULL')


def set_sheet(urls, statement, issue=302, targets=None):
    sha = hashlib.sha256(statement.encode()).hexdigest()
    change = dict(targets=targets or ['instances/pg/databases/app'], sheetSha256=sha)
    for url in urls:
        sql(url, f"""INSERT INTO sheet_blob(sha256,content) VALUES(decode('{sha}','hex'),$stmt${statement}$stmt$)
                ON CONFLICT DO NOTHING;
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{sha}','hex'))
                ON CONFLICT DO NOTHING;
            UPDATE plan SET config=jsonb_set(config,'{{specs,0,changeDatabaseConfig}}','{json.dumps(change)}')
              WHERE project='alpha' AND id={issue}""")


def enable_rule(urls):
    for url in urls:
        sql(url, """UPDATE policy SET payload='{"rules":["SYNTAX","REQUIRE_WHERE"]}'
                   WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")


def record_snapshot(state, history, lookup):
    """Intern complete rows only after comparing both servers, preserving order and duplicates."""
    saved = state.copy()
    for field in history:
        rows = history[field]
        offsets = []
        for row in saved.pop(field):
            key = json.dumps(row, sort_keys=True, separators=(',', ':'))
            if key not in lookup[field]:
                lookup[field][key] = len(rows)
                rows.append(row)
            offsets.append(lookup[field][key])
        assert [rows[i] for i in offsets] == state[field]
        saved[field + '_row_ids'] = offsets
    return saved


def primary_targets(urls):
    table = dict(name='orders', columns=[dict(name='id', type='integer', position=1),
                                         dict(name='tenant', type='uuid', position=2),
                                         dict(name='code', type='character varying(8)', position=3),
                                         dict(name='price', type='numeric(12,2)', position=4)],
                 indexes=[dict(name='orders_pkey', primary=True, unique=True, isConstraint=True,
                               expressions=['id'])])
    metadata = json.dumps(dict(schemas=[dict(name='public', tables=[table])]))
    for url in urls:
        sql(url, f"UPDATE db_schema SET metadata='{metadata}' WHERE instance='pg' AND db_name IN ('app','extra')")

PG_REMOVE = 'ALTER TABLE public.orders DROP CONSTRAINT orders_pkey;'
PG_RESTORE = PG_REMOVE+'\nALTER TABLE public.orders ADD CONSTRAINT next_pk PRIMARY KEY (tenant, id);'


def maria_target(urls):
    for url in urls:
        sql(url, """INSERT INTO instance(workspace,resource_id,metadata) VALUES ('ws-a','maria','{"engine":"MARIADB"}');
            INSERT INTO db(instance,project,name) VALUES ('maria','alpha','app');
            INSERT INTO db_schema(instance,db_name) VALUES ('maria','app')""")


def mysql_policy(urls):
    for url in urls:
        sql(url, """UPDATE policy SET payload='{"rules":[1,5,6]}'
                   WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")


def preview_policy(urls):
    primary_targets(urls)
    for url in urls:
        sql(url, """UPDATE policy SET payload='{"rules":[1,11]}'
                     WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")


def accounts_catalog(urls):
    catalog=dict(name='app',schemas=[dict(name='public',tables=[dict(name='accounts',columns=[
        dict(name='id',position=1,type='integer'),
        dict(name='amount',position=2,type='bigint',nullable=True),
        dict(name='label',position=3,type='text',nullable=True)]),
        dict(name='flags',columns=[dict(name='enabled',position=1,type='boolean',nullable=True)])])])
    for url in urls:
        sql(url,f"""DELETE FROM policy WHERE type='REVIEW_RULE' AND resource='projects/alpha';
            UPDATE db_schema SET metadata='{json.dumps(catalog)}' WHERE instance='pg' AND db_name='app'""")


def verify(root, urls, ports, source, scope=None):
    prepare(urls)
    synced_targets(urls, 'syntax')
    enable_rule(urls)
    for url in urls:
        sql(url, """UPDATE db_schema SET metadata='{"schemas":[{"name":"public"}]}' WHERE instance='pg'""")
    active = [(port, None) for port in ports]
    cases = []
    identities = [{}, {}]
    history = {k: [] for k in ('comments', 'comments_api', 'audit')}
    lookup = {k: {} for k in history}

    def run(statement, expected, open_count, targets=None):
        if isinstance(statement,list):
            specs=[]
            for item in statement:
                if isinstance(item,dict):
                    specs.append(item)
                    continue
                name,text,dbs=item
                set_sheet(urls,text,targets=dbs)
                config=dict(targets=dbs,sheetSha256=hashlib.sha256(text.encode()).hexdigest())
                specs.append(dict(id=name,changeDatabaseConfig=config))
            for url in urls:
                sql(url,f"""UPDATE plan SET config=jsonb_set(config,'{{specs}}','{json.dumps(specs)}')
                    WHERE project='alpha' AND id=302""")
        else:
            set_sheet(urls, statement, targets=targets)
        attempt = len(cases)
        start = rpc(active, 302)
        states = []
        for url, port, ids in zip(urls, ports, identities):
            wait_for(url, "SELECT status FROM review_run WHERE issue_id=302", 'DONE')
            data = json.loads(sql(url, """SELECT json_build_object(
              'run',(SELECT json_build_array(status,attempt,payload) FROM review_run WHERE issue_id=302),
              'comments',(SELECT json_agg(json_build_array(resource_id,thread_state,payload,
                  creator IS NULL,parent_id IS NULL,created_at=updated_at) ORDER BY created_at)
                  FROM issue_comment WHERE issue_id=302),
              'tasks',(SELECT count(*) FROM task))"""))
            assert data['run'] == ['DONE', attempt, {'approvalInputVersion': '9007199254740993'}], data
            assert data['tasks'] == 0
            rows = data['comments']
            events = []
            for index, row in enumerate(rows):
                assert row[3:] == [True, True, True], row
                row[0] = ids.setdefault(row[0], index)
                assert row[0] == index
                if 'reviewRunCompletion' in row[2]:
                    events.append(row[2]['reviewRunCompletion'])
            assert len(events) == attempt + 1 and events[-1] == expected, (ports.index(port), events[-1], expected)
            assert sum(row[1] == 'OPEN' for row in rows) == open_count, rows
            comments = []
            token = ''
            while True:
                reply = call(port, dict(parent=PARENT, pageSize=100, pageToken=token), '',
                             '/bytebase.v1.IssueService/ListIssueComments',
                             {'Authorization': 'Bearer ' + jwt(OWNER)})
                assert reply['status'] == 200, reply
                page = reply['body']['issueComments']
                assert len(page) == min(100, len(rows) - len(comments)) and page
                comments.extend(page)
                token = reply['body'].get('nextPageToken')
                if not token:
                    break
                assert len(comments) < len(rows)
            assert len(comments) == len(rows)
            assert len({item['name'] for item in comments}) == len(rows)
            for comment in comments:
                assert comment['name'].startswith(PARENT + '/issueComments/')
                comment['name'] = ids[comment['name'].split('/')[-1]]
                assert comment.pop('createTime') == comment.pop('updateTime')
            data['comments_api'] = comments
            data['audit'] = snapshot(url)['audit']
            assert len(data['audit']) == attempt + 1
            for entry in data['audit']:
                assert entry['response'].pop('createTime')
            states.append(data)
        assert states[0] == states[1], states
        cases.append(dict(statement=statement, targets=targets, start=start, state=record_snapshot(states[0], history, lookup), end=rpc(active, 302, 'GetReviewRun')))

    def preview_cases(targets):
        first=len(cases)
        expected=dict(postedCount=1)
        if first:
            expected['attempt']=str(first)
        run(PREVIEW_CREATE,expected,1,targets)
        run(PREVIEW_CREATE+';',dict(attempt=str(first+1),keptCount=1),1,targets)
        run(PREVIEW_EDIT,dict(attempt=str(first+2),supersededCount=1),0,targets)
        reset='COMMENT ON SCHEMA "public" IS NULL'
        generated=PREVIEW_CREATE+';\n'+reset
        run(generated,dict(attempt=str(first+3),postedCount=1),1,targets)
        run(generated+';',dict(attempt=str(first+4),keptCount=1),1,targets)
        run('ALTER TABLE public.reports ADD COLUMN note text;\n'+reset,
            dict(attempt=str(first+5),supersededCount=1),0,targets)
        run(reset,dict(attempt=str(first+6)),0,targets)

    def mysql_keys(instance='mysql'):
        targets=[f'instances/{instance}/databases/app']
        statement='CREATE TABLE entries (id BIGINT UNSIGNED, tenant VARCHAR(16), amount DECIMAL(10, 2), created DATETIME);'
        first=len(cases)
        run(statement,dict(attempt=str(first),postedCount=1),1,targets)
        run(statement,dict(attempt=str(first+1),keptCount=1),1,targets)
        run(statement+'\nALTER TABLE entries ADD PRIMARY KEY (tenant, id);',
            dict(attempt=str(first+2),supersededCount=1),0,targets)
        run(statement.replace('DATETIME);','DATETIME, PRIMARY KEY (amount, id));'),
            dict(attempt=str(first+3)),0,targets)

        missing='CREATE TABLE ledger (id INT, amount BIGINT NOT NULL DEFAULT 0) ENGINE=InnoDB;'
        run(missing,dict(attempt=str(first+4),postedCount=1),1,targets)
        run(missing,dict(attempt=str(first+5),keptCount=1),1,targets)
        run(missing.replace('id INT','id INT PRIMARY KEY'),dict(attempt=str(first+6),supersededCount=1),0,targets)
        add='ALTER TABLE ledger ADD COLUMN fee INT NOT NULL DEFAULT 0;'
        index='ALTER TABLE ledger ADD INDEX by_fee (fee);'
        insert='INSERT INTO ledger (id, fee) VALUES (1, 4), (2, 7);'
        batch='\n'.join([missing,add,index,insert])
        run(batch,dict(attempt=str(len(cases)),postedCount=1),1,targets)
        run(batch,dict(attempt=str(len(cases)),keptCount=1),1,targets)
        run(batch+'\nALTER TABLE ledger ADD PRIMARY KEY (id, fee);',
            dict(attempt=str(len(cases)),supersededCount=1),0,targets)
        run(add+'\n'+index,dict(attempt=str(len(cases))),0,targets)
        wide='INSERT INTO ledger (fee, id, amount) VALUES (-5,2,12), (8,3,22);'
        extended='\n'.join([missing,add,wide])
        run(extended,dict(attempt=str(len(cases)),postedCount=1),1,targets)
        run(extended+'\nALTER TABLE ledger ADD PRIMARY KEY (id);',
            dict(attempt=str(len(cases)),supersededCount=1),0,targets)
        create='CREATE TABLE credits (id INT PRIMARY KEY, amount BIGINT NOT NULL, tax INT NOT NULL DEFAULT 0, points BIGINT NOT NULL DEFAULT 0) ENGINE=InnoDB;'
        insert='INSERT INTO credits (points, id, amount) VALUES (7, 1, 42);'
        run(create+'\n'+insert,dict(attempt=str(len(cases))),0,targets)
        run(missing+'\nINSERT INTO ledger (id) VALUES (1),(2);',dict(attempt=str(len(cases)),postedCount=1),1,targets)
        run(missing.replace('id INT,','id INT PRIMARY KEY,')+'\nINSERT INTO ledger (id) VALUES (1),(2);',
            dict(attempt=str(len(cases)),supersededCount=1),0,targets)
        defaults='INSERT INTO credits (points, id, amount) VALUES (DEFAULT, 2, 27), (9, 3, 8);'
        run(create+'\n'+defaults,dict(attempt=str(len(cases))),0,targets)
        upsert=defaults[:-1]+' ON DUPLICATE KEY UPDATE points=VALUES(points), amount=VALUES(amount);'
        run(create+'\n'+insert+'\n'+upsert,dict(attempt=str(len(cases))),0,targets)
        mysql_policy(urls)
        for predicate in ['id BETWEEN 1 AND 3','id >= 2 AND id <= 4']:
            run(f'UPDATE credits SET points=1 WHERE {predicate};',dict(attempt=str(len(cases))),0,targets)
        reset='UPDATE credits SET points=DEFAULT'
        run(reset+';',dict(attempt=str(len(cases)),postedCount=1),1,targets)
        run(reset+' WHERE id=2;',dict(attempt=str(len(cases)),supersededCount=1),0,targets)
        expression='UPDATE accounts SET amount=amount - 3 WHERE id=1 AND amount=NULL OR NULL<>id;'
        run(expression,dict(attempt=str(len(cases)),postedCount=2),2,targets)
        run(expression,dict(attempt=str(len(cases)),keptCount=2),2,targets)
        fixed='UPDATE accounts SET amount=amount - 3 WHERE id=1 AND amount IS NULL OR id IS NOT NULL;'
        run(fixed,dict(attempt=str(len(cases)),supersededCount=2),0,targets)
        run('DELETE FROM accounts WHERE id=2;',dict(attempt=str(len(cases))),0,targets)

        update='UPDATE accounts SET amount=amount - 3, fee=fee + 3'
        run(update+';',dict(attempt=str(len(cases)),postedCount=1),1,targets)
        run(update+' WHERE id=NULL;',dict(attempt=str(len(cases)),supersededCount=1,postedCount=1),1,targets)
        run(update+' WHERE id IS NULL;',dict(attempt=str(len(cases)),supersededCount=1),0,targets)
        bulk='INSERT INTO accounts (id, amount) VALUES (1, 7),(2,-5), (3, 9);'
        run(bulk,dict(attempt=str(len(cases))),0,targets)
        run(bulk+'\nDELETE FROM accounts;',dict(attempt=str(len(cases)),postedCount=1),1,targets)
        run(bulk+'\nDELETE FROM accounts WHERE id IN (1,2);',
            dict(attempt=str(len(cases)),supersededCount=1),0,targets)

        run(add+'\nDELETE FROM ledger;',dict(attempt=str(len(cases)),postedCount=1),1,targets)
        run(add+'\nDELETE FROM ledger WHERE id=1;',dict(attempt=str(len(cases)),supersededCount=1),0,targets)

    def maria_findings():
        maria_target(urls)
        preview_policy(urls)
        mysql_keys('maria')
        targets=['instances/maria/databases/app']
        run(MYSQL_FILTER,dict(attempt=str(len(cases)),postedCount=1),1,targets)
        run(MYSQL_FILTER,dict(attempt=str(len(cases)),keptCount=1),1,targets)
        run(MYSQL_FIX,dict(attempt=str(len(cases)),supersededCount=1),0,targets)

    def mixed_engines():
        # Identical SQL across dialects posts one finding per engine.
        # Sampling is applied to the plan before grouping and fingerprinting.
        mysql='instances/mysql/databases/app'
        maria='instances/maria/databases/app'
        targets=[maria,mysql]
        def check(statement,dbs,opened,**counts):
            expected=dict(counts)
            if cases:
                expected['attempt']=str(len(cases))
            run(statement,expected,opened,dbs)
        mysql_policy(urls)
        combined=MYSQL_FILTER+'\nDELETE FROM accounts;'
        check(combined,targets,4,postedCount=4)
        check(combined,targets[::-1],4,keptCount=4)
        check(MYSQL_FIX+'\nDELETE FROM accounts WHERE id=1;',targets,0,supersededCount=4)
        check(MYSQL_FILTER,targets,2,postedCount=2)
        check(MYSQL_FILTER,targets[::-1],2,keptCount=2)
        for url in urls:
            sql(url,"UPDATE project SET setting=jsonb_set(setting,'{ciSamplingSize}','1') WHERE resource_id='alpha'")
        check(MYSQL_FILTER,targets,1,keptCount=1,supersededCount=1)
        for url in urls:
            sql(url,"UPDATE project SET setting=setting-'ciSamplingSize' WHERE resource_id='alpha'")
        check(MYSQL_FIX,targets,0,supersededCount=1)
        check('DELETE FROM accounts;',targets[::-1],2,postedCount=2)
        check('DELETE FROM accounts WHERE id=1;',targets,0,supersededCount=2)
        preview_policy(urls)
        for url in urls:
            sql(url,"""INSERT INTO db(instance,project,name) VALUES ('maria','alpha','sibling');
                INSERT INTO db_schema(instance,db_name) VALUES ('maria','sibling')""")
        interleaved=targets+['instances/maria/databases/sibling']
        create='CREATE TABLE ledger (id INT, amount BIGINT NOT NULL DEFAULT 0) ENGINE=InnoDB;'
        check(create,interleaved,2,postedCount=2)
        check(create,interleaved[::-1],2,keptCount=2)
        check(create.replace('id INT','id INT PRIMARY KEY'),interleaved,0,supersededCount=2)

    def multiple_specs():
        mysql_policy(urls)
        pg=['instances/pg/databases/app']
        mysql=['instances/mysql/databases/app']
        maria=['instances/maria/databases/app']
        def check(specs,opened,**counts):
            if cases:
                counts['attempt']=str(len(cases))
            run(specs,counts,opened)
        first=('first','DELETE FROM public.accounts;',pg)
        other=('second',MYSQL_FILTER,mysql)
        corrected=('second',MYSQL_FIX,mysql)
        final=('first','DELETE FROM public.accounts WHERE id = 1;',pg)
        check([first,other],2,postedCount=2)
        check([other,first],2,keptCount=2)
        check([first,corrected],1,keptCount=1,supersededCount=1)
        check([final,corrected],0,supersededCount=1)
        # Two independent spec identities can point at the very same blob.
        sibling=('third',MYSQL_FILTER,maria)
        check([final,other,sibling],2,postedCount=2)
        check([sibling,other,final],2,keptCount=2)
        check([final,corrected,('third',MYSQL_FIX,maria)],0,supersededCount=2)
        for url in urls:
            sql(url,"""UPDATE plan SET config=jsonb_set(config,'{specs}',jsonb_build_array(config#>'{specs,0}'))
                WHERE project='alpha' AND id=302""")

    def review_targets():
        mysql_policy(urls)
        for url in urls:
            sql(url,"""INSERT INTO instance(workspace,resource_id,metadata) VALUES
                ('ws-a','cache','{"engine":"REDIS"}');
                INSERT INTO db(instance,project,name) VALUES ('cache','alpha','app')""")
        pg='instances/pg/databases/app'
        cache='instances/cache/databases/app'
        columnar='instances/columnar/databases/app'
        first=('first',DELETE,[pg])
        second=('second',DELETE,[pg])
        fixed='DELETE FROM public.accounts WHERE id = 1;'
        clean=('first',fixed,[pg])
        release=dict(id='release',changeDatabaseConfig=dict(targets=[pg],release='projects/alpha/releases/r'))
        creation=dict(id='create',createDatabaseConfig=dict(target='instances/pg',database='demo',characterSet='UTF8'))
        def check(specs,opened,**counts):
            if cases:
                counts['attempt']=str(len(cases))
            run(specs,counts,opened)
        check([first,second],2,postedCount=2)
        check([second,first],2,keptCount=2)
        check([second,clean],1,keptCount=1,supersededCount=1)
        check([clean,('second',fixed,[pg])],0,supersededCount=1)
        check([creation,first,release],1,postedCount=1)
        check([release,first,creation],1,keptCount=1)
        check([creation,clean,release],0,supersededCount=1)
        mixed=('mixed',DELETE,[cache,pg,columnar])
        check([mixed],1,postedCount=1)
        check([('mixed',DELETE,[pg])],1,keptCount=1)
        for url in urls:
            sql(url,"UPDATE project SET setting=jsonb_set(setting,'{ciSamplingSize}','1') WHERE resource_id='alpha'")
        check([mixed],0,supersededCount=1)
        for url in urls:
            sql(url,"UPDATE project SET setting=setting-'ciSamplingSize' WHERE resource_id='alpha'")
        check([('mixed',DELETE,[columnar,pg,cache])],1,postedCount=1)
        check([('mixed',fixed,[columnar,pg,cache])],0,supersededCount=1)

        # These targets have no standard V2 reviewer. They still consume
        # sampling slots and must resolve before the reviewer is skipped.
        skipped=['bigquery','cassandra','cockroachdb','cosmosdb','databricks','doris','dynamodb',
                 'elasticsearch','hive','mongodb','redshift','spanner','starrocks','trino']
        for url in urls:
            names=','.join(f"'{name}'" for name in skipped)
            sql(url,f"""INSERT INTO instance(workspace,resource_id,metadata)
                    SELECT 'ws-a','cap-'||name,jsonb_build_object('engine',upper(name))
                    FROM unnest(ARRAY[{names}]) AS name;
                INSERT INTO db(instance,project,name)
                    SELECT 'cap-'||name,'alpha','app' FROM unnest(ARRAY[{names}]) AS name""")
        others=[f'instances/cap-{name}/databases/app' for name in skipped]
        # A stale cross-project target must stay unclaimed even when its
        # engine has no reviewer. A later sibling proves the worker ran.
        rust=urls[1]
        sql(rust,"""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','other-cap','Other');
            INSERT INTO db(instance,project,name) VALUES ('cap-trino','other-cap','other');
            INSERT INTO plan(project,id,creator,name,description,config)
            SELECT project,299,creator,name,description,jsonb_set(config,
                '{specs,0,changeDatabaseConfig,targets}', '["instances/cap-trino/databases/other"]')
              FROM plan WHERE project='alpha' AND id=301;
            INSERT INTO issue(project,id,plan_id,creator,name,type,status,payload)
              VALUES ('alpha',299,299,'a@example.com','Review','DATABASE_CHANGE','OPEN','{"draft":true}');
            INSERT INTO review_run(project,issue_id,status,payload)
              VALUES ('alpha',299,'AVAILABLE','{"approvalInputVersion":"9007199254740993"}')""")
        check([('caps',DELETE,others)],0)
        check([('caps',DELETE,others+[pg])],1,postedCount=1)
        check([('caps',DELETE,[pg]+others)],1,keptCount=1)
        check([('caps',DELETE,others)],0,supersededCount=1)
        assert sql(rust,"""SELECT status FROM review_run WHERE project='alpha' AND issue_id=299
            AND NOT EXISTS(SELECT FROM issue_comment WHERE project='alpha' AND issue_id=299)""")=='AVAILABLE'
        sql(rust,"DELETE FROM review_run WHERE project='alpha' AND issue_id=299")

    def default_writes():
        accounts_catalog(urls)
        def check(stmt,opened,**counts):
            if cases:
                counts['attempt']=str(len(cases))
            run(stmt,counts,opened)
        check(DELETE,1,postedCount=1)
        check(DELETE,1,keptCount=1)
        clean='DELETE FROM public.accounts WHERE id = 1;'
        check(clean,0,supersededCount=1)
        update='UPDATE public.accounts SET amount=1;'
        check(update,1,postedCount=1)
        check(update[:-1]+' WHERE id = NULL;',1,postedCount=1,supersededCount=1)
        check(update[:-1]+' WHERE id IS NULL;',0,supersededCount=1)
        check(DELETE+'\n'+update,2,postedCount=2)
        check(clean+'\n'+update,1,keptCount=1,supersededCount=1)
        check(clean+'\n'+update[:-1]+' WHERE amount IS NOT NULL;',0,supersededCount=1)
        text="UPDATE public.accounts SET label='O''Brien';"
        flag="UPDATE public.flags SET enabled=TRUE;"
        check(text,1,postedCount=1)
        check(text[:-1]+" WHERE label = NULL;",1,postedCount=1,supersededCount=1)
        check(text[:-1]+" WHERE label IS NULL;",0,supersededCount=1)
        check(flag,1,postedCount=1)
        check(flag[:-1]+" WHERE enabled = FALSE;",0,supersededCount=1)
        check(text+'\n'+flag,2,postedCount=2)
        check(text[:-1]+" WHERE label = 'active';\n"+flag,1,keptCount=1,supersededCount=1)
        check(clean+"\nDELETE FROM public.flags WHERE enabled = TRUE;",0,supersededCount=1)
        amount="UPDATE public.accounts SET amount=amount + 5;"
        suffix="UPDATE public.accounts SET label=label || ' and more';"
        filtered=amount[:-1]+" WHERE id BETWEEN -2 AND 8 AND label = 'AND OR' OR amount = NULL;"
        check(filtered,1,postedCount=1)
        check(filtered,1,keptCount=1)
        check(filtered.replace('amount = NULL','amount IS NULL'),0,supersededCount=1)
        check("DELETE FROM public.accounts WHERE id NOT IN (1, 2, 3) AND amount >= -5;",0)
        check("UPDATE public.flags SET enabled=TRUE WHERE enabled = FALSE OR enabled IS NULL;",0)
        check(amount,1,postedCount=1)
        check(amount[:-1]+" WHERE id = 1;",0,supersededCount=1)
        check(suffix,1,postedCount=1)
        check(suffix[:-1]+" WHERE label IS NOT NULL;",0,supersededCount=1)
        check(amount[:-1]+" WHERE amount <> NULL;",1,postedCount=1)
        check("UPDATE public.accounts SET amount=amount / 5 WHERE amount IS NOT NULL;",0,supersededCount=1)
        batch="INSERT INTO public.accounts (id, amount, label) VALUES (1, 2, 'O''Brien; x'), (2, -1, 'a),(');"
        boolean="INSERT INTO public.flags(enabled) VALUES (TRUE), (FALSE), (NULL);"
        check(batch,0)
        check(batch+'\n'+update,1,postedCount=1)
        check(batch+'\n'+update,1,keptCount=1)
        check(batch+'\n'+boolean,0,supersededCount=1)
        check(boolean+'\n'+DELETE,1,postedCount=1)
        check("INSERT INTO public.accounts (id, label) VALUES (1, NULL);",0,supersededCount=1)
        # Resolve the conflict key on synchronized metadata before an
        # upsert can close an existing REQUIRE_WHERE thread.
        for url in urls:
            sql(url,"""UPDATE db_schema SET metadata=jsonb_set(metadata::jsonb,'{schemas,0,tables,0,indexes}',
                '[{"name":"accounts_pkey","unique":true,"primary":true,"isConstraint":true,"expressions":["id"]}]')
                WHERE instance='pg' AND db_name='app'""")
        upsert="INSERT INTO public.accounts (id, amount) VALUES (1, 42) ON CONFLICT (id) DO UPDATE SET amount=excluded.amount;"
        check(upsert,0)
        check(batch+'\n'+upsert,0)
        check(upsert+'\n'+update,1,postedCount=1)
        check(upsert+'\n'+update,1,keptCount=1)
        check(upsert,0,supersededCount=1)
        check("INSERT INTO public.accounts (id, label) VALUES (1, 'O''Brien') ON CONFLICT (id) DO UPDATE SET label=EXCLUDED.label;",0)
        for url in urls:
            sql(url,"""INSERT INTO policy(workspace,resource_type,resource,type,enforce,payload)
                VALUES ('ws-a','PROJECT','projects/alpha','REVIEW_RULE',true,'{"rules":[1,2,5,6]}')""")
        check(DELETE,1,postedCount=1)
        check(clean,0,supersededCount=1)

    def mysql_default_writes():
        for url in urls:
            sql(url,"DELETE FROM policy WHERE type='REVIEW_RULE' AND resource='projects/alpha'")
            for engine,integer in [('mysql','int'),('maria','int(11)')]:
                table=dict(name='accounts',engine='InnoDB',charset='utf8mb4',collation='utf8mb4_bin',
                           columns=[dict(name='id',type=integer,position=1),
                                    dict(name='amount',type='bigint',position=2,nullable=True),
                                    dict(name='label',type='text',position=3,nullable=True)])
                catalog=dict(name='app',schemas=[dict(tables=[table])])
                sql(url,f"UPDATE db_schema SET metadata='{json.dumps(catalog)}' WHERE instance='{engine}' AND db_name='app'")
        def check(stmt,engines,opened,**counts):
            if cases:
                counts['attempt']=str(len(cases))
            run(stmt,counts,opened,[f'instances/{name}/databases/app' for name in engines])
        for engine in ['mysql','maria']:
            check('DELETE FROM accounts;',[engine],1,postedCount=1)
            check('DELETE FROM accounts WHERE id = 2;',[engine],0,supersededCount=1)
            check("UPDATE accounts SET label='active' WHERE amount = NULL;",[engine],1,postedCount=1)
            check("UPDATE accounts SET label='active' WHERE amount IS NULL;",[engine],0,supersededCount=1)
        both=['mysql','maria']
        filtered="UPDATE accounts SET label='AND' WHERE id BETWEEN 1 AND 3 OR amount = NULL;"
        check(filtered,both,2,postedCount=2)
        check(filtered,both,2,keptCount=2)
        check(filtered.replace('amount = NULL','amount <=> NULL'),both,0,supersededCount=2)
        check("DELETE FROM accounts WHERE id >= -2 AND id <= 4 AND label = 'a OR b';",both,0)
        check("UPDATE accounts SET amount=18 WHERE id IN (1,2, 3) AND amount IS NOT NULL;",both,0)
        check('UPDATE accounts SET amount=42;',both,2,postedCount=2)
        check('UPDATE accounts SET amount=42;',both,2,keptCount=2)
        check('UPDATE accounts SET amount=42 WHERE id = NULL;',both,2,postedCount=2,supersededCount=2)
        check('UPDATE accounts SET amount=42 WHERE id <=> NULL;',both,0,supersededCount=2)
        insert='INSERT INTO accounts (amount, id) VALUES (7, 1), (-2, 2);'
        check(insert,both,0)
        unsafe=insert+'\nDELETE FROM accounts;'
        check(unsafe,both,2,postedCount=2)
        check(unsafe,both[::-1],2,keptCount=2)
        check(insert,both,0,supersededCount=2)
        for url in urls:
            sql(url,"""UPDATE db_schema SET metadata=jsonb_set(metadata::jsonb,'{schemas,0,tables,0,indexes}',
                    '[{"name":"PRIMARY","primary":true,"unique":true,"expressions":["id"]}]')
                WHERE instance IN ('mysql','maria') AND db_name='app'""")
        upsert=insert[:-1]+' ON DUPLICATE KEY UPDATE amount=VALUES(amount);'
        check(upsert,both,0)
        check(upsert+'\nUPDATE accounts SET amount=1;',both,2,postedCount=2)
        check(insert+'\n'+upsert,both,0,supersededCount=2)
        for url in urls:
            sql(url,"""INSERT INTO policy(workspace,resource_type,resource,type,enforce,payload)
                VALUES ('ws-a','PROJECT','projects/alpha','REVIEW_RULE',true,'{"rules":[1,2,5,6]}')""")
        check('DELETE FROM accounts;',both,2,postedCount=2)
        check('DELETE FROM accounts WHERE id IS NOT NULL;',both,0,supersededCount=2)

    def default_rules():
        for url in urls:
            sql(url,"""DELETE FROM policy WHERE type='REVIEW_RULE' AND resource='projects/alpha';
                UPDATE db_schema SET metadata='{"schemas":[{"name":"public"}]}'
                WHERE instance='pg' AND db_name='app'""")
        def check(stmt,opened,**counts):
            if cases:
                counts['attempt']=str(len(cases))
            run(stmt,counts,opened)
        keyed='CREATE TABLE public.reports (id INTEGER PRIMARY KEY);'
        check(PREVIEW_CREATE,1,postedCount=1)
        check(PREVIEW_CREATE+';',1,keptCount=1)
        check(keyed,0,supersededCount=1)
        for url in urls:
            sql(url,"""INSERT INTO policy(workspace,resource_type,resource,type,enforce,payload)
                VALUES ('ws-a','WORKSPACE','workspaces/ws-a','REVIEW_RULE',true,
                '{"rules":["SYNTAX","WALK_THROUGH","REQUIRE_PRIMARY_KEY"]}')""")
        reset=PREVIEW_CREATE+';\nCOMMENT ON SCHEMA "public" IS NULL'
        check(reset,1,postedCount=1)
        for url in urls:
            sql(url,"""INSERT INTO policy(workspace,resource_type,resource,type,enforce,payload)
                VALUES ('ws-a','PROJECT','projects/alpha','REVIEW_RULE',true,
                '{"rules":["REQUIRE_PRIMARY_KEY"]}')""")
        # A project policy without SYNTAX disables even inherited rules.
        check(reset,0,supersededCount=1)
        for url in urls:
            sql(url,"UPDATE policy SET enforce=false WHERE type='REVIEW_RULE' AND resource='projects/alpha'")
        check(reset,1,postedCount=1)
        check(keyed,0,supersededCount=1)
        for url in urls:
            sql(url,"""DELETE FROM policy WHERE type='REVIEW_RULE' AND resource='workspaces/ws-a';
                UPDATE policy SET enforce=true WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
        enable_rule(urls)

    def nested_conditions():
        for targets, statement, corrected in [
            (['instances/mysql/databases/app'], MYSQL_FILTER, MYSQL_FIX),
            (['instances/mysql/databases/app'],
             'DELETE FROM accounts WHERE (NULL<>amount) XOR (NOT id=NULL);',
             'DELETE FROM accounts WHERE (NULL<=>amount) XOR (NOT id IS NULL);'),
            (['instances/mysql/databases/app'],
             "UPDATE accounts SET note='café OR x=NULL' WHERE (note NOT LIKE 'Đà AND %' AND active IS TRUE) OR id=NULL;",
             "UPDATE accounts SET note='it''s ok' WHERE note IN ('a,b','b OR c') AND active=TRUE AND id IS NULL;"),
            (['instances/pg/databases/app'],
             'DELETE FROM public.accounts WHERE NOT ((id = NULL OR amount = 1) AND id IN (2, 3));',
             'DELETE FROM public.accounts WHERE NOT ((id IS NULL OR amount = 1) AND id IN (2, 3));'),
        ]:
            count = 2 if 'NULL<>amount' in statement else 1
            run(statement, dict(attempt=str(len(cases)), postedCount=count), count, targets)
            run(statement, dict(attempt=str(len(cases)), keptCount=count), count, targets)
            run(corrected, dict(attempt=str(len(cases)), supersededCount=count), 0, targets)

    def correction(issue, instance, mixed, fixed):
        # An open review finding holds the automatic rollout on a submitted
        # issue. A second review after a plan edit retires the old thread.
        # Keep execution manual so the new task can be inspected before claim.
        for url in urls:
            sql(url, f"""UPDATE instance SET environment='prod' WHERE resource_id IN ('pg','mysql');
                UPDATE policy SET payload='{{"automatic":false}}'
                  WHERE resource='environments/prod' AND type='ROLLOUT';
                INSERT INTO plan(project,id,creator,name,description,config)
                  SELECT 'alpha',{issue},creator,'Correction','',config FROM plan
                  WHERE project='alpha' AND id=302;
                INSERT INTO issue(project,id,plan_id,creator,name,type,status,payload)
                  VALUES ('alpha',{issue},{issue},'a@example.com','Correction','DATABASE_CHANGE','OPEN',
                         '{{"approval":{{"approvalFindingDone":true,"approvalInputVersion":"9007199254740993"}}}}')""")

        initial_audits = len(cases)
        for attempt, statement in enumerate([mixed, fixed]):
            set_sheet(urls, statement, issue, [f'instances/{instance}/databases/app'])
            if attempt:
                for url in urls:
                    sql(url, f"""UPDATE plan SET config=jsonb_set(config,'{{approvalInputVersion}}','"9007199254740994"')
                        WHERE project='alpha' AND id={issue};
                        UPDATE issue SET payload=jsonb_set(payload,'{{approval,approvalInputVersion}}','"9007199254740994"')
                        WHERE project='alpha' AND id={issue}""")
            start = rpc(active, issue)
            states = []
            for url in urls:
                wait_for(url, f"SELECT status FROM review_run WHERE project='alpha' AND issue_id={issue}", 'DONE')
                if attempt:
                    wait_for(url, f"SELECT status FROM issue WHERE project='alpha' AND id={issue}", 'DONE')
                state = json.loads(sql(url, f"""SELECT json_build_object(
                    'issue',i.status,'rollout',p.config->'hasRollout',
                    'review',json_build_array(r.status,r.attempt,r.payload,
                        EXISTS(SELECT FROM replica_heartbeat h WHERE h.replica_id=r.replica_id)),
                    'comments',(SELECT json_agg(json_build_array(thread_state,payload) ORDER BY created_at)
                        FROM issue_comment WHERE project='alpha' AND issue_id={issue}),
                    'tasks',(SELECT json_agg(json_build_array(instance,db_name,environment,type,payload) ORDER BY id)
                        FROM task WHERE project='alpha' AND plan_id={issue}),
                    'runs',(SELECT count(*) FROM task_run WHERE project='alpha'))
                    FROM plan p JOIN issue i ON p.project=i.project AND p.id=i.plan_id
                    JOIN review_run r ON i.project=r.project AND i.id=r.issue_id
                    WHERE p.project='alpha' AND p.id={issue}"""))
                assert state['review'] == ['DONE', attempt, {'approvalInputVersion':str(9007199254740993 + attempt)}, True],state
                thread, = [c for c in state['comments'] if 'reviewMetadata' in c[1]]
                assert thread[0] == ('RESOLVED' if attempt else 'OPEN'),state
                assert state['runs'] == 0,state
                if attempt:
                    assert thread[1]['reviewMetadata']['superseded'] and state['rollout'],state
                    task, = state['tasks']
                    assert task[:3] == [instance,'app','prod'],task
                    assert task[4]['sheetSha256'] == hashlib.sha256(fixed.encode()).hexdigest(),task
                else:
                    assert state['issue']=='OPEN' and not state['rollout'] and not state['tasks'],state
                audit = snapshot(url)['audit']
                assert len(audit) == initial_audits + attempt + 1, audit[-1]
                state['audit'] = audit[-1]
                assert state['audit']['response'].pop('createTime')
                states.append(state)
            assert states[0] == states[1],states
            cases.append(dict(instance=instance, statement=statement, start=start, state=states[0], end=rpc(active,issue,'GetReviewRun')))

    def column_drops():
        # The same SQL addresses both targets. Only app loses its primary
        # key, and reversing the plan target order preserves both threads.
        def review(statement,targets,opened,**counts):
            run(statement,dict(attempt=str(len(cases)),**counts),opened,targets)
        for url in urls:
            sql(url,"""INSERT INTO db(instance,project,name) VALUES ('pg','alpha','column_test');
                INSERT INTO db_schema(instance,db_name) VALUES ('pg','column_test');
                UPDATE policy SET payload='{"rules":[1,7,11]}'
                    WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
        def catalog(instance,db,key):
            pg=instance=='pg'
            table=dict(name='orders',columns=[dict(name=name,position=i,type='integer' if pg else 'int')
                                              for i,name in enumerate(('id','tenant','price'),1)],
                       indexes=[dict(name='orders_pkey' if pg else 'PRIMARY',expressions=key,
                                     primary=True,unique=True,isConstraint=pg)])
            data=json.dumps(dict(schemas=[dict(name='public' if pg else '',tables=[table])]))
            for url in urls:
                assert sql(url,f"""UPDATE db_schema SET metadata='{data}' WHERE instance='{instance}'
                    AND db_name='{db}' RETURNING 1""")=='1'
        catalog('pg','app',['id','tenant'])
        catalog('pg','column_test',['tenant'])
        pg=['instances/pg/databases/column_test','instances/pg/databases/app']
        statement='ALTER TABLE public.orders DROP COLUMN id;'
        review(statement,pg,2,postedCount=2)
        review(statement,pg[::-1],2,keptCount=2)
        for url in urls:
            sql(url,"""UPDATE policy SET payload='{"rules":["SYNTAX","REQUIRE_PRIMARY_KEY"]}'
                WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
        review(statement,pg,1,keptCount=1,supersededCount=1)
        review('ALTER TABLE public.orders DROP COLUMN price;',pg,0,supersededCount=1)
        def sample(n):
            for url in urls:
                sql(url,f"""UPDATE project SET setting=jsonb_set(setting,'{{ciSamplingSize}}','{n}'::jsonb)
                    WHERE resource_id='alpha'""")
        # Sampling applies before sorting, grouping by dialect or reading
        # schemas. The leading database changes which key is examined.
        sample(1)
        review(statement,pg,0)
        review(statement,pg[::-1],1,postedCount=1)
        review(statement,[pg[1],'instances/mysql/databases/app'],1,keptCount=1)
        sample(2)
        review(statement,pg,1,keptCount=1)
        sample(0)
        review(statement,pg[1:],1,keptCount=1)
        restore=statement+'\nALTER TABLE public.orders ADD CONSTRAINT orders_next PRIMARY KEY (tenant, price);'
        review(restore,pg[1:],0,supersededCount=1)
        mysql=['instances/mysql/databases/app']
        statement='ALTER TABLE orders DROP COLUMN id;'
        catalog('mysql','app',['id'])
        review(statement,mysql,1,postedCount=1)
        review(statement,mysql,1,keptCount=1)
        catalog('mysql','app',['id','tenant'])
        review(statement,mysql,0,supersededCount=1)

        # MariaDB consults the synchronized schema for an implicit loss.
        maria=['instances/maria/databases/app']
        catalog('maria','app',['id'])
        review(statement,maria,1,postedCount=1)
        catalog('maria','app',['id','tenant'])
        review(statement,maria,0,supersededCount=1)
        for url in urls:
            sql(url,"""UPDATE policy SET payload='{"rules":[1,7,8,9,10,11]}'
                       WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
        review(statement,maria,1,postedCount=1)
        review(statement,maria,1,keptCount=1)
        key='ALTER TABLE orders DROP PRIMARY KEY;'
        review(key,maria,2,postedCount=2,supersededCount=1)
        review(key,maria,2,keptCount=2)
        replacement=key+'\nALTER TABLE orders ADD PRIMARY KEY (tenant, price);'
        review(replacement,maria,1,keptCount=1,supersededCount=1)
        changes='\n'.join(['ALTER TABLE orders RENAME COLUMN price TO total;',
                           'ALTER TABLE orders RENAME TO purchases;',
                           'DROP TABLE archive_orders;', 'DROP VIEW open_orders;',
                           'TRUNCATE TABLE scratch;'])
        review(changes,maria,5,postedCount=5,supersededCount=1)
        review(changes,maria,5,keptCount=5)
        for url in urls:
            sql(url,"""UPDATE policy SET payload='{"rules":["SYNTAX","REQUIRE_PRIMARY_KEY"]}'
                       WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
        review(replacement,maria,0,supersededCount=5)

        # A key-removal thread holds automatic rollout until a replacement
        # sheet restores a key under a new approval input version.
        correction(305,'pg','ALTER TABLE public.orders DROP COLUMN id;',restore)

    def mysql_correction():
        mysql_policy(urls)
        correction(304, 'mysql', MYSQL_FILTER, MYSQL_FIX)

    if scope=='filters-only':
        maria_target(urls)
        default_writes()
        mysql_default_writes()
        return cases,[],history
    if scope=='mysql-writes-only':
        maria_target(urls)
        mysql_default_writes()
        return cases,[],history
    if scope=='writes-only':
        default_writes()
        return cases,[],history
    if scope=='default-only':
        default_rules()
        return cases,[],history
    if scope=='targets-only':
        review_targets()
        return cases,[],history
    if scope=='specs-only':
        maria_target(urls)
        multiple_specs()
        return cases,[],history
    if scope=='mixed-only':
        maria_target(urls)
        mixed_engines()
        return cases,[],history
    if scope=='preview-only':
        preview_policy(urls)
        preview_cases(['instances/pg/databases/app'])
        mysql_keys()
        nested_conditions()
        maria_findings()
        mixed_engines()
        column_drops()
        mysql_correction()
        return cases,[],history

    run(DELETE, dict(postedCount=1), 1)
    for url in urls:
        sql(url, """UPDATE issue_comment SET thread_state='RESOLVED'
                   WHERE issue_id=302 AND payload ? 'reviewMetadata'""")
    batch = '\n'.join([UPDATE, DELETE])
    run(batch, dict(attempt='1', keptCount=1, postedCount=1), 1)
    web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/issue-comments.mjs',
        *(f'http://127.0.0.1:{port}' for port in ports), auth_descriptor(source, 'go', root), 'findings'],
        input=jwt(OWNER), text=True))
    assert len(web) == 4
    for url in urls:
        sql(url, """UPDATE issue_comment SET payload=jsonb_set(payload,'{reviewMetadata,priority}','"P2"')
                   || '{"comment":"earlier wording"}' WHERE issue_id=302 AND thread_state='RESOLVED'""")
    run(batch, dict(attempt='2', keptCount=2), 2)
    run(UPDATE, dict(attempt='3', keptCount=1, supersededCount=1), 1)
    for url in urls:
        sql(url, """UPDATE issue_comment SET thread_state='OPEN'
                   WHERE issue_id=302 AND payload#>>'{reviewMetadata,superseded}'='true'""")
    run(DELETE, dict(attempt='4', postedCount=1, supersededCount=1), 1)
    run('SELECT 42;', dict(attempt='5', supersededCount=1), 0)
    run(DELETE + '\n' + DELETE, dict(attempt='6', postedCount=2), 2)
    run(batch + '\n' + DELETE, dict(attempt='7', postedCount=1, supersededCount=2), 1)
    run('\r\n'.join([DELETE, DELETE, UPDATE]), dict(attempt='8', keptCount=1), 1)
    run((DELETE + '\n') * 51, dict(attempt='9', postedCount=1, supersededCount=1), 1)
    for url in urls:
        sql(url, """INSERT INTO db(instance,project,name) VALUES ('pg','alpha','extra');
                    INSERT INTO db_schema(instance,db_name,metadata) VALUES ('pg','extra','{"schemas":[{"name":"public"}]}');
                    UPDATE policy SET payload='{"rules":[1,5,6,7,8,10]}'
                    WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
    both = ['instances/pg/databases/extra', 'instances/pg/databases/app']
    drop = 'DROP TABLE public.accounts;'
    truncate = 'TRUNCATE TABLE public.other;'
    comparison = 'DELETE FROM public.accounts WHERE "amount" = NULL;'
    changes = '\n'.join([drop, truncate, comparison, DELETE])
    run(changes, dict(attempt='10', postedCount=4, supersededCount=1), 4, both)
    run(changes, dict(attempt='11', keptCount=4), 4, both[::-1])
    run(changes, dict(attempt='12', postedCount=4, supersededCount=4), 4)
    mixed = '\n'.join(['DROP VIEW public.v;', truncate, drop, 'DROP VIEW public.w;', comparison])
    run(mixed, dict(attempt='13', keptCount=2, postedCount=1, supersededCount=2), 3)
    shared = '\n'.join([comparison] * 3)
    run(shared, dict(attempt='14', postedCount=1, supersededCount=3), 1)
    advice = shared.replace('= NULL', '!= NULL', 1)
    run(advice, dict(attempt='15', postedCount=1, supersededCount=1), 1)
    run('SELECT 42;', dict(attempt='16', supersededCount=1), 0)
    run('DELETE FROM public.select;', dict(attempt='17', postedCount=1), 1)
    mysql = ['instances/mysql/databases/app']
    changes = '\n'.join(['DELETE FROM accounts;', 'UPDATE accounts SET amount=0;',
                         'DROP TABLE accounts;', 'TRUNCATE TABLE other;',
                         'DELETE FROM accounts WHERE amount = NULL;'])
    run(changes, dict(attempt='18', postedCount=5, supersededCount=1), 5, mysql)
    run(changes, dict(attempt='19', keptCount=5), 5, mysql)
    run('SELECT 42;', dict(attempt='20', supersededCount=5), 0, mysql)
    alter = '\n'.join(['ALTER TABLE accounts RENAME COLUMN amount TO total;',
                       'ALTER TABLE accounts DROP COLUMN extra;',
                       'ALTER TABLE accounts RENAME TO payments;'])
    run(alter, dict(attempt='21', postedCount=3), 3, mysql)
    run(alter.replace('TABLE accounts', 'TABLE public.accounts'),
        dict(attempt='22', postedCount=3, supersededCount=3), 3)
    for url in urls:
        sql(url, """UPDATE policy SET payload='{"rules":["SYNTAX","REQUIRE_PRIMARY_KEY"]}'
                    WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
    missing = 'CREATE TABLE public.logs (id BIGINT NOT NULL, message TEXT);'
    keyed = missing.replace('BIGINT NOT NULL', 'BIGINT PRIMARY KEY')
    run(missing, dict(attempt='23', postedCount=1, supersededCount=3), 1, both)
    run(missing, dict(attempt='24', keptCount=1), 1, both[::-1])
    run(keyed, dict(attempt='25', supersededCount=1), 0, both)
    for url in urls:
        sql(url, """UPDATE policy SET payload='{"rules":[1,11]}'
                    WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
    run(missing.replace('public.', ''), dict(attempt='26', postedCount=1), 1, mysql)
    run(keyed.replace('public.', ''), dict(attempt='27', supersededCount=1), 0, mysql)
    for url in urls:
        sql(url, """INSERT INTO db(instance,project,name) VALUES ('pg','alpha','absent');
                    INSERT INTO db_schema(instance,db_name) VALUES ('pg','absent')""")
    absent = ['instances/pg/databases/absent']
    run(missing, dict(attempt='28'), 0, absent)
    run(missing, dict(attempt='29', postedCount=1), 1, absent + both)
    run(missing, dict(attempt='30', keptCount=1), 1, both)
    composite = 'CREATE TABLE public.logs (id INT, seq INT, PRIMARY KEY (id, seq));'
    run(composite, dict(attempt='31', supersededCount=1), 0)
    run(composite.replace('public.', ''), dict(attempt='32'), 0, mysql)
    batch = '\n'.join([composite, missing.replace('logs', 'events'), missing.replace('logs', 'messages')])
    run(batch, dict(attempt='33', postedCount=2), 2)
    run(batch.replace('public.', ''), dict(attempt='34', postedCount=2, supersededCount=2), 2, mysql)
    for url in urls:
        sql(url, """UPDATE policy SET payload='{"rules":["SYNTAX","REQUIRE_IS_NULL","REQUIRE_WHERE"]}'
                    WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
    clean = 'UPDATE public.accounts SET amount=amount + 1 WHERE id BETWEEN 2 AND 4;'
    missing = 'UPDATE public.accounts SET amount=amount - 1;'
    comparison = 'UPDATE public.accounts SET amount=NULL WHERE NULL <> id;'
    mixed = '\n'.join([clean, missing, comparison])
    run(mixed, dict(attempt='35', postedCount=2, supersededCount=2), 2, both)
    run('\n'.join([comparison, clean, missing]), dict(attempt='36', keptCount=2), 2, both[::-1])
    fixed = clean + '\nDELETE FROM public.accounts WHERE amount IS NOT NULL;'
    run(fixed, dict(attempt='37', supersededCount=2), 0, both)
    run(mixed.replace('public.', ''), dict(attempt='38', postedCount=2), 2, mysql)
    run(fixed.replace('public.', ''), dict(attempt='39', supersededCount=2), 0, mysql)
    for url in urls:
        sql(url, """UPDATE policy SET payload='{"rules":[1,5]}'
                    WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
    run(mixed, dict(attempt='40', postedCount=1), 1, both)
    enable_rule(urls)
    run(mixed, dict(attempt='41', postedCount=1, supersededCount=1), 1, both)
    run(fixed, dict(attempt='42', supersededCount=1), 0, both)

    for url in urls:
        sql(url, """UPDATE policy SET payload='{"rules":[1,11]}'
                    WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
    unkeyed = 'CREATE TABLE public.items (id INT, tenant BIGINT);'
    attach = 'ALTER TABLE public.items ADD PRIMARY KEY (tenant, id);'
    pending = unkeyed + '\n' + 'CREATE TABLE public.notes (id INT);'
    run(pending, dict(attempt='43', postedCount=2), 2, both)
    run(pending + '\n' + attach, dict(attempt='44', keptCount=1, supersededCount=1), 1, both[::-1])
    completed = pending + '\n' + attach + '\nALTER TABLE public.notes ADD PRIMARY KEY (id);'
    run(completed, dict(attempt='45', supersededCount=1), 0, both)
    run(unkeyed.replace('public.', ''), dict(attempt='46', postedCount=1), 1, mysql)
    run((unkeyed + '\n' + attach).replace('public.', ''), dict(attempt='47', supersededCount=1), 0, mysql)
    run(unkeyed, dict(attempt='48', postedCount=1), 1, both)
    named = attach.replace('ADD PRIMARY', 'ADD CONSTRAINT items_by_tenant PRIMARY')
    run(unkeyed + '\n' + named, dict(attempt='49', supersededCount=1), 0, both)
    enable_rule(urls)

    unfiltered = "UPDATE public.accounts SET note=note || '; O''Brien';"
    pattern = unfiltered[:-1] + " WHERE note ILIKE 'a!_%' ESCAPE '!';"
    run(unfiltered, dict(attempt='50', postedCount=1), 1, both)
    run(pattern, dict(attempt='51', supersededCount=1), 0, both[::-1])
    run("DELETE FROM public.accounts WHERE note NOT LIKE 'keep%';", dict(attempt='52'), 0, both)

    for url in urls:
        sql(url, """UPDATE policy SET payload='{"rules":["SYNTAX","DISALLOW_DROP_CONSTRAINT"]}'
                    WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
    drops = ['ALTER TABLE accounts DROP PRIMARY KEY;', 'ALTER TABLE orders DROP FOREIGN KEY fk_owner;',
             'ALTER TABLE accounts DROP CHECK ck_amount;', 'ALTER TABLE orders DROP CONSTRAINT uk_code;']
    run('\n'.join(drops[:2]), dict(attempt='53', postedCount=2), 2, mysql)
    run('\n'.join(drops), dict(attempt='54', postedCount=1, supersededCount=2), 1, mysql)
    for url in urls:
        sql(url, """UPDATE policy SET payload='{"rules":[1,9]}'
                    WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
    run('\n'.join(reversed(drops)), dict(attempt='55', keptCount=1), 1, mysql)
    run('DROP INDEX `PRIMARY` ON accounts;', dict(attempt='56', postedCount=1, supersededCount=1), 1, mysql)
    run('SELECT 42;', dict(attempt='57', supersededCount=1), 0, mysql)
    for url in urls:
        sql(url, """UPDATE db_schema SET metadata='{"schemas":[{"tables":[{"name":"orders","indexes":[
                   {"name":"UK_CODE","unique":true},{"name":"ix_date"}]}]}]}' WHERE instance='mysql';
                   INSERT INTO db(instance,project,name) VALUES ('mysql','alpha','other');
                   INSERT INTO db_schema(instance,db_name,metadata) VALUES ('mysql','other',
                   '{"schemas":[{"tables":[{"name":"orders","indexes":[{"name":"uk_code"}]}]}]}')""")
    mysql_pair = ['instances/mysql/databases/other', *mysql]
    run('DROP INDEX uk_code ON orders;', dict(attempt='58', postedCount=1), 1, mysql_pair)
    run('DROP INDEX uk_code ON orders;', dict(attempt='59', keptCount=1), 1, mysql_pair[::-1])
    run('ALTER TABLE orders DROP INDEX uk_code;', dict(attempt='60', postedCount=1, supersededCount=1), 1, mysql)
    run('ALTER TABLE orders DROP KEY uk_code;', dict(attempt='61', postedCount=1, supersededCount=1), 1, mysql)
    run('ALTER TABLE orders DROP INDEX ix_date;', dict(attempt='62', supersededCount=1), 0, mysql_pair)
    for url in urls:
        sql(url, """UPDATE db_schema SET metadata='{"schemas":[{"name":"public","tables":[{"name":"orders",
                   "indexes":[{"name":"orders_pkey","primary":true,"unique":true,"isConstraint":true,"expressions":["id"]},
                   {"name":"uk_code","unique":true,"isConstraint":true,"expressions":["code"]}],
                   "checkConstraints":[{"name":"ck_amount","expression":"amount > 0"}],
                   "foreignKeys":[{"name":"fk_owner","columns":["owner_id"],"referencedSchema":"public",
                   "referencedTable":"accounts","referencedColumns":["id"]}]}]}]}' WHERE instance='pg' AND db_name='app'""")
    prefix = 'ALTER TABLE public.orders DROP CONSTRAINT '
    run(prefix + 'orders_pkey CASCADE;', dict(attempt='63', postedCount=1), 1, both)
    run(prefix + 'orders_pkey CASCADE;', dict(attempt='64', keptCount=1), 1, both[::-1])
    run(prefix + 'uk_code CASCADE;', dict(attempt='65', postedCount=1, supersededCount=1), 1)
    run(prefix + 'ck_amount;', dict(attempt='66', postedCount=1, supersededCount=1), 1)
    run(prefix + 'fk_owner;', dict(attempt='67', postedCount=1, supersededCount=1), 1)
    run(prefix + 'IF EXISTS absent;', dict(attempt='68', supersededCount=1), 0)
    def key_policy(rules):
        for url in urls:
            sql(url, f"""UPDATE policy SET payload='{json.dumps(dict(rules=rules))}'
                         WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")

    key_policy([1,11,9])
    pg_primary = prefix + 'orders_pkey CASCADE;'
    run(pg_primary, dict(attempt='69', postedCount=2), 2, both)
    run(pg_primary, dict(attempt='70', keptCount=2), 2, both[::-1])
    key_policy(['SYNTAX','REQUIRE_PRIMARY_KEY'])
    run(pg_primary, dict(attempt='71', keptCount=1, supersededCount=1), 1, both)
    run(prefix + 'uk_code CASCADE;', dict(attempt='72', supersededCount=1), 0)
    run(drops[0], dict(attempt='73', postedCount=1), 1, mysql)
    key_policy(['SYNTAX','DISALLOW_DROP_CONSTRAINT','REQUIRE_PRIMARY_KEY'])
    run(drops[0], dict(attempt='74', keptCount=1, postedCount=1), 2, mysql)
    run('DROP INDEX `PRIMARY` ON accounts;', dict(attempt='75', postedCount=2, supersededCount=2), 2, mysql)
    run(drops[1], dict(attempt='76', postedCount=1, supersededCount=2), 1, mysql)
    run('SELECT 42;', dict(attempt='77', supersededCount=1), 0, mysql)
    replace = 'ALTER TABLE accounts ADD PRIMARY KEY (tenant, id);'
    other = 'ALTER TABLE orders DROP PRIMARY KEY;'
    run(drops[0], dict(attempt='78', postedCount=2), 2, mysql)
    run('\n'.join([drops[0],replace]), dict(attempt='79', keptCount=1, supersededCount=1), 1, mysql)
    run('\n'.join([drops[0],other,replace]), dict(attempt='80', keptCount=1, postedCount=2), 3, mysql)
    key_policy([1,11])
    run('\n'.join([drops[0],other,replace]), dict(attempt='81', keptCount=1, supersededCount=2), 1, mysql)
    run('\n'.join([drops[0],other,replace,'ALTER TABLE orders ADD PRIMARY KEY (id);']),
        dict(attempt='82', supersededCount=1), 0, mysql)
    uuid = 'CREATE TABLE public.events (id UUID NOT NULL);'
    inline = uuid.replace('NOT NULL', 'NOT NULL CONSTRAINT events_pk PRIMARY KEY')
    pair = 'CREATE TABLE public.metrics (id SMALLINT, tenant UUID);'
    composite = pair[:-2] + ', CONSTRAINT metrics_pk PRIMARY KEY (tenant, id));'
    run(uuid, dict(attempt='83', postedCount=1), 1, both)
    run(uuid, dict(attempt='84', keptCount=1), 1, both[::-1])
    run(inline, dict(attempt='85', supersededCount=1), 0, both)
    run(pair, dict(attempt='86', postedCount=1), 1, both)
    run(composite, dict(attempt='87', supersededCount=1), 0, both)
    run(inline+'\n'+pair, dict(attempt='88', postedCount=1), 1, both)
    run(inline+'\n'+composite, dict(attempt='89', supersededCount=1), 0, both[::-1])
    key_policy(['SYNTAX'])
    run(uuid+'\n'+pair, dict(attempt='90'), 0, both)
    key_policy(['SYNTAX','REQUIRE_PRIMARY_KEY'])
    run(uuid+'\n'+pair, dict(attempt='91', postedCount=2), 2, both)
    run(inline+'\n'+composite, dict(attempt='92', supersededCount=2), 0, both)
    key_policy(['SYNTAX','DISALLOW_DROP_CONSTRAINT','REQUIRE_PRIMARY_KEY'])
    dropped = inline+'\nALTER TABLE public.events DROP CONSTRAINT events_pk RESTRICT;'
    run(dropped, dict(attempt='93', postedCount=1), 1, both)
    run(dropped, dict(attempt='94', keptCount=1), 1, both[::-1])
    replaced = dropped+'\nALTER TABLE public.events ADD CONSTRAINT new_pk PRIMARY KEY (id);'
    run(replaced, dict(attempt='95', supersededCount=1), 0, both)
    dropped_pair = composite+'\nALTER TABLE public.metrics DROP CONSTRAINT IF EXISTS metrics_pk;'
    run(dropped_pair, dict(attempt='96', postedCount=1), 1, both)
    key_policy(['SYNTAX','DISALLOW_DROP_CONSTRAINT'])
    run(dropped_pair, dict(attempt='97', supersededCount=1), 0, both)
    run(prefix + 'fk_owner RESTRICT;', dict(attempt='98', postedCount=1), 1)
    run(prefix + 'IF EXISTS absent RESTRICT;', dict(attempt='99', supersededCount=1), 0)
    key_policy(['SYNTAX','REQUIRE_WHERE','REQUIRE_IS_NULL'])
    compound = ("UPDATE public.accounts SET note='café AND id = NULL' WHERE "
                "(id = NULL OR note != NULL) AND NULL <> amount;")
    second = "DELETE FROM public.accounts WHERE id IN (2, 3) AND amount = NULL;"
    third = "SELECT * FROM public.accounts WHERE note IS NOT DISTINCT FROM 'x OR y' OR id = NULL;"
    run(compound, dict(attempt='100', postedCount=3), 3, both)
    run(compound, dict(attempt='101', keptCount=3), 3, both[::-1])
    run(compound+'\n'+second, dict(attempt='102', keptCount=3, postedCount=1), 4, both)
    run(compound+'\n'+second+'\n\n'+third, dict(attempt='103', postedCount=1, supersededCount=4), 1, both)
    run('\n'.join([third, compound, second]), dict(attempt='104', keptCount=1), 1, both)
    corrected = ("DELETE FROM public.accounts WHERE (id BETWEEN 1 AND 3 OR id NOT IN (5, -2))"
                 " AND note LIKE 'a AND b' AND active IS NOT UNKNOWN;")
    run(corrected, dict(attempt='105', supersededCount=1), 0, both)
    run("DELETE FROM public.accounts WHERE id = NULL OR id = NULL;", dict(attempt='106', postedCount=2), 2)
    run("DELETE FROM public.accounts WHERE id IS NULL OR id IS DISTINCT FROM NULL;",
        dict(attempt='107', supersededCount=2), 0)
    primary_targets(urls)
    key_policy([1,9,11])
    remove, restore = PG_REMOVE, PG_RESTORE
    run(remove, dict(attempt='108', postedCount=2), 2, both)
    run(restore, dict(attempt='109', keptCount=1, supersededCount=1), 1, both[::-1])
    run(restore.replace('CONSTRAINT next_pk ', ''), dict(attempt='110', keptCount=1), 1, both)
    key_policy(['SYNTAX','REQUIRE_PRIMARY_KEY'])
    run(restore, dict(attempt='111', supersededCount=1), 0, both)
    run(remove, dict(attempt='112', postedCount=1), 1, both)
    run(restore.replace('next_pk','orders_pkey'), dict(attempt='113', supersededCount=1), 0, both)
    mixed_fields = 'CREATE TABLE public.metrics (id SMALLINT, tenant UUID, note TEXT, enabled BOOLEAN, issued DATE);'
    mixed_key = mixed_fields[:-2] + ', CONSTRAINT metrics_pk PRIMARY KEY (tenant, id));'
    mixed_drop = mixed_key + '\nALTER TABLE public.metrics DROP CONSTRAINT metrics_pk;'
    run(mixed_fields, dict(attempt='114', postedCount=1), 1, both)
    run(mixed_key, dict(attempt='115', supersededCount=1), 0, both)
    run(mixed_drop, dict(attempt='116', postedCount=1), 1, both)
    run(mixed_drop, dict(attempt='117', keptCount=1), 1, both[::-1])
    run(mixed_drop + '\nALTER TABLE public.metrics ADD PRIMARY KEY (id, tenant);',
        dict(attempt='118', supersededCount=1), 0, both)
    key_policy(['SYNTAX','REQUIRE_WHERE','REQUIRE_IS_NULL'])
    negated = "UPDATE public.accounts SET active=FALSE WHERE NOT (active = TRUE OR NOT id = NULL);"
    run(negated, dict(attempt='119', postedCount=1), 1, both)
    run(negated, dict(attempt='120', keptCount=1), 1, both[::-1])
    run(negated.replace('id = NULL','id IS NULL'), dict(attempt='121', supersededCount=1), 0, both)
    key_policy(['SYNTAX','REQUIRE_PRIMARY_KEY'])
    sized = mixed_fields.replace('note TEXT', 'price NUMERIC(12, 2), code VARCHAR(8), changed TIMESTAMP(3)')
    keyed = sized[:-2] + ', CONSTRAINT metrics_pk PRIMARY KEY (tenant, id));'
    dropped = keyed + '\nALTER TABLE public.metrics DROP CONSTRAINT metrics_pk;'
    run(sized, dict(attempt='122', postedCount=1), 1, both)
    run(keyed, dict(attempt='123', supersededCount=1), 0, both)
    run(dropped, dict(attempt='124', postedCount=1), 1, both)
    run(dropped, dict(attempt='125', keptCount=1), 1, both[::-1])
    run(dropped + '\nALTER TABLE public.metrics ADD PRIMARY KEY (id, tenant);',
        dict(attempt='126', supersededCount=1), 0, both)
    run(sized, dict(attempt='127', postedCount=1), 1, both)
    run(keyed.replace('tenant, id','code, price, changed'), dict(attempt='128', supersededCount=1), 0, both)
    run('CREATE TABLE public.catalog (sku TEXT PRIMARY KEY);',dict(attempt='129'),0,both)
    run(PG_REMOVE,dict(attempt='130',postedCount=1),1,both)
    run(PG_RESTORE.replace('tenant, id','code, price'),dict(attempt='131',supersededCount=1),0,both)
    preview_cases(both)
    mysql_keys()
    nested_conditions()
    maria_findings()
    mixed_engines()
    multiple_specs()
    review_targets()
    default_rules()
    default_writes()
    mysql_default_writes()
    # Keep issue 302 attempts together before corrections for other issues.
    column_drops()

    enable_rule(urls)

    correction(303, 'pg', mixed, fixed)
    mysql_correction()
    return cases, web, history


def main():
    parser = argparse.ArgumentParser()
    for key in ('source', 'go-binary', 'binary'):
        parser.add_argument('--' + key, required=True, type=Path)
    scope=parser.add_mutually_exclusive_group()
    for name in ('preview','mixed','specs','targets','default','writes','mysql-writes','filters'):
        scope.add_argument(f'--{name}-only',action='store_const',dest='subset',const=f'{name}-only')
    args = parser.parse_args()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=args.source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=args.source, check=True)
    with tempfile.TemporaryDirectory(prefix='bb-finding-') as tmp:
        root = Path(tmp)
        with servers(root, args.go_binary.resolve(), args.binary.resolve(), prefix='review-findings') as (urls, g, r):
            cases, web, history = verify(root, urls, [g, r], args.source.resolve(), args.subset)
    # Each correction initially leaves a thread open. An expected hold
    # must not be reported as a failed background rollout check.
    log=Path('benchmarks/results/review-findings-rust.log').read_text()
    assert 'failed to check rollout after rollout request' not in log
    if args.subset:
        print(dict(scope=args.subset,source=PIN,cases=len(cases),status='passed',services_cleaned=True))
        return
    binaries = [args.go_binary.resolve(), args.binary.resolve()]

    def prepare_crash(urls):
        enable_rule(urls)
        set_sheet(urls, 'UPDATE public.accounts SET amount=amount + 1 WHERE id = 2;\n' + DELETE, 301)

    def prepare_constraint_crash(urls):
        for url in urls:
            sql(url, """UPDATE policy SET payload='{"rules":[1,9]}'
                       WHERE type='REVIEW_RULE' AND resource='projects/alpha';
                       UPDATE db_schema SET metadata='{"schemas":[{"name":"public","tables":[{"name":"orders",
                       "indexes":[{"name":"uk_code","unique":true,"isConstraint":true,"expressions":["code"]}]}]}]}'
                       WHERE instance='pg' AND db_name='app'""")
        set_sheet(urls, 'ALTER TABLE public.orders DROP CONSTRAINT uk_code;', 301)

    def crash_round(setup, code):
        with tempfile.TemporaryDirectory(prefix='bb-finding-ha-') as tmp:
            root = Path(tmp)

            def after_stop(urls):
                records = exercise(root, urls, binaries, 'syntax', finding_setup=setup)
                finding, = records[-1]['state']['results']
                assert finding[1]['reviewMetadata']['codes'] == [code], finding
                cases.extend(records)

            with servers(root, *binaries, prefix='finding-init', after_stop=after_stop):
                pass

    def prepare_predicate_crash(urls):
        for url in urls:
            sql(url, """UPDATE policy SET payload='{"rules":[1,5,6]}'
                       WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
        set_sheet(urls, 'DELETE FROM public.accounts WHERE id = NULL OR amount BETWEEN 1 AND 5;', 301)

    def prepare_replacement_crash(urls):
        primary_targets(urls)
        for url in urls:
            sql(url, """UPDATE policy SET payload='{"rules":[1,9,11]}'
                       WHERE type='REVIEW_RULE' AND resource='projects/alpha'""")
        set_sheet(urls, PG_RESTORE, 301)

    def prepare_preview_crash(urls):
        preview_policy(urls)
        set_sheet(urls,PREVIEW_CREATE,301)

    def prepare_mysql_crash(urls):
        mysql_policy(urls)
        set_sheet(urls, MYSQL_FILTER, 301, ['instances/mysql/databases/app'])

    def prepare_maria_crash(urls):
        maria_target(urls)
        mysql_policy(urls)
        set_sheet(urls, MYSQL_FILTER, 301, ['instances/maria/databases/app'])

    def default_crash(urls):
        accounts_catalog(urls)
        set_sheet(urls,'UPDATE public.accounts SET amount=1 WHERE id = NULL;',301)

    crash_round(default_crash,'NU101')
    crash_round(prepare_maria_crash, 'NU101')
    crash_round(prepare_mysql_crash, 'NU101')
    crash_round(prepare_preview_crash, 'PK101')
    crash_round(prepare_replacement_crash, 'DC101')
    crash_round(prepare_predicate_crash, 'NU101')
    crash_round(prepare_crash, 'WH101')
    crash_round(prepare_constraint_crash, 'DC101')
    summary = dict(source=PIN, cases=len(cases), rust_guards=19, web_calls=len(web), status='passed', services_cleaned=True)
    Path('benchmarks/results/review-findings-cases.json').write_text(
        json.dumps(dict(summary=summary, history=history, cases=cases, web=web),
                   ensure_ascii=False, separators=(',', ':')) + '\n')
    print(summary)


if __name__ == '__main__':
    main()
