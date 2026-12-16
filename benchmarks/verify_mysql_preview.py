#!/usr/bin/env python3
"""Run MySQL database previews against a disposable, loopback-only target."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import tempfile
import time

from run_go_baseline import free_port
from verify_login import PIN, jwt, servers
from verify_logout import auth_descriptor
from verify_org_read import OWNER
from verify_pg_preview import verify


def enable_tls(root,cmd,init,*,worker=False):
    for name in ('trusted','untrusted'):
        directory=root/name
        directory.mkdir(mode=0o700)
        subprocess.run(['go','run',Path(__file__).parent/'fixtures/pg-tls/main.go',directory],check=True)
    cmd.extend([f'--ssl-ca={root}/trusted/ca.pem',f'--ssl-cert={root}/trusted/server.crt',
                f'--ssl-key={root}/trusted/server.key'])
    with init.open('a') as out:
        print("CREATE USER 'clientcert'@'127.0.0.1' IDENTIFIED BY 'synthetic-pg-fixture' REQUIRE X509;",file=out)
        print("GRANT SHOW DATABASES ON *.* TO 'clientcert'@'127.0.0.1';",file=out)
        print("GRANT SELECT ON alpha.* TO 'clientcert'@'127.0.0.1';",file=out)
        if worker:
            # The pinned schema sync reads InnoDB tablespace metadata.
            print("GRANT PROCESS ON *.* TO 'clientcert'@'127.0.0.1';",file=out)
            print("GRANT UPDATE, ALTER, CREATE, INSERT ON alpha.* TO 'clientcert'@'127.0.0.1';",file=out)


def check_tls(root,urls,ports,number,engine,desc,web):
    from verify_login import sql
    from verify_pg_tls import verify as tls
    from verify_sql_query import checked, invoke
    records=[]
    trusted=root/'trusted'
    ca=(trusted/'ca.pem').read_text()
    other=(root/'untrusted/ca.pem').read_text()
    identity=dict(sslCert=(trusted/'client.crt').read_text(),sslKey=(trusted/'client.key').read_text())
    saved=[sql(url,"SELECT metadata FROM instance WHERE resource_id='shared'") for url in urls]
    for credentials in (None,identity):
        records.extend(tls(urls,ports,number,ca,other,credentials,engine=engine))
    web.extend(json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/pg-preview.mjs',
        f'http://127.0.0.1:{ports[0]}',f'http://127.0.0.1:{ports[1]}',desc,engine],input=jwt(OWNER),text=True)))
    for url in urls:
        sql(url,"INSERT INTO db(instance,project,name) VALUES ('shared','alpha','alpha')")
    pair=[checked(invoke(url,port,name='instances/shared/databases/alpha',statement='SELECT 42 AS answer;'))
          for url,port in zip(urls,ports)]
    assert pair[0]==pair[1] and pair[0]['reply']['status']==200,pair
    assert '-----BEGIN' not in json.dumps(pair)
    records.append(dict(name='mutual TLS query',**pair[0]))
    for url,metadata in zip(urls,saved):
        sql(url,"DELETE FROM db WHERE instance='shared' AND name='alpha'; "
            "UPDATE instance SET metadata=$v$"+metadata+"$v$::jsonb WHERE resource_id='shared'")
    return records


@contextmanager
def target(root, prefix, *, dml=False, restore_password=None, tls=False):
    daemon = next(path for path in (prefix/'libexec/mysqld', prefix/'sbin/mysqld') if path.is_file())
    config = [daemon, '--no-defaults', f'--basedir={prefix}', f'--datadir={root}/data',
              f'--tmpdir={root}', f'--pid-file={root}/target.pid', f'--socket={root}/m.sock',
              '--secure-file-priv=NULL', '--mysqlx=OFF', '--skip-log-bin', '--skip-name-resolve',
              '--performance-schema=OFF', '--innodb-buffer-pool-size=32M', '--max-connections=16']
    if dml:
        config.append('--innodb-lock-wait-timeout=8')
    env = dict(PATH=os.environ['PATH'], HOME=str(root), LD_LIBRARY_PATH=str(prefix/'lib64'))
    with (root/'target.log').open('w') as log:
        subprocess.run(config + ['--initialize-insecure', '--skip-networking'], check=True,
                       env=env, cwd=root, timeout=90, stdout=log, stderr=log)
        number = str(free_port())
        init = root/'init.sql'
        init.write_text(f"""ALTER USER 'root'@'localhost' IDENTIFIED BY '{secrets.token_hex(24)}';
CREATE USER 'preview'@'127.0.0.1' IDENTIFIED BY 'synthetic-pg-fixture';
CREATE DATABASE zulu;
CREATE DATABASE alpha;
CREATE DATABASE `team db`;
CREATE DATABASE oceanbase;
CREATE TABLE zulu.entries (id INT PRIMARY KEY, payload JSON);
GRANT SELECT, CREATE, INSERT, ALTER ON bbdataarchive.* TO 'preview'@'127.0.0.1';
GRANT SELECT, CREATE ON zulu.* TO 'preview'@'127.0.0.1';
CREATE DATABASE __public;
GRANT SHOW DATABASES, PROCESS ON *.* TO 'preview'@'127.0.0.1';
GRANT SELECT ON `team db`.* TO 'preview'@'127.0.0.1';
GRANT SELECT, CREATE ON sales.* TO 'preview'@'127.0.0.1';
GRANT SELECT, CREATE ON teamops.* TO 'preview'@'127.0.0.1';
GRANT SELECT, CREATE ON durable.* TO 'preview'@'127.0.0.1';
GRANT SELECT, CREATE ON waiting.* TO 'preview'@'127.0.0.1';
GRANT SELECT, CREATE, ALTER, INDEX, INSERT, UPDATE, DELETE, REFERENCES ON alpha.* TO 'preview'@'127.0.0.1';
""")
        if dml:
            with init.open('a') as out:
                print("CREATE USER 'limitedcert'@'127.0.0.1' IDENTIFIED BY 'synthetic-pg-fixture' REQUIRE X509;",file=out)
                print("GRANT SHOW DATABASES ON *.* TO 'limitedcert'@'127.0.0.1';",file=out)
                print("GRANT SELECT, ALTER, INSERT, CREATE ON alpha.* TO 'limitedcert'@'127.0.0.1';",file=out)
        if restore_password:
            # Only the dump importer may set sql_generate_invisible_primary_key.
            assert len(restore_password)==48 and restore_password.isalnum()
            with init.open('a') as fp:
                fp.write(f"""CREATE USER 'importer'@'127.0.0.1' IDENTIFIED BY '{restore_password}';
GRANT CREATE, REFERENCES ON zulu.* TO 'importer'@'127.0.0.1';
GRANT SESSION_VARIABLES_ADMIN ON *.* TO 'importer'@'127.0.0.1';
""")
        cmd = config + ['--bind-address=127.0.0.1', '--port='+number, f'--init-file={init}']
        if tls:
            enable_tls(root,cmd,init,worker=dml)
        process = subprocess.Popen(cmd, env=env, cwd=root, stdout=log, stderr=log)
        try:
            for _ in range(300):
                assert process.poll() is None, 'MySQL fixture exited'
                if (root/'m.sock').exists():
                    test = subprocess.run([prefix/'bin/mysql','--no-defaults','--protocol=TCP',
                                           '-h127.0.0.1','-P'+number,'-upreview','--batch','-e','SELECT 1'],
                                          env=dict(env, MYSQL_PWD='synthetic-pg-fixture'), cwd=root,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                    if test.returncode == 0:
                        break
                time.sleep(.1)
            else:
                raise TimeoutError('MySQL startup')
            init.unlink()
            yield number
        finally:
            process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
        assert process.returncode == 0


def sync_catalog(urls, ports, number, prefix, restore_password, *, empty_only=False):
    from concurrent.futures import ThreadPoolExecutor
    from verify_login import call, sql, pg_tool
    from verify_org_read import USER
    from verify_refresh import blocked
    from verify_task_pg import wait_for
    from verify_instance_sync import state

    scoped = 'projects/alpha/instances/local'
    db = scoped+'/databases/alpha'
    headers = {'Authorization':'Bearer '+jwt(OWNER)}
    records = []
    for url in urls:
        sql(url, """DELETE FROM audit_log;
            UPDATE instance SET metadata=metadata||'{"syncDatabases":{"databases":["alpha","team db"]},
                "version":"old","roles":[{"name":"old"}],"mysqlLowerCaseTableNames":1}'::jsonb
                WHERE resource_id='local';
            INSERT INTO db(instance,name,project,deleted) VALUES ('local','alpha','alpha',true)""")

    def invoke(label, method, body, expect=200, actor=OWNER):
        paired = []
        for url,port in zip(urls,ports):
            before = state(url)
            source = sql(url,"SELECT metadata->'dataSources' FROM instance WHERE resource_id='local'")
            result = call(port,body,'','/bytebase.v1.'+method,{'Authorization':'Bearer '+jwt(actor)})
            assert result['status']==expect,(label,result)
            assert sql(url,"SELECT metadata->'dataSources' FROM instance WHERE resource_id='local'")==source
            after = state(url)
            assert not after['audit']
            if expect!=200:
                assert before==after
            paired.append((result,after))
        assert paired[0]==paired[1],(label,paired)
        records.append(dict(name=label,reply=paired[0][0],state=paired[0][1]))

    invoke('denied sync','InstanceService/SyncInstance',dict(name='instances/shared'),403,USER)
    invoke('project catalog','InstanceService/SyncInstance',dict(name=scoped))
    for url in urls:
        wait_for(url,"SELECT count(*) FROM db_schema WHERE instance='local' AND db_name IN ('alpha','team db') AND synced_at IS NOT NULL",'2')
        assert sql(url,"SELECT string_agg(name,',' ORDER BY name) FROM db WHERE instance='local' AND NOT deleted")=='alpha,team db'
        assert sql(url,"SELECT deleted FROM db WHERE instance='local' AND name='demo'")=='t'
    invoke('project batch','InstanceService/BatchSyncInstances',dict(parent='projects/alpha',requests=[dict(name=scoped)]))
    invoke('refresh empty','DatabaseService/SyncDatabase',dict(name=db))
    projections = [json.loads(sql(url,"""SELECT json_agg(json_build_array(s.db_name,s.metadata,s.raw_dump,s.config)
        ORDER BY s.db_name) FROM db_schema s WHERE instance='local' AND db_name IN ('alpha','team db')""")) for url in urls]
    assert projections[0]==projections[1],projections
    assert len(projections[0])==2 and all(row[1]['schemas']==[{}] and row[2] for row in projections[0])
    records[-1]['projections']=projections[0]
    changes=[]
    for url,port in zip(urls,ports):
        with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as writer:
            writer.stdin.write("""BEGIN; UPDATE instance SET metadata=metadata||'{"title":"during sync"}'
                WHERE resource_id='local' RETURNING pg_backend_pid();\n""")
            writer.stdin.flush()
            pid=int(writer.stdout.readline())
            with ThreadPoolExecutor(1) as pool:
                reply=pool.submit(call,port,dict(name=scoped),'','/bytebase.v1.InstanceService/SyncInstance',headers)
                blocked(url,pid)
                writer.communicate('COMMIT;\n',timeout=5)
                assert reply.result(timeout=10)['status']==200
        saved=state(url)
        assert saved['instances']['local']['title']=='during sync'
        changes.append(saved)
    assert changes[0]==changes[1],changes
    records.append(dict(name='concurrent metadata edit',state=changes[0]))
    if empty_only:
        return records
    def execute(statement, database='alpha', *, restore=False):
        user,password=('importer',restore_password) if restore else ('preview','synthetic-pg-fixture')
        return subprocess.run([prefix/'bin/mysql','--no-defaults','--protocol=TCP','-h127.0.0.1',
                        '-P'+number,'-u'+user,'--batch',database], input=statement, text=True, check=True,
                       stdout=subprocess.PIPE,
                       timeout=10, env=dict(PATH=os.environ['PATH'],LD_LIBRARY_PATH=str(prefix/'lib64'),
                                            MYSQL_PWD=password)).stdout

    def refresh(label):
        invoke(label,'DatabaseService/SyncDatabase',dict(name=db))
        rows=[json.loads(sql(url,"""SELECT json_build_array(metadata,raw_dump,config)
            FROM db_schema WHERE instance='local' AND db_name='alpha'""")) for url in urls]
        assert rows[0]==rows[1],(label,rows)
        records[-1]['projection']=rows[0]
        invoke(label+' metadata','DatabaseService/GetDatabaseMetadata',dict(name=db+'/metadata'))
        assert records[-1]['reply']['body']['schemas'][0]['tables']
        invoke(label+' dump','DatabaseService/GetDatabaseSchema',dict(name=db+'/schema'))
        assert records[-1]['reply']['body']['schema']==rows[0][1]
        return rows[0]

    execute("""CREATE TABLE orders (
        account_id BIGINT UNSIGNED NOT NULL, seq INT NOT NULL,
        units INT NOT NULL DEFAULT 1, doubled INT GENERATED ALWAYS AS (units * 2) STORED,
        title VARCHAR(64) DEFAULT 'trial' COMMENT 'label',
        PRIMARY KEY(account_id,seq), UNIQUE KEY a_title (title), KEY b_units (units DESC,seq)
    ) ENGINE=InnoDB COMMENT='orders';
    CREATE TABLE `team list` (id INT AUTO_INCREMENT PRIMARY KEY, note VARCHAR(30),
        balance DECIMAL(10,2) NOT NULL DEFAULT 0.00) ENGINE=InnoDB;
    INSERT INTO orders(account_id,seq) VALUES (7,1);""")
    first=refresh('tables and keys')
    assert [t['name'] for t in first[0]['schemas'][0]['tables']]==['orders','team list']
    execute("""ALTER TABLE orders ADD COLUMN next_seq INT AS (seq + 1) VIRTUAL,
        ADD INDEX c_title (title(8));""")
    second=refresh('altered projection')
    assert 'next_seq' not in first[1] and 'next_seq' in second[1]
    assert refresh('repeated projection')==second

    execute("""CREATE TABLE staging (id INT, memo VARCHAR(48), units INT NOT NULL,
        KEY by_units (units DESC, memo(8)) COMMENT 'team''s key' INVISIBLE) ENGINE=InnoDB;
        CREATE TABLE unindexed (code INT NOT NULL, title VARCHAR(30)) ENGINE=InnoDB;""")
    execute("""CREATE TABLE order_items (id INT PRIMARY KEY, account_id BIGINT UNSIGNED NOT NULL,
        seq INT NOT NULL, quantity INT NOT NULL, memo VARCHAR(40),
        CONSTRAINT fk_order FOREIGN KEY (account_id,seq) REFERENCES orders(account_id,seq)
          ON DELETE CASCADE ON UPDATE RESTRICT,
        CONSTRAINT a_positive CHECK (quantity > 0),
        CONSTRAINT b_limit CHECK (quantity <= 100) NOT ENFORCED) ENGINE=InnoDB""")
    expanded=refresh('invisible index and no primary key')
    assert refresh('unchanged unkeyed tables')==expanded
    child=next(t for t in expanded[0]['schemas'][0]['tables'] if t['name']=='order_items')
    fk,=child['foreignKeys']
    assert fk['columns']==fk['referencedColumns']==['account_id','seq'] and fk['onDelete']=='CASCADE',fk
    assert [c['name'] for c in child['checkConstraints']]==['a_positive','b_limit']
    assert child['checkConstraints'][1]['notEnforced']

    assert "COMMENT 'team''s key' /*!80000 INVISIBLE */" in expanded[1],expanded[1]
    assert 'SQL_GENERATE_INVISIBLE_PRIMARY_KEY=OFF' in expanded[1]
    invoke('schema definition','DatabaseService/GetSchemaString',dict(name=db+'/schemaString',type='DATABASE'))
    definition=records[-1]['reply']['body']['schemaString']
    assert definition and definition in expanded[1],definition
    invoke('table definition','DatabaseService/GetSchemaString',dict(name=db+'/schemaString',type='TABLE',object='staging'))
    assert records[-1]['reply']['body']['schemaString'] in definition
    from verify_schema_export import invoke as export_schema
    archives=[export_schema(port,name=db,sdl=True,params=dict(format='MULTI_FILE')) for port in ports]
    assert archives[0]==archives[1] and archives[0]['status']==200,archives
    files=archives[0]['body']['files']
    assert 'INVISIBLE' in files['tables/staging.sql'] and 'SQL_GENERATE_INVISIBLE_PRIMARY_KEY' not in str(files)
    child_sql=files['tables/order_items.sql']
    assert 'ON DELETE CASCADE' in child_sql and 'NOT ENFORCED' in child_sql
    assert 'tables/team_list.sql' in files and 'tables/unindexed.sql' in files
    records.append(dict(name='synced MySQL archive',reply=archives[0]))
    execute(expanded[1], 'zulu', restore=True)
    restored=['orders','team list','staging','unindexed','order_items']
    for table in restored:
        show = f'SHOW CREATE TABLE `{table}`'
        assert execute(show,'zulu')==execute(show),table
    records[-1]['restored_tables']=restored
    execute("ALTER TABLE staging ALTER INDEX by_units VISIBLE")
    visible=refresh('visible after alter')
    assert "COMMENT 'team''s key'" in visible[1] and '/*!80000 INVISIBLE */' not in visible[1]

    execute('ALTER TABLE order_items DROP FOREIGN KEY fk_order, DROP CHECK b_limit')
    reduced=refresh('drop foreign key and check')
    child=next(t for t in reduced[0]['schemas'][0]['tables'] if t['name']=='order_items')
    assert not child.get('foreignKeys') and len(child['checkConstraints'])==1
    assert 'ON DELETE CASCADE' not in reduced[1] and 'NOT ENFORCED' not in reduced[1]

    sql(urls[1], """INSERT INTO db(instance,name,project) VALUES ('local','zulu','alpha');
        INSERT INTO db_schema(instance,db_name,metadata,raw_dump) VALUES
          ('local','zulu','{"schemas":[{"tables":[{"name":"entries"}]}]}','keep')""")
    saved="SELECT row_to_json(s) FROM db_schema s WHERE instance='local' AND db_name='zulu'"
    before=sql(urls[1],saved)
    denied=call(ports[1],dict(name=scoped+'/databases/zulu'),'','/bytebase.v1.DatabaseService/SyncDatabase',headers)
    assert denied['body']['code']=='unimplemented',denied
    assert sql(urls[1],saved)==before
    return records


def editor(urls, ports):
    from verify_login import sql
    from verify_org_read import USER
    from verify_sql_query import checked, compare_export, invoke, SCOPED
    for url in urls:
        sql(url, """INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','other','Other');
            INSERT INTO db(instance,project,name) VALUES ('shared','other','zulu')""")
    records=[]
    typed="SELECT 9007199254740993 AS id, -2.50 AS amount, TRUE AS active, NULL AS n, 'Hà Nội' AS city;"
    for label,params in [
        ('typed literals',dict(statement=typed)),
        ('batch',dict(statement="SELECT 42; SELECT 'semi;''quote', FALSE;")),
        ('REST limit',dict(rest=True,statement='SELECT 1 AS id',limit=3)),
        ('member',dict(subject=USER)),
        ('anonymous',dict(subject=None)),
        ('source',dict(dataSourceId='absent')),
        ('other project',dict(subject=USER,name='instances/shared/databases/zulu')),
    ]:
        params.setdefault('name',SCOPED)
        pair=[checked(invoke(url,port,**params)) for url,port in zip(urls,ports)]
        assert pair[0]==pair[1],(label,pair)
        status=pair[0]['reply']['status']
        assert (status==200)==(label in ('typed literals','batch','REST limit','member')),(label,pair)
        records.append(dict(name=label,**pair[0]))
    for label,opts,status in [
            ('default',{},200),
            ('explicit text',dict(queryOption=dict(explainFormat='TEXT'),limit=1),200),
            ('json rest',dict(queryOption=dict(explainFormat='JSON'),rest=True),200),
            ('batch',dict(statement="SELECT 1; SELECT 'a;b';"),200),
            ('union json',dict(statement='SELECT 1 UNION ALL SELECT 2 ORDER BY 1 LIMIT 2;',
                               queryOption=dict(explainFormat='JSON'),limit=1),200),
            ('member',dict(subject=USER),200),
            ('anonymous',dict(subject=None),401),
            ('xml',dict(queryOption=dict(explainFormat='XML')),400),
            ('yaml',dict(queryOption=dict(explainFormat='YAML')),400),
            ('unknown',dict(queryOption=dict(explainFormat=99)),400)]:
        pair=[checked(invoke(url,port,name=SCOPED,explain=True,**opts)) for url,port in zip(urls,ports)]
        assert pair[0]==pair[1] and pair[0]['reply']['status']==status,(label,pair)
        if status==200:
            for result in pair[0]['reply']['body']['results']:
                assert 'masked' not in result and not result['queryPlan'].get('executed'),result
                assert result['statement'].startswith('EXPLAIN '),result
        records.append(dict(name='explain '+label,**pair[0]))
    for sql_text in ('SELECT 1; DELETE FROM orders;', 'EXPLAIN ANALYZE SELECT 1;', 'SELECT id FROM orders;'):
        refused=invoke(urls[1],ports[1],name=SCOPED,explain=True,statement=sql_text)
        assert refused['reply']['body']['code']=='unimplemented' and not refused['history'],refused
    cast=("SELECT CAST(9007199254740993 AS UNSIGNED) AS id, CAST(-7 AS SIGNED) AS delta, "
          "CAST(-4.20 AS DECIMAL(12, 4)) AS amount, CAST('2024-02-29' AS DATE) AS d, "
          "CAST('12:34:56.123' AS TIME(6)) AS t, CAST('1969-12-31 23:59:59.0123' AS DATETIME(6)) AS stamp, "
          "CAST('Hà Nội' AS CHAR) AS city")
    for label,statement,count,options in [
            ('typed casts',cast+';',1,{}),
            ('null casts','SELECT CAST(NULL AS DATE), CAST(NULL AS SIGNED), CAST(NULL AS DATETIME(6));',1,dict(rest=True)),
            ('typed pages',cast+' UNION ALL SELECT NULL,NULL,NULL,NULL,NULL,NULL,NULL ORDER BY 1 DESC LIMIT 3;',2,{}),
            ('typed alias page',"SELECT CAST(1 AS SIGNED) AS `row number` UNION ALL SELECT 2 UNION ALL SELECT 3 ORDER BY 1 LIMIT 1 , 8;",1,dict(limit=1)),
            ('typed plan',cast+';',1,dict(explain=True,queryOption=dict(explainFormat='JSON'))),
            ('typed member',cast+';',1,dict(subject=USER))]:
        pair=[checked(invoke(url,port,name=SCOPED,statement=statement,**options),count) for url,port in zip(urls,ports)]
        assert pair[0]==pair[1] and pair[0]['reply']['status']==200,(label,pair)
        records.append(dict(name=label,**pair[0]))
    for fmt in ('CSV','JSON','SQL','XLSX'):
        row=compare_export(fmt+' cast',urls,ports,name=SCOPED,statement=cast+';',format=fmt,rest=fmt=='JSON')
        assert row['reply']['status']==200,row
        records.append(row)
    temporal=("SELECT CAST('1969-12-31 23:59:59' AS DATETIME) AS seconds_only, "
              "CAST('2000-02-29 01:02:03.120' AS DATETIME(3)) AS millis, "
              "CAST('01:02:03' AS TIME) AS clock_value, CAST('12:34:56.789123' AS TIME(2)) AS short_time, "
              "CAST(NULL AS DATETIME(0)) AS missing")
    all_scales='SELECT '+', '.join(f"CAST('2024-12-31 23:59:59.999999' AS DATETIME({i})) AS d{i}" for i in range(7))
    for label,statement,count,options in [
            ('timestamp precision',temporal+';',1,{}),
            ('timestamp member',temporal+';',1,dict(subject=USER)),
            ('rounding',all_scales+';',1,dict(rest=True)),
            ('mixed scales',"SELECT CAST('1970-01-01 00:00:00' AS DATETIME(0)) AS ts UNION ALL "
                            "SELECT CAST('1970-01-01 00:00:00.1234' AS DATETIME(4)) ORDER BY 1;",2,{})]:
        pair=[checked(invoke(url,port,name=SCOPED,statement=statement,**options),count) for url,port in zip(urls,ports)]
        assert pair[0]==pair[1] and pair[0]['reply']['status']==200,(label,pair)
        records.append(dict(name=label,**pair[0]))
    for fmt in ('CSV','JSON','SQL','XLSX'):
        row=compare_export(fmt+' temporal',urls,ports,name=SCOPED,statement=temporal+';',format=fmt,rest=fmt=='JSON')
        assert row['reply']['status']==200,row
        records.append(row)
    binary=("SELECT X'00ff' AS raw_data, B'10000001' AS flags, CAST('Hi' AS BINARY(5)) AS padded, "
            "CAST('雪' AS BINARY(2)) AS truncated, CAST(NULL AS BINARY) AS absent")
    for label,statement,count,options in [
            ('binary bytes',binary+';',1,{}),
            ('binary member',binary+';',1,dict(subject=USER)),
            ('binary empty',"SELECT X'' AS empty_value, CAST('' AS BINARY) AS empty_cast;",1,dict(rest=True)),
            ('binary page',"SELECT X'ff' AS payload UNION ALL SELECT X'00' UNION ALL SELECT NULL ORDER BY 1;",2,dict(limit=2))]:
        pair=[checked(invoke(url,port,name=SCOPED,statement=statement,**options),count) for url,port in zip(urls,ports)]
        assert pair[0]==pair[1] and pair[0]['reply']['status']==200,(label,pair)
        records.append(dict(name=label,**pair[0]))
    for fmt in ('CSV','JSON','SQL','XLSX'):
        row=compare_export(fmt+' binary',urls,ports,name=SCOPED,statement=binary+';',format=fmt,rest=fmt=='JSON')
        assert row['reply']['status']==200,row
        if fmt=='SQL':
            output=row['reply']['body']['files'][1][1]
            assert "X'00ff'" in output and "X'4869000000'" in output,output
        records.append(row)
    for invalid in ("SELECT CAST(NULL AS DATETIME(7))", "SELECT CAST(NULL AS TIME(2+2))",
                    "SELECT X'0'", "SELECT B'201'", "SELECT CAST('a' AS BINARY(256))",
                    "SELECT CAST(NOW() AS DATETIME(6))", "SELECT CAST('2023-02-29' AS DATE)",
                    "SELECT CAST(1 AS SIGNED) FROM orders", "SELECT CAST(-3 AS UNSIGNED)"):
        guard=invoke(urls[1],ports[1],name=SCOPED,statement='SELECT 1; '+invalid)
        assert guard['reply']['body']['code']=='unimplemented' and not guard['history'],guard
    mixed=("SELECT 9007199254740993 AS id, 'one; UNION ALL SELECT' AS label, 1.25 AS amount"
           " UNION ALL SELECT 2, 'Hà Nội', -2.50 UNION ALL SELECT 3, NULL, NULL")
    for label,statement,limit,count,rest in [
            ('union rows',mixed+';',0,3,False),
            ('ordered page',mixed+' ORDER BY 1 DESC LIMIT 9 OFFSET 1;',1,1,True),
            ('smaller SQL limit',mixed+' ORDER BY 1 LIMIT 1;',2,1,False),
            ('comma limit',mixed+' ORDER BY 1 LIMIT 1,1;',2,1,False),
        ('comma zero',mixed+' LIMIT 0, 0;',2,0,True),
        ('empty limit',mixed+' LIMIT 0;',5,0,False),
            ('empty offset',mixed+' LIMIT 2 OFFSET 5;',0,0,True),
            ('nullable integers','SELECT NULL AS id UNION ALL SELECT 4;',0,2,False),
            ('duplicate rows','SELECT 5 UNION ALL SELECT 5;',0,2,False),
            ('batch cap',mixed+'; SELECT 4 UNION ALL SELECT 5;',1,1,False),
            ('arm bound',' UNION ALL '.join(f'SELECT {i}' for i in range(32)),0,32,False)]:
        pair=[checked(invoke(url,port,name=SCOPED,statement=statement,limit=limit,rest=rest),count)
              for url,port in zip(urls,ports)]
        assert pair[0]==pair[1] and pair[0]['reply']['status']==200,(label,pair)
        records.append(dict(name=label,**pair[0]))
    for fmt in ('CSV','JSON','SQL','XLSX'):
        row=compare_export(fmt,urls,ports,name=SCOPED,statement=typed,format=fmt,rest=fmt=='JSON')
        assert row['reply']['status']==200,row
        records.append(row)
        page=compare_export(fmt+' page',urls,ports,name=SCOPED,
            statement=mixed+' ORDER BY 1 LIMIT 8 OFFSET 1;',format=fmt,limit=2,rest=fmt=='JSON')
        assert page['reply']['status']==200,page
        records.append(page)
    for stmt in ("SELECT 42; DELETE FROM orders", "SELECT * FROM orders", "SELECT 3::integer",
                 "SELECT 1 UNION ALL SELECT id FROM orders", "SELECT 1 UNION ALL SELECT 3::int",
                 "SELECT 1 UNION ALL SELECT 2; DELETE FROM orders", "SELECT 1 UNION ALL SELECT 2 ORDER BY 3"):
        guard=invoke(urls[1],ports[1],name=SCOPED,statement=stmt)
        assert guard['reply']['body']['code']=='unimplemented' and not guard['history'],guard
    records.extend(summary_checks(urls,ports,SCOPED))
    return records


def summary_checks(urls,ports,target):
    """Use the synchronized project database for reports and release checks."""
    import base64
    import hashlib
    from verify_login import call, sql
    from verify_plan_create import change
    from verify_project_create import snapshot
    from verify_releases import state as release_state
    from verify_task_pg import wait_for
    from verify_roles import rest_call
    statement="SELECT NULL, TRUE, -1.25; SELECT 42;"
    digest=hashlib.sha256(statement.encode()).hexdigest()
    cfg=json.dumps(dict(specs=[change(targets=[target],sheetSha256=digest)]))
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    for url in urls:
        sql(url,f"""INSERT INTO sheet_blob(sha256,content) VALUES (decode('{digest}','hex'),'{statement}') ON CONFLICT DO NOTHING;
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{digest}','hex')) ON CONFLICT DO NOTHING;
            INSERT INTO plan(project,id,name,description,creator,config)
            VALUES ('alpha',940,'InnoDB report','','a@example.com','{cfg}');
            INSERT INTO plan_check_run(project,id,plan_id,status,created_at,updated_at)
            VALUES ('alpha',940,940,'AVAILABLE','2025-01-01','2025-01-01')""")
    reports=[]
    for url,port in zip(urls,ports):
        wait_for(url,"SELECT status FROM plan_check_run WHERE project='alpha' AND id=940",'DONE')
        result=json.loads(sql(url,"SELECT result FROM plan_check_run WHERE project='alpha' AND id=940"))
        item,=result['results']
        assert item['status']=='SUCCESS' and item['sqlSummaryReport']=={'changedResources':{},'statementTypes':['STATEMENT_TYPE_UNSPECIFIED']},item
        req=dict(name='projects/alpha/plans/940/planCheckRun')
        reply=call(port,req,'','/bytebase.v1.PlanService/GetPlanCheckRun',headers)
        assert reply['status']==200,reply
        reports.append(dict(name='InnoDB report',result=result,reply=reply))
    assert reports[0]==reports[1],reports
    records=[reports[0]]
    release=dict(type='VERSIONED',files=[dict(version='1',path='constants.sql',statement=base64.b64encode(statement.encode()).decode())])
    for mode in ['anonymous','connect','rest']:
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=release_state(url)
            body=dict(release=release,targets=[target])
            if mode=='rest':
                reply=rest_call(port,'POST','/v1/projects/alpha/releases:check',body,headers)
            else:
                reply=call(port,dict(parent='projects/alpha',**body),'','/bytebase.v1.ReleaseService/CheckRelease',
                           {} if mode=='anonymous' else headers)
            assert reply['status']==(401 if mode=='anonymous' else 200),reply
            if mode!='anonymous':
                assert reply['body'].get('riskLevel')=='LOW',reply
            assert release_state(url)==before
            answers.append(dict(name='InnoDB release '+mode,reply=reply,audit=snapshot(url)['audit']))
        assert answers[0]==answers[1],answers
        records.append(answers[0])
    return records


def sync_denial(root,prefix,go,rust,ports,targets):
    """Fail the first baseline, then fail sync after DDL, then restart with PROCESS."""
    from contextlib import ExitStack
    from verify_login import sql
    from verify_logout import app
    from verify_org_read import seed
    from verify_task_pg import admin_metadata,add,wait_for
    from verify_task_versioned import log_view
    meta=root/'denial'
    meta.mkdir()
    records=[]
    def managed(port,statement):
        cmd=[prefix/'bin/mysql','--no-defaults','--protocol=TCP','-h127.0.0.1','-P'+port,
             '-upreview','--batch','-N','alpha','-e',statement]
        return subprocess.check_output(cmd,text=True,timeout=10,
            env=dict(PATH=os.environ['PATH'],LD_LIBRARY_PATH=str(prefix/'lib64'),MYSQL_PWD='synthetic-pg-fixture')).strip()
    def run(urls,api,i,field):
        for url in urls:
            add(url,i,f'ALTER TABLE sync_test ADD COLUMN {field} INT NOT NULL DEFAULT 0;')
        states=[]
        for url,port,server in zip(urls,ports,api,strict=True):
            wait_for(url,f'SELECT status FROM task_run WHERE id={i}','FAILED' if i==1 else 'DONE')
            state=json.loads(sql(url,f"""SELECT json_build_object(
                'run',(SELECT json_build_array(status,result) FROM task_run WHERE id={i}),
                'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at,ctid)
                        FROM task_run_log WHERE task_run_id={i}),
                'history',(SELECT json_agg(json_build_array(status,payload,sync_history IS NULL) ORDER BY created_at) FROM changelog),
                'schema',(SELECT json_build_array(metadata,raw_dump) FROM db_schema WHERE db_name='alpha'),
                'audit',(SELECT count(*) FROM audit_log),
                'delivery',(SELECT count(*) FROM plan_webhook_delivery))"""))
            state['columns']=managed(port,"SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='alpha' AND TABLE_NAME='sync_test' ORDER BY ORDINAL_POSITION")
            assert state['columns']==['id','id\napplied','id\napplied\nrecovered'][i-1],state
            errors=[entry['databaseSyncEnd'].get('error','') for entry in state['logs'] if entry['type']=='DATABASE_SYNC_END']
            assert len(errors)==1 and ('PROCESS privilege' in errors[0] if i<3 else not errors[0]),state
            state['view']=log_view(url,server,i,i)
            assert [e['databaseSync'].get('error','') for e in state['view']['entries']
                    if e['type']=='DATABASE_SYNC']==errors,state
            if i==1:
                assert not state['history'] and 'baseline' in state['run'][1]['detail'],state
            else:
                assert [row[2] for row in state['history']]==([True,True] if i==2 else [True,True,False]),state
            if i<3:
                assert not state['schema'],state
            else:
                assert '`applied`' in state['schema'][1] and '`recovered`' in state['schema'][1],state
            assert '-----BEGIN' not in json.dumps(state)
            states.append(state)
        assert states[0]==states[1],states
        records.append(dict(name='MySQL sync '+field,**states[0]))
    def restart(urls):
        switch_worker_tls(urls,targets)
        with ExitStack() as stack:
            api=[]
            for index,binary in enumerate([go,rust]):
                api.append(stack.enter_context(app(binary,urls[index],meta,go=index==0,go_args=['--ha'],prefix='mysql-denial',logsuffix='-restart')))
            run(urls,api,3,'recovered')
    with servers(meta,go,rust,prefix='mysql-denial',after_stop=restart) as (urls,*api):
        seed(urls)
        for url,port in zip(urls,ports,strict=True):
            managed(port,'CREATE TABLE sync_test (id INT PRIMARY KEY) ENGINE=InnoDB')
            config=json.loads(admin_metadata(port))
            config['engine']='MYSQL'
            sql(url,f"""DELETE FROM audit_log;
                INSERT INTO instance(workspace,resource_id,environment,metadata)
                    VALUES ('ws-a','local','prod',$m${json.dumps(config)}$m$);
                INSERT INTO db(instance,project,name) VALUES ('local','alpha','alpha')""")
        switch_worker_tls(urls,targets,username='limitedcert')
        run(urls,api,1,'blocked')
        for url in urls:
            sql(url,"INSERT INTO changelog(instance,db_name,status) VALUES ('local','alpha','DONE')")
        run(urls,api,2,'applied')
    return records


def workers(root,prefix,go,rust,*,create=True,dml=True,backup=True,cancel_only=False,denial_only=False,upsert_only=False):
    """Use one disposable MySQL per implementation, with separate metadata per workflow."""
    from contextlib import ExitStack
    records=[]
    with ExitStack() as stack:
        ports=[]
        for side in ('mysql-go','mysql-rust'):
            path=root/side
            path.mkdir()
            ports.append(stack.enter_context(target(path,prefix,dml=dml,tls=dml)))
        targets=[root/'mysql-go',root/'mysql-rust']
        if denial_only:
            return sync_denial(root,prefix,go,rust,ports,targets)
        if create:
            records.extend(create_databases(root,prefix,go,rust,ports))
        if dml:
            records.extend(transactions(root,prefix,go,rust,ports,targets))
        if backup:
            records.extend(backups(root,prefix,go,rust,ports,cancel_only,upsert_only=upsert_only))
        if dml:
            records.extend(sync_denial(root,prefix,go,rust,ports,targets))
    return records


def interrupted_archive(root,urls,binaries,managed):
    """Crash only the two owned servers between MySQL commit and metadata completion."""
    from contextlib import ExitStack
    from verify_login import pg_tool,sql
    from verify_logout import app
    from verify_task_pg import task_sql,wait_for

    def start(stack,label):
        return [stack.enter_context(app(binary,url,root,go=i==0,go_args=['--ha'],
                prefix='mysql-archive',logsuffix=label,with_process=True))[1]
                for i,(binary,url) in enumerate(zip(binaries,urls))]

    def inspect(execute):
        name,=[n for n in execute('SHOW TABLES FROM bbdataarchive').splitlines() if n.endswith('_durable_alpha')]
        assert name.startswith('_') and name[1:15].isdigit() and name[15:]=='_durable_alpha'
        assert execute(f'SELECT * FROM bbdataarchive.`{name}` ORDER BY id')=='1\t42\n2\t7'
        assert execute('SELECT * FROM durable ORDER BY id')=='1\t42\n2\t7'
        other,=[n for n in execute('SHOW TABLES FROM bbdataarchive').splitlines() if n.endswith('_retained_alpha')]
        assert other==name.replace('_durable_alpha','_retained_alpha')
        assert execute(f'SELECT * FROM bbdataarchive.`{other}`')=='1\t42'
        assert execute('SELECT * FROM retained')=='1\t42'
        return name,other

    with ExitStack() as stack:
        locks=[]
        for url,execute in zip(urls,managed):
            sql(url,"""CREATE FUNCTION block_backup_end() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    PERFORM pg_advisory_xact_lock(707072);
                    RAISE EXCEPTION 'interrupted archive completion';
                END $$;
                CREATE TRIGGER block_backup_end BEFORE INSERT ON task_run_log FOR EACH ROW
                WHEN (NEW.task_run_id=11 AND NEW.payload->>'type'='PRIOR_BACKUP_END')
                EXECUTE FUNCTION block_backup_end()""")
            lock=stack.enter_context(subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            lock.stdin.write('BEGIN;SELECT 1 FROM pg_advisory_xact_lock(707072);\n')
            lock.stdin.flush()
            assert select.select([lock.stdout],[],[],10)[0] and lock.stdout.readline().strip()=='1'
            locks.append(lock)
        processes=start(stack,'-live')
        for url in urls:
            sql(url,task_sql(11,'DELETE FROM durable WHERE id IN (1,2,2); INSERT INTO retained (id, amount) VALUES (2, 7); UPDATE retained SET amount=3 WHERE id=1; DELETE FROM durable WHERE id=2;')+"""
                UPDATE task SET payload=payload||'{"enablePriorBackup":true}' WHERE id=11;
                INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',11,11,0,'AVAILABLE')""")
        names=[]
        for url,execute in zip(urls,managed):
            wait_for(url,"""SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=707072
                        AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND NOT granted""",'1')
            names.append(inspect(execute))
            assert sql(url,"SELECT status FROM task_run WHERE id=11")=='RUNNING'
        for process in processes:
            assert process.poll() is None
            process.kill()
            process.wait(timeout=10)
        for lock in locks:
            lock.communicate('ROLLBACK;\n',timeout=5)
    for url in urls:
        sql(url,"""DROP TRIGGER block_backup_end ON task_run_log;
            DROP FUNCTION block_backup_end();
            UPDATE replica_heartbeat SET last_heartbeat=now()-interval '2 minutes'""")
    states=[]
    with ExitStack() as stack:
        start(stack,'-restart')
        for url,execute,name in zip(urls,managed,names):
            wait_for(url,"SELECT status FROM task_run WHERE id=11",'FAILED')
            assert inspect(execute)==name
            state=json.loads(sql(url,"""SELECT json_build_object(
                'run',(SELECT json_build_array(status,result) FROM task_run WHERE id=11),
                'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at,ctid) FROM task_run_log WHERE task_run_id=11),
                'delivery',(SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=11),
                'pending',(SELECT count(*) FROM changelog WHERE status='PENDING'),
                'audit',(SELECT count(*) FROM audit_log))"""))
            assert state['run']==['FAILED',dict(detail='Task run abandoned: owning replica stopped responding')],state
            assert state['logs']==[dict(type='PRIOR_BACKUP_START',priorBackupStart={})],state
            assert not state['delivery'] and not state['pending'],state
            states.append(state)
    assert states[0]==states[1],states
    return dict(name='interrupted durable MySQL archive',**states[0])


def backups(root,prefix,go,rust,ports,cancel_only,engine='MYSQL',*,upsert_only=False):
    assert engine in ('MYSQL','MARIADB')
    client = 'mariadb' if engine=='MARIADB' else 'mysql'
    import re
    from verify_org_read import seed
    from verify_login import sql
    from verify_task_pg import admin_metadata,task_sql,wait_for
    from verify_task_versioned import log_view
    from verify_task_rollback import METHOD as PREVIEW,call
    meta=root/'mysql-backup'
    meta.mkdir()
    records=[]
    managed=[]
    def restart(urls):
        records.append(interrupted_archive(meta,urls,[go,rust],managed))
    with servers(meta,go,rust,prefix='mysql-backup',after_stop=None if upsert_only else restart) as (urls,g,r):
        seed(urls)
        clients=[]
        for url,number in zip(urls,ports):
            command=[prefix/'bin'/client,'--no-defaults','--protocol=TCP','-h127.0.0.1','-P'+number,
                     '-upreview','--batch','-N','alpha']
            env=dict(PATH=os.environ['PATH'],LD_LIBRARY_PATH=str(prefix/'lib64'),MYSQL_PWD='synthetic-pg-fixture')
            def execute(statement,cmd=command,environ=env):
                return subprocess.check_output(cmd+['-e',statement],env=environ,text=True,timeout=10).strip()
            execute('CREATE DATABASE IF NOT EXISTS bbdataarchive; CREATE TABLE savings(id INT PRIMARY KEY,amount BIGINT NOT NULL) ENGINE=InnoDB; INSERT INTO savings VALUES (1,42),(2,7)')
            execute('CREATE TABLE rangesheet(id INT PRIMARY KEY, amount BIGINT NOT NULL) ENGINE=InnoDB; INSERT INTO rangesheet VALUES (-2,10),(1,11),(2,12),(4,14),(8,18)')
            execute('CREATE TABLE charges(id INT PRIMARY KEY, amount BIGINT NOT NULL DEFAULT 9, fee INT NOT NULL DEFAULT 11) ENGINE=InnoDB; INSERT INTO charges VALUES (1,42,3),(2,7,5)')
            execute('CREATE TABLE durable(id INT PRIMARY KEY,amount BIGINT NOT NULL) ENGINE=InnoDB; INSERT INTO durable VALUES (1,42),(2,7)')
            execute("CREATE TABLE held(id INT PRIMARY KEY,amount BIGINT NOT NULL) ENGINE=InnoDB; INSERT INTO held VALUES (1,42)")
            for table in ('reservefund','retained','deposits'):
                execute(f'CREATE TABLE {table} LIKE held; INSERT INTO {table} VALUES (1,42)')
            managed.append(execute)
            execute("""CREATE TABLE computed(id INT PRIMARY KEY, amount BIGINT NOT NULL,
                doubled BIGINT GENERATED ALWAYS AS (amount * 2) STORED,
                remaining BIGINT GENERATED ALWAYS AS (amount - 1) VIRTUAL) ENGINE=InnoDB;
                INSERT INTO computed (id,amount) VALUES (1,42),(2,7)""")
            clients.append((command,env))
            config=json.loads(admin_metadata(number))
            config['engine']=engine
            sql(url,f"""DELETE FROM audit_log;
                INSERT INTO instance(workspace,resource_id,environment,metadata)
                    VALUES ('ws-a','local','prod',$m${json.dumps(config)}$m$);
                INSERT INTO db(instance,project,name) VALUES ('local','alpha','alpha')""")
        for i,stmt,status,expected,archived in [
                (1,'UPDATE savings SET amount=40 WHERE id=1;','FAILED','1\t42\n2\t7',None),
                (31,'INSERT INTO savings (id, amount) VALUES (1, 50) ON DUPLICATE KEY UPDATE amount=VALUES(amount);','FAILED','1\t42\n2\t7',None),
                (32,'INSERT INTO savings (id, amount) VALUES (1, 39) ON DUPLICATE KEY UPDATE amount=VALUES(amount);','DONE','1\t39\n2\t7',None),
                (2,'UPDATE savings SET amount=41 WHERE id=1;','DONE','1\t41\n2\t7',None),
                (3,'INSERT INTO savings (id, amount) VALUES (3, 9);','DONE','1\t41\n2\t7\n3\t9',None),
                (33,'UPDATE savings SET amount=22 WHERE id=1; INSERT INTO savings (id, amount) VALUES (1, 37),(4, 8) ON DUPLICATE KEY UPDATE amount=VALUES(amount);','FAILED','1\t41\n2\t7\n3\t9',None),
                (4,'UPDATE savings SET amount=amount - 3 WHERE id=1;','DONE','1\t38\n2\t7\n3\t9','1\t41'),
                (5,'DELETE FROM savings WHERE id=2;','DONE','1\t38\n3\t9','2\t7'),
                (6,'UPDATE savings SET amount=amount - 2 WHERE id=1;\nUPDATE savings SET amount=amount + 2 WHERE id=3; UPDATE savings SET amount=37 WHERE id=1;','DONE','1\t37\n3\t11','1\t38\n3\t9'),
                (7,'DELETE FROM savings WHERE id=1; DELETE FROM savings WHERE id=3; DELETE FROM savings WHERE id=8;','DONE','','1\t37\n3\t11'),
                (8,'INSERT INTO savings (id, amount) VALUES (1, 50); INSERT INTO savings (id, amount) VALUES (2, 4);','DONE','1\t50\n2\t4',None),
                (9,'UPDATE savings SET amount=9 WHERE id=1; DELETE FROM savings WHERE id=2;','FAILED','1\t50\n2\t4',None),
                (12,'UPDATE computed SET amount=amount + 1 WHERE id=1;','DONE','1\t43\t86\t42\n2\t7\t14\t6','1\t42\t84\t41'),
                (13,'DELETE FROM computed WHERE id=2;','DONE','1\t43\t86\t42','2\t7\t14\t6'),
                (14,'UPDATE savings SET amount=amount - 1 WHERE id IN (1,2,1,-1); UPDATE savings SET amount=amount - 1 WHERE id=1;','DONE','1\t48\n2\t3','1\t50\n2\t4'),
                (15,'DELETE FROM savings WHERE id IN (1, 2, 8);','DONE','','1\t48\n2\t3'),
                (16,'INSERT INTO savings (id, amount) VALUES (1, 5),(2,-4), (3, 6);','DONE','1\t5\n2\t-4\n3\t6',None),
                (17,'INSERT INTO savings (id, amount) VALUES (4, 5), (3, 6);','FAILED','1\t5\n2\t-4\n3\t6',None),
                (18,'INSERT INTO savings (id, amount) VALUES (4, 7),(5, 1); INSERT INTO savings (id, amount) VALUES (6, 2),(1, 3);','FAILED','1\t5\n2\t-4\n3\t6',None),
                (27,'INSERT INTO charges (fee, id, amount) VALUES (DEFAULT,3,21),(4,1,50);','FAILED','1\t42\t3\n2\t7\t5',None),
                (26,'UPDATE charges SET fee=fee + 2, amount=amount - 2 WHERE id IN (1,2); UPDATE charges SET amount=12,fee=DEFAULT WHERE id=2;','DONE','1\t40\t5\n2\t12\t11','1\t42\t3\n2\t7\t5'),
                (28,'INSERT INTO charges (id) VALUES (3), (4);','DONE','1\t40\t5\n2\t12\t11\n3\t9\t11\n4\t9\t11',None),
                (29,'UPDATE rangesheet SET amount=amount + 1 WHERE id BETWEEN -2 AND 2; UPDATE rangesheet SET amount=amount - 2 WHERE id >= 2 AND id <= 4;','DONE',
                    '-2\t11\n1\t12\n2\t11\n4\t12\n8\t18','-2\t10\n1\t11\n2\t12\n4\t14'),
                (30,'DELETE FROM rangesheet WHERE id BETWEEN 1 AND 4; DELETE FROM rangesheet WHERE id = -2;','DONE',
                    '8\t18','-2\t11\n1\t12\n2\t11\n4\t12')]:

            source={12:'computed',13:'computed',26:'charges',27:'charges',28:'charges',29:'rangesheet',30:'rangesheet'}.get(i,'savings')
            read=f'SELECT * FROM {source} ORDER BY id'
            if cancel_only:
                break
            original=[execute(read) for execute in managed]
            assert original[0]==original[1]
            for url in urls:
                if i==3:
                    sql(url,"INSERT INTO db(instance,project,name) VALUES ('local','alpha','bbdataarchive')")
                payload=json.dumps(dict(skipPriorBackup=i in (2,32)))
                sql(url,task_sql(i,stmt)+f"""UPDATE task SET payload=payload||'{{"enablePriorBackup":true}}' WHERE id={i};
                    INSERT INTO task_run(project,id,task_id,attempt,status,payload)
                    VALUES ('alpha',{i},{i},0,'AVAILABLE','{payload}')""")
            states=[]
            for url,port,execute in zip(urls,[g,r],managed):
                wait_for(url,f"SELECT status FROM task_run WHERE id={i}",status)
                wait_for(url,f"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={i}",'1')
                state=json.loads(sql(url,f"""SELECT json_build_object(
                    'run',(SELECT json_build_array(status,result) FROM task_run WHERE id={i}),
                    'history',(SELECT json_agg(json_build_array(status,payload,sync_history IS NULL) ORDER BY created_at) FROM changelog),
                    'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at,ctid) FROM task_run_log WHERE task_run_id={i}),
                    'audit',(SELECT count(*) FROM audit_log),
                    'delivery',(SELECT json_agg(event_type) FROM plan_webhook_delivery WHERE plan_id={i}))"""))
                state['rows']=execute(read)
                assert state['rows']==expected,state
                state['view']=log_view(url,port,i,i)
                if i in (31,33):
                    detail=state['run'][1]['detail']
                    assert ('backup database' if i==31 else 'ON DUPLICATE KEY UPDATE') in detail,state
                    assert [entry['type'] for entry in state['logs']]==['PRIOR_BACKUP_START','PRIOR_BACKUP_END'],state
                    assert state['logs'][-1]['priorBackupEnd']['error']==detail,state
                    assert state['history']==records[-1]['history'],state
                if i==32:
                    assert not any(entry['type'].startswith('PRIOR_BACKUP') for entry in state['logs']),state
                if i==9:
                    assert 'mixed DML' in state['run'][1]['detail'],state
                    assert [entry['type'] for entry in state['logs']]==['PRIOR_BACKUP_START','PRIOR_BACKUP_END'],state
                tables=execute('SHOW TABLES FROM bbdataarchive').splitlines()
                expected_tables=0 if i in (31,32,33) else min(4,max(0,i-3))+min(4,max(0,i-11))+int(i==26)+max(0,i-27)
                assert len(tables)==expected_tables,state
                if archived is not None:
                    event,=[e for e in state['logs'] if e['type']=='PRIOR_BACKUP_END']
                    item,=event['priorBackupEnd']['priorBackupDetail']['items']
                    name=item['targetTable']['table']
                    assert re.fullmatch(rf'_\d{{14}}_{source}_alpha',name) and name in tables,name
                    state['archive']=execute(f'SELECT * FROM bbdataarchive.`{name}` ORDER BY id')
                    assert state['archive']==archived,state
                    state['comment']=execute(f"SELECT table_comment FROM information_schema.tables WHERE table_schema='bbdataarchive' AND table_name='{name}'")
                    assert state['comment']==f'task {i}, source table (alpha, {source})',state
                    resource=f'projects/alpha/plans/{i}/rollout/stages/prod/tasks/{i}/taskRuns/{i}'
                    assert call(port,dict(name=resource),'',PREVIEW,{})['status']==401
                    reply=call(port,dict(name=resource),'',PREVIEW,{'Authorization':'Bearer '+jwt(OWNER)})
                    assert reply['status']==200,reply
                    restore=reply['body']['statement']
                    assert name in restore,restore
                    if source=='charges':
                        assert restore.index('`fee` = VALUES(`fee`)') < restore.index('`amount` = VALUES(`amount`)'),restore
                    if source=='computed':
                        assert 'doubled' not in restore and 'remaining' not in restore,restore
                    state['restore']=restore
                    state['restored']=execute('BEGIN; '+restore+'\n'+read+'; ROLLBACK;')
                    assert state['restored']==original[0],state
                    assert execute(read)==expected
                    state['audit_after']=sql(url,'SELECT count(*) FROM audit_log')
                    state=json.loads(json.dumps(state).replace(name,f'_TIMESTAMP_{source}_alpha'))
                states.append(state)
            assert states[0]==states[1],(i,states)
            records.append(dict(name='prior backup '+str(i),**states[0]))
            if upsert_only and i==33:
                return records
        if not cancel_only:
            # The first referenced table sorts last. Its range includes a
            # change on another table, which must have its own restore SQL.
            for task,statement,status in [
                    (19,'UPDATE savings SET amount=0 WHERE id=1; DELETE FROM computed WHERE id=1; UPDATE computed SET amount=0 WHERE id=1;', 'FAILED'),
                    (20,'UPDATE savings SET amount=amount + 1 WHERE id=1;\nDELETE FROM computed WHERE id=1; UPDATE savings SET amount=0 WHERE id IN (1,2);','DONE'),
                    (21,'INSERT INTO savings (id, amount) VALUES (4, 7), (5, 9);\nUPDATE savings SET amount=5 WHERE id=1; DELETE FROM deposits WHERE id=1; INSERT INTO savings (id, amount) VALUES (6, 3); UPDATE savings SET amount=8 WHERE id=2; INSERT INTO deposits (id, amount) VALUES (2, 11);','DONE'),
                    (22,'UPDATE savings SET amount=1 WHERE id=1; DELETE FROM deposits WHERE id=2; INSERT INTO savings (id, amount) VALUES (7, 1), (4, 4);','FAILED'),
                    (23,'-- txn-mode=on\n-- txn-isolation=READ COMMITTED\n  UPDATE savings SET amount=6 WHERE id=1;\nUPDATE deposits SET amount=12 WHERE id=2;','DONE'),
                    (24,'-- txn-isolation=SERIALIZABLE\nUPDATE savings SET amount=1 WHERE id=1; DELETE FROM deposits WHERE id=2; INSERT INTO savings (id, amount) VALUES (4, 4);','FAILED'),
                    (25,'-- txn-mode=off\nUPDATE savings SET amount=1 WHERE id=1; DELETE FROM deposits WHERE id=2; INSERT INTO savings (id, amount) VALUES (4, 4);','FAILED')]:
                second='computed' if task<=20 else 'deposits'
                query=f'SELECT * FROM savings ORDER BY id; SELECT * FROM {second} ORDER BY id'
                originals_by_target=[(execute(query),set(execute('SHOW TABLES FROM bbdataarchive').splitlines())) for execute in managed]
                assert originals_by_target[0][0]==originals_by_target[1][0]
                for url in urls:
                    sql(url,task_sql(task,statement)+f"""
                        UPDATE task SET payload=payload||'{{"enablePriorBackup":true}}' WHERE id={task};
                        INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',{task},{task},0,'AVAILABLE')""")
                states=[]
                for url,port,execute,(before,prior) in zip(urls,[g,r],managed,originals_by_target):
                    wait_for(url,f"SELECT status FROM task_run WHERE id={task}",status)
                    wait_for(url,f"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={task}",'1')
                    state=json.loads(sql(url,f"""SELECT json_build_object(
                        'run',(SELECT json_build_array(status,result) FROM task_run WHERE id={task}),
                        'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at,ctid) FROM task_run_log WHERE task_run_id={task}),
                        'history',(SELECT json_agg(json_build_array(status,payload,sync_history IS NULL) ORDER BY created_at) FROM changelog),
                        'delivery',(SELECT json_agg(event_type) FROM plan_webhook_delivery WHERE plan_id={task}))"""))
                    state['view']=log_view(url,port,task,task)
                    state['rows']=execute(query)
                    added=set(execute('SHOW TABLES FROM bbdataarchive').splitlines())-prior
                    if task==19:
                        assert not added and state['rows']==before,state
                        assert 'mixed DML' in state['run'][1]['detail'] and 'alpha.computed' in state['run'][1]['detail'],state
                    else:
                        assert len(added)==2,state
                        originals=['1\t0\n2\t0','1\t42']
                        restored=before
                        if task==20:
                            originals=['1\t5\n2\t-4','1\t43\t86\t42']
                            assert state['rows']=='1\t0\n2\t0\n3\t6',state
                        elif task==21:
                            # Prior backup restores old values, leaving inserted rows intact.
                            tail='3\t6\n4\t7\n5\t9\n6\t3'
                            assert state['rows']==f'1\t5\n2\t8\n{tail}\n2\t11',state
                            restored=f'1\t0\n2\t0\n{tail}\n1\t42\n2\t11'
                        elif task==23:
                            originals=['1\t5','2\t11']
                            assert state['rows']==before.replace('1\t5\n','1\t6\n').replace('2\t11','2\t12'),state
                        else:
                            originals=['1\t5','2\t11'] if task==22 else ['1\t6','2\t12']
                            expected=before
                            if task==25:
                                expected=before.replace('1\t6\n','1\t1\n').removesuffix('\n2\t12')
                                assert not any('transactionControl' in row for row in state['logs']),state
                            assert state['rows']==expected and '1062' in state['run'][1]['detail'],state
                        event,=[e for e in state['logs'] if e['type']=='PRIOR_BACKUP_END']
                        items=event['priorBackupEnd']['priorBackupDetail']['items']
                        assert [item['sourceTable']['table'] for item in items]==['savings',second],items
                        restore=None
                        if status=='DONE':
                            resource=f'projects/alpha/plans/{task}/rollout/stages/prod/tasks/{task}/taskRuns/{task}'
                            assert call(port,dict(name=resource),'',PREVIEW,{})['status']==401
                            reply=call(port,dict(name=resource),'',PREVIEW,{'Authorization':'Bearer '+jwt(OWNER)})
                            assert reply['status']==200,reply
                            restore=state['restore']=reply['body']['statement']
                            state['restored']=execute('BEGIN; '+restore+'\n'+query+'; ROLLBACK;')
                            assert state['restored']==restored and execute(query)==state['rows'],state
                        for item,expected in zip(items,originals):
                            name=item['targetTable']['table']
                            source=item['sourceTable']['table']
                            assert re.fullmatch(rf'_\d{{14}}_{source}_alpha',name) and name in added,name
                            assert restore is None or name in restore,restore
                            state[source]=execute(f'SELECT * FROM bbdataarchive.`{name}` ORDER BY id')
                            assert state[source]==expected,state
                            state=json.loads(json.dumps(state).replace(name,f'_TIMESTAMP_{source}_alpha'))
                    state['audit']=sql(url,'SELECT count(*) FROM audit_log')
                    states.append(state)
                assert states[0]==states[1],(task,states)
                records.append(dict(name='multi-table backup '+str(task),**states[0]))
        from verify_task_run_cancel import METHOD as CANCEL
        canceled=[]
        for url,port,execute,(command,env) in zip(urls,[g,r],managed,clients):
            if cancel_only:
                sql(url,"INSERT INTO db(instance,project,name) VALUES ('local','alpha','bbdataarchive')")
            with subprocess.Popen(command+['--unbuffered'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,env=env) as lock:
                lock.stdin.write("BEGIN; SELECT id FROM held WHERE id=1 FOR UPDATE;\n")
                lock.stdin.flush()
                assert select.select([lock.stdout],[],[],10)[0] and lock.stdout.readline().strip()=='1'
                sql(url,task_sql(10,'UPDATE reservefund SET amount=30 WHERE id=1; INSERT INTO held (id, amount) VALUES (2, 7); UPDATE held SET amount=40 WHERE id BETWEEN 1 AND 2;')+"""
                    UPDATE task SET payload=payload||'{"enablePriorBackup":true}' WHERE id=10;
                    INSERT INTO task_run(project,id,task_id,attempt,status)
                    VALUES ('alpha',10,10,0,'AVAILABLE')""")
                waiting="SELECT count(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT' AND trx_query LIKE '%bbdataarchive%'"
                deadline=time.monotonic()+15
                while execute(waiting)!='1':
                    if time.monotonic()>=deadline:
                        raise AssertionError(('archive lock wait missing','go' if port==g else 'rust',
                            sql(url,"SELECT status,result FROM task_run WHERE id=10"),
                            sql(url,"SELECT payload-'replicaId' FROM task_run_log WHERE task_run_id=10")))
                    time.sleep(.1)
                history=sql(url,"SELECT count(*) FROM changelog")
                assert sql(url,"SELECT count(*) FROM changelog WHERE status='PENDING'")=='0'
                parent='projects/alpha/plans/10/rollout/stages/prod/tasks/-'
                request=dict(parent=parent,taskRuns=[parent[:-1]+'10/taskRuns/10'])
                assert call(port,request,'',CANCEL,{})['status']==401
                assert execute(waiting)=='1'
                reply=call(port,request,'',CANCEL,{'Authorization':'Bearer '+jwt(OWNER)})
                assert reply['status']==200,reply
                wait_for(url,"SELECT status FROM task_run WHERE id=10",'CANCELED')
                deadline=time.monotonic()+4
                while execute(waiting)!='0':
                    assert time.monotonic()<deadline, 'canceled archive copy still waiting'
                    time.sleep(.1)
                lock.communicate('ROLLBACK;\n',timeout=5)
                assert lock.returncode==0
            name,=[n for n in execute('SHOW TABLES FROM bbdataarchive').splitlines() if n.endswith('_held_alpha')]
            assert re.fullmatch(r'_\d{14}_held_alpha',name),name
            assert execute(f'SELECT count(*) FROM bbdataarchive.`{name}`')=='0'
            first=name.replace('_held_alpha','_reservefund_alpha')
            assert execute(f'SELECT * FROM bbdataarchive.`{first}`')=='1\t42'
            assert execute('SELECT * FROM reservefund')=='1\t42'
            assert execute('SELECT * FROM held')=='1\t42'
            assert sql(url,"SELECT count(*) FROM changelog")==history
            assert sql(url,"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=10")=='0'
            state=json.loads(sql(url,"""SELECT json_build_object(
                'run',(SELECT json_build_array(status,result) FROM task_run WHERE id=10),
                'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at,ctid) FROM task_run_log WHERE task_run_id=10),
                'audit',(SELECT count(*) FROM audit_log),
                'delivery',(SELECT json_agg(event_type) FROM plan_webhook_delivery WHERE plan_id=10))"""))
            state['view']=log_view(url,port,10,10)
            # The standalone fixture creates the initial schema baseline here.
            sync=['DATABASE_SYNC_START','DATABASE_SYNC_END'] if cancel_only else []
            assert [e['type'] for e in state['logs']]==sync+['PRIOR_BACKUP_START','PRIOR_BACKUP_END'],state
            assert 'context canceled' in state['logs'][-1]['priorBackupEnd']['error'],state
            canceled.append(json.loads(json.dumps(state).replace(name,'_TIMESTAMP_held_alpha')))
        assert canceled[0]==canceled[1],canceled
        records.append(dict(name='cancel blocked archive copy',**canceled[0]))
    return records


def create_databases(root,prefix,go,rust,ports,engine='MYSQL'):
    assert engine in ('MYSQL','MARIADB')
    client = 'mariadb' if engine=='MARIADB' else 'mysql'
    from contextlib import ExitStack
    from verify_rollout_database import seed_worker,request_database,observe_worker,cancel_waiting,restart_creation
    records=[]
    with ExitStack() as stack:
        managed=[]
        for number in ports:
            def lookup(name,number=number):
                assert name.isalnum()
                return subprocess.check_output([prefix/'bin'/client,'--no-defaults','--protocol=TCP',
                    '-h127.0.0.1','-P'+number,'-upreview','--batch','-N','-e',
                    f"SELECT DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='{name}'"],
                    text=True,timeout=10,env=dict(PATH=os.environ['PATH'],LD_LIBRARY_PATH=str(prefix/'lib64'),
                                                MYSQL_PWD='synthetic-pg-fixture')).strip()
            managed.append((number,lookup))
        def restart(urls):
            records.append(restart_creation(root,urls,managed,[go,rust]))
        meta=root/'mysql-worker'
        meta.mkdir()
        urls,g,r=stack.enter_context(servers(meta,go,rust,prefix='mysql-worker',after_stop=restart))
        for url,(number,_) in zip(urls,managed):
            seed_worker(url,number,engine)
        for plan,name,opts in [(301,'sales',{}),(302,'teamops',dict(scoped=True,environment='test')),
                               (303,'other',{}),(304,'rejected',{}),(305,'reserved',{}),(306,'sales',{})]:
            states=[]
            for url,port,(_,lookup) in zip(urls,[g,r],managed):
                instance,_,run=request_database(url,port,plan,name,mysql=True,**opts)
                state=observe_worker(url,lookup,instance,name,plan,run)
                if plan<303:
                    assert state['run'][0]=='DONE' and state['owner']=='utf8mb4_bin',state
                    assert state['schema'][0]['collation']=='utf8mb4_bin' and state['schema'][-1],state
                    assert state['db'][:3]==['alpha',opts.get('environment'),False],state
                elif plan==306:
                    assert state['run'][0]=='FAILED' and state['owner']=='utf8mb4_bin',state
                    assert 'database exists' in state['run'][1]['detail'],state
                else:
                    assert state['run'][0]=='FAILED' and not state['owner'] and not state['schema'],state
                    assert (state['db'] is None if name=='rejected' else state['db'][0]=='hidden'),state
                states.append(state)
            assert states[0]==states[1],states
            records.append(dict(name=name,**states[0]))
        canceled=[cancel_waiting(url,port,lookup) for url,port,(_,lookup) in zip(urls,[g,r],managed)]
        assert canceled[0]==canceled[1],canceled
        records.append(canceled[0])
    return records


def crash_transfer(root,urls,managed,binaries,phase):
    """Lose a worker while writing the first response or final history."""
    from contextlib import ExitStack
    from verify_login import pg_tool,sql
    from verify_logout import app
    from verify_task_pg import add,wait_for
    from verify_task_pg_recovery import barrier

    task=20+phase
    expected={1:'1\t20\n2\t5',2:'1\t17\n2\t8',3:'1\t14\n2\t8',4:'1\t14\n2\t8'}[phase]
    def start(stack,label):
        return [stack.enter_context(app(binary,url,root,go=i==0,go_args=['--ha'],
                prefix='mysql-dml',logsuffix=f'-{phase}-{label}',with_process=True))[1]
                for i,(binary,url) in enumerate(zip(binaries,urls))]
    with ExitStack() as stack:
        locks=[]
        for url in urls:
            table=barrier(url,phase)
            lock=stack.enter_context(subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            lock.stdin.write('BEGIN;SELECT 1 FROM pg_advisory_xact_lock(707070);\n')
            lock.stdin.flush()
            assert select.select([lock.stdout],[],[],10)[0] and lock.stdout.readline().strip()=='1'
            locks.append(lock)
        processes=start(stack,'live')
        directive={1:'txn-isolation=REPEATABLE READ',2:'txn-isolation=SERIALIZABLE'}.get(phase)
        for url in urls:
            if phase==4:
                add(url,task,'ALTER TABLE ledger ADD COLUMN settled INT NOT NULL DEFAULT 0;')
                continue
            if phase==3:
                add(url,task,'-- txn-mode=off\nUPDATE accounts SET balance=balance - 3 WHERE id=1; UPDATE transfers SET amount=amount + 3 WHERE id=1;')
                continue
            journal='UPDATE transfers SET amount=amount + 3 WHERE id BETWEEN 1 AND 2; '
            # Crash after the serializable transaction commits. A replay would
            # debit account 1 and credit the journal twice.
            credit=('INSERT INTO accounts (id, balance) VALUES (2, 8) ON DUPLICATE KEY UPDATE balance=VALUES(balance);'
                    if phase==2 else 'UPDATE accounts SET balance=balance + 3 WHERE id=2;')
            add(url,task,f'-- {directive}\n{journal}UPDATE accounts SET balance=balance - 3 WHERE id=1; {credit}')
        for url,(_,execute,*_) in zip(urls,managed):
            wait_for(url,"SELECT count(*) FROM pg_locks WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND locktype='advisory' AND objid=707070 AND NOT granted",'1')
            assert execute('SELECT id,balance FROM accounts ORDER BY id')==expected
        for process in processes:
            assert process.poll() is None
            process.kill()
            process.wait(timeout=10)
        for lock in locks:
            lock.communicate('ROLLBACK;\n',timeout=5)
    for url in urls:
        sql(url,f"""DROP TRIGGER pause_worker ON {table};
            DROP FUNCTION pause_worker();
            UPDATE replica_heartbeat SET last_heartbeat=now()-interval '2 minutes';""")
        assert sql(url,f'SELECT status FROM task_run WHERE id={task}')=='RUNNING'
    states=[]
    with ExitStack() as stack:
        start(stack,'restart')
        for url,(_,execute,*_) in zip(urls,managed):
            wait_for(url,f'SELECT status FROM task_run WHERE id={task}','FAILED')
            state=json.loads(sql(url,f"""SELECT json_build_object(
                'runs',(SELECT json_agg(json_build_array(id,status,result) ORDER BY id) FROM task_run WHERE id BETWEEN 21 AND 24),
                'history',(SELECT json_agg(json_build_array(status,payload) ORDER BY created_at) FROM changelog WHERE status='PENDING'),
                'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at,ctid) FROM task_run_log WHERE task_run_id={task}),
                'delivery',(SELECT count(*) FROM plan_webhook_delivery WHERE plan_id BETWEEN 21 AND 24),
                'audit',(SELECT count(*) FROM audit_log))"""))
            state['rows']=execute('SET innodb_lock_wait_timeout=5; SELECT id,balance FROM accounts ORDER BY id FOR UPDATE')
            state['journal']=execute('SET innodb_lock_wait_timeout=5; SELECT amount FROM transfers WHERE id=1 FOR UPDATE')
            assert state['journal']==('5' if phase==1 else '8'),state
            if phase==4:
                state['ddl']=execute('SHOW CREATE TABLE ledger')
                state['ledger']=execute('SELECT id,amount,settled FROM ledger ORDER BY id')
                assert '`settled`' in state['ddl'] and state['ledger']=='1\t40\t0\n2\t2\t0\n3\t8\t0',state
                state['dump']=sql(url,"SELECT raw_dump FROM db_schema WHERE db_name='alpha'")
                assert '`settled`' in state['dump'],state
                # Restore the reference retired by the retry test. Retire its
                # revision during claim and verify exactly one further debit.
                sql(url,"""INSERT INTO sheet_blob_ref(project,sha256)
                        SELECT 'alpha',decode(payload->>'sheetSha256','hex') FROM revision
                        WHERE instance='local' AND db_name='alpha' AND version='001' AND deleted_at IS NULL;
                    CREATE FUNCTION retire_debit() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN
                        UPDATE revision SET deleted_at=now(),deleter='a@example.com'
                        WHERE instance='local' AND db_name='alpha' AND version='001' AND deleted_at IS NULL;
                        RETURN NEW;
                    END $$;
                    CREATE TRIGGER retire_debit AFTER UPDATE OF status ON task_run
                        FOR EACH ROW WHEN (NEW.id=25 AND NEW.status='RUNNING' AND OLD.status='AVAILABLE')
                        EXECUTE FUNCTION retire_debit();
                    INSERT INTO plan(project,id,creator,name,description)
                        VALUES ('alpha',25,'a@example.com','Release','');
                    INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
                        SELECT project,25,25,instance,environment,db_name,type,payload FROM task WHERE id=20 AND project='alpha';
                    INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',25,25,0,'AVAILABLE')""")
                wait_for(url,"SELECT status FROM task_run WHERE id=25",'DONE')
                wait_for(url,"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id=25",'1')
                again=state['reactivated']=json.loads(sql(url,"""SELECT json_build_object(
                    'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at,ctid) FROM task_run_log WHERE task_run_id=25),
                    'result',(SELECT result FROM task_run WHERE id=25),
                    'revision',(SELECT payload FROM revision WHERE instance='local' AND db_name='alpha' AND version='001' AND deleted_at IS NULL),
                    'delivery',(SELECT json_agg(event_type) FROM plan_webhook_delivery WHERE plan_id=25),
                    'audit',(SELECT count(*) FROM audit_log))"""))
                again['amount']=execute('SELECT amount FROM ledger WHERE id=1')
                assert again['amount']=='38' and again['revision']['taskRun'].endswith('/25/taskRuns/25'),again
                assert [e['releaseFileExecute']['version'] for e in again['logs']
                        if e['type']=='RELEASE_FILE_EXECUTE']==['001'],again
            assert state['rows']==expected and not state['delivery'],state
            assert len(state['history'])==len(state['runs'])==phase,state
            assert all(status=='FAILED' and result['detail']=='Task run abandoned: owning replica stopped responding'
                       for _,status,result in state['runs']),state
            states.append(state)
    assert states[0]==states[1],states
    return dict(name={1:'crash before commit',2:'crash after commit',3:'crash after autocommit debit',4:'crash after schema sync'}[phase],**states[0])


def dml_summary(cases):
    recovery=[c for c in cases if 'mutual_tls' in c]
    assert len(cases)==27 and [c['mutual_tls'] for c in recovery]==[False,False,True,True]
    return dict(source=PIN,scope='dml-only',cases=len(cases),web_calls=0,status='passed',
                services_cleaned=True,mutual_tls=[c['name'] for c in recovery if c['mutual_tls']])


def switch_worker_tls(urls,targets,*,username='clientcert'):
    # Switch the stored identity while both servers are stopped. A new
    # connection as clientcert is rejected unless it presents the matching
    # client certificate from the target's own disposable CA.
    import base64
    from verify_login import sql
    from verify_logout import SECRET
    key=SECRET.encode()
    for url,target in zip(urls,targets,strict=True):
        def store(name):
            raw=(target/'trusted'/name).read_bytes()
            return base64.b64encode(bytes(b^key[i%len(key)] for i,b in enumerate(raw))).decode()
        patch=dict(username=username,useSsl=True,verifyTlsCertificate=True,
                   obfuscatedSslCa=store('ca.pem'),obfuscatedSslKey=store('client.key'),
                   obfuscatedSslCert=store('client.crt'))
        assert sql(url,f"""UPDATE instance SET metadata=jsonb_set(metadata,'{{dataSources,0}}',
                (metadata#>'{{dataSources,0}}')||$t${json.dumps(patch)}$t$::jsonb)
                WHERE workspace='ws-a' AND resource_id='local' RETURNING 1""")=='1'


def transactions(root,prefix,go,rust,ports,targets,engine='MYSQL'):
    assert engine in ('MYSQL','MARIADB')
    client = 'mariadb' if engine=='MARIADB' else 'mysql'
    from contextlib import ExitStack
    from verify_org_read import seed
    from verify_login import sql,call
    from verify_task_pg import admin_metadata,add,task_sql,wait_for
    from verify_task_run_cancel import METHOD
    records=[]
    with ExitStack() as stack:
        managed=[]
        for number in ports:
            command=[prefix/'bin'/client,'--no-defaults','--protocol=TCP','-h127.0.0.1','-P'+number,
                     '-upreview','--batch','--unbuffered','-N','alpha']
            env=dict(PATH=os.environ['PATH'],LD_LIBRARY_PATH=str(prefix/'lib64'),MYSQL_PWD='synthetic-pg-fixture')
            def execute(statement,cmd=command,environ=env):
                return subprocess.check_output(cmd+['-e',statement],env=environ,text=True,timeout=10).strip()
            execute('CREATE TABLE accounts(id INT PRIMARY KEY,balance BIGINT NOT NULL) ENGINE=InnoDB')
            execute('CREATE TABLE transfers(id INT PRIMARY KEY,amount BIGINT NOT NULL) ENGINE=InnoDB')
            managed.append((number,execute,command,env))
        meta=root/'dml'
        meta.mkdir()
        def restart(urls):
            for phase in (1,2,3,4):
                if phase==3:
                    switch_worker_tls(urls,targets)
                record=crash_transfer(meta,urls,managed,[go,rust],phase)
                assert '-----BEGIN' not in json.dumps(record)
                records.append(dict(mutual_tls=phase>=3,**record))
        urls,g,r=stack.enter_context(servers(meta,go,rust,prefix='mysql-dml',after_stop=restart))
        seed(urls)
        for url,(number,*_) in zip(urls,managed):
            config=json.loads(admin_metadata(number))
            config['engine']=engine
            sql(url,f"""DELETE FROM audit_log;
                INSERT INTO instance(workspace,resource_id,environment,metadata)
                    VALUES ('ws-a','local','prod',$m${json.dumps(config)}$m$);
                INSERT INTO db(instance,project,name) VALUES ('local','alpha','alpha')""")
        def compare(i,status,expected):
            states=[]
            for url,(_,execute,*_) in zip(urls,managed):
                wait_for(url,f"SELECT status FROM task_run WHERE id={i}",status)
                if status!='CANCELED':
                    wait_for(url,f"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={i}",'1')
                wait_for(url,"SELECT count(*) FROM changelog WHERE status='PENDING'",'0')
                data=json.loads(sql(url,f"""SELECT json_build_object(
                    'run',(SELECT json_build_array(status,result,started_at IS NOT NULL) FROM task_run WHERE id={i}),
                    'history',(SELECT json_agg(json_build_array(status,payload,sync_history IS NULL) ORDER BY created_at) FROM changelog),
                    'logs',(SELECT json_agg(payload-'replicaId' ORDER BY created_at,ctid) FROM task_run_log WHERE task_run_id={i}),
                    'schema',(SELECT json_build_array(metadata,raw_dump) FROM db_schema WHERE db_name='alpha'),
                    'audit',(SELECT count(*) FROM audit_log),
                    'delivery',(SELECT json_agg(json_build_array(plan_id,event_type) ORDER BY plan_id) FROM plan_webhook_delivery))"""))
                data['rows']=execute("SELECT id,balance FROM accounts ORDER BY id")
                data['transfers']=execute("SELECT id,amount FROM transfers ORDER BY id")
                assert data['transfers']==('3\t7' if i==8 else '1\t5' if i==7 or 9<=i<=20 else ''),data
                assert data['rows']==expected,data
                states.append(data)
            assert states[0]==states[1],(i,states)
            records.append(dict(name='transaction '+str(i),**states[0]))
        # A PostgreSQL-only project setting must not block InnoDB tasks.
        for url in urls:
            sql(url, """UPDATE project SET setting=setting || '{"postgresDatabaseTenantMode":true}'::jsonb WHERE resource_id='alpha'""")
        for i,stmt,status,expected in [
                (1,'INSERT INTO accounts (id, balance) VALUES (1, 42);','DONE','1\t42'),
                (2,'UPDATE accounts SET balance=25 WHERE id BETWEEN 1 AND 2; INSERT INTO accounts (id, balance) VALUES (2, 7);','DONE','1\t25\n2\t7'),
                (3,'DELETE FROM accounts WHERE id >= 2 AND id <= 3; INSERT INTO transfers (id, amount) VALUES (1, 5); INSERT INTO accounts (id, balance) VALUES (1, 8);','FAILED','1\t25\n2\t7'),
                (4,'DELETE FROM accounts WHERE id=2; DELETE FROM accounts WHERE id=9;','DONE','1\t25'),
                (81,'INSERT INTO accounts (id, balance) VALUES (1, 26),(3, 7) ON DUPLICATE KEY UPDATE balance=VALUES(balance);','DONE','1\t26\n3\t7'),
                (82,'INSERT INTO accounts (id, balance) VALUES (1, 41) ON DUPLICATE KEY UPDATE balance=VALUES(balance); INSERT INTO accounts (id, balance) VALUES (3, 5);','FAILED','1\t26\n3\t7'),
                (83,'INSERT INTO accounts (id, balance) VALUES (1, 25) ON DUPLICATE KEY UPDATE balance=VALUES(balance); DELETE FROM accounts WHERE id=3;','DONE','1\t25')]:
            for url in urls:
                add(url,i,stmt)
            compare(i,status,expected)
        with ExitStack() as locks:
            for url,(_,_,command,env) in zip(urls,managed):
                lock=locks.enter_context(subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,env=env))
                lock.stdin.write('BEGIN; SELECT id FROM accounts WHERE id=1 FOR UPDATE;\n')
                lock.stdin.flush()
                assert select.select([lock.stdout],[],[],10)[0], 'row lock timeout'
                assert lock.stdout.readline().strip()=='1'
            for number,prefix_sql,expected in [(5,'','1\t25'),(8,'-- txn-mode=off\n','1\t25\n3\t7')]:
                prefix_sql+='INSERT INTO transfers (id, amount) VALUES (3, 7); '
                for url in urls:
                    blocked=('INSERT INTO accounts (id, balance) VALUES (1, 1) ON DUPLICATE KEY UPDATE balance=VALUES(balance);'
                             if number==5 else 'UPDATE accounts SET balance=1 WHERE id=1;')
                    add(url,number,prefix_sql+'INSERT INTO accounts (id, balance) VALUES (3, 7); '+blocked)
                parent=f'projects/alpha/plans/{number}/rollout/stages/prod/tasks/-'
                for url,port,(_,execute,*_) in zip(urls,[g,r],managed):
                    deadline=time.monotonic()+15
                    while execute("SELECT count(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT'")!='1':
                        assert time.monotonic()<deadline, 'missing InnoDB row lock wait'
                        time.sleep(.1)
                    wait_for(url,f"SELECT count(*) FROM task_run_log WHERE task_run_id={number} AND payload->>'type'='COMMAND_EXECUTE'",'3')
                    reply=call(port,dict(parent=parent,taskRuns=[parent[:-1]+f'{number}/taskRuns/{number}']),'',METHOD,{'Authorization':'Bearer '+jwt(OWNER)})
                    assert reply['status']==200,reply
                    wait_for(url,f"SELECT status FROM task_run WHERE id={number}",'CANCELED')
                    deadline=time.monotonic()+5
                    while execute("SELECT count(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT'")!='0':
                        assert time.monotonic()<deadline, 'canceled transaction still waiting on row lock'
                        time.sleep(.1)
                    execute("SET innodb_lock_wait_timeout=2; SELECT id FROM transfers WHERE id=3 FOR UPDATE")
                    # The canceled transaction already inserted id 3. Check its lock is gone too.
                    execute("SET innodb_lock_wait_timeout=2; SELECT id FROM accounts WHERE id=3 FOR UPDATE")
                compare(number,'CANCELED',expected)
                if number==8:
                    assert not any('transactionControl' in row for row in records[-1]['logs'])
            for _,execute,*_ in managed:
                execute('DELETE FROM accounts WHERE id=3; DELETE FROM transfers WHERE id=3')
            for url in urls:
                sql(url,"""UPDATE project SET setting='{"executionRetryPolicy":{"maximumRetries":2}}' WHERE resource_id='alpha'""")
                add(url,6,'INSERT INTO accounts (id, balance) VALUES (3, 7); UPDATE accounts SET balance=balance - 3 WHERE id=1;')
            compare(6,'FAILED','1\t25')
            logs=records[-1]['logs']
            assert sum(row.get('transactionControl',{}).get('type')=='BEGIN' for row in logs)==1,logs
            assert any('1205' in row.get('commandResponse',{}).get('error','') for row in logs),logs
        for url in urls:
            add(url,7,'\ufeff-- txn-mode=on\r\n-- txn-isolation=READ COMMITTED\r\n  INSERT INTO accounts (id, balance) VALUES (2, 0); UPDATE accounts SET balance=balance - 5 WHERE id=1; UPDATE accounts SET balance=balance + 5 WHERE id=2; INSERT INTO transfers (id, amount) VALUES (1, 5);')
        compare(7,'DONE','1\t20\n2\t5')
        for number,statement,status,expected in [
                (9,'UPDATE accounts SET balance=balance + 2 WHERE id=1; INSERT INTO transfers (id, amount) VALUES (1, 8); DELETE FROM accounts WHERE id=1;','FAILED','1\t22\n2\t5'),
                (10,'UPDATE accounts SET balance=balance - 2 WHERE id=1; DELETE FROM transfers WHERE id=8;','DONE','1\t20\n2\t5')]:
            for url in urls:
                add(url,number,'-- txn-mode=OFF\r\n'+statement)
            compare(number,status,expected)
            assert [row['type'] for row in records[-1]['logs']]==['COMMAND_EXECUTE','COMMAND_RESPONSE']*2,records[-1]
        for url,(_,execute,*_) in zip(urls,managed):
            execute('CREATE DATABASE bbdataarchive')
            sql(url,"INSERT INTO db(instance,project,name) VALUES ('local','alpha','bbdataarchive')")
        create='CREATE TABLE ledger (id INT PRIMARY KEY, amount BIGINT NOT NULL) ENGINE=InnoDB;'
        alter='ALTER TABLE ledger ADD COLUMN fee INT NOT NULL DEFAULT 0;'
        index='ALTER TABLE ledger ADD INDEX by_fee (fee);'
        for number,statement,status in [
                (11,create,'DONE'),
                (12,'INSERT INTO ledger (id, amount) VALUES (1, 42);','DONE'),
                (13,alter,'DONE'),
                (14,'-- txn-mode=off\n'+index,'DONE'),
                (15,'-- txn-mode=on\n'+create,'FAILED'),
                (16,'-- txn-mode=on\n'+alter,'FAILED'),
                (17,index,'FAILED')]:
            ddl=number!=12
            for url in urls:
                if ddl:
                    sql(url,task_sql(number,statement)+f"""
                        UPDATE task SET payload=payload||'{{"enablePriorBackup":true}}' WHERE id={number};
                        INSERT INTO task_run(project,id,task_id,attempt,status)
                        VALUES ('alpha',{number},{number},0,'AVAILABLE')""")
                else:
                    add(url,number,statement)
            compare(number,status,'1\t20\n2\t5')
            current=records[-1]
            if ddl:
                kinds=[e['type'] for e in current['logs'] if e['type'].startswith('PRIOR_BACKUP')]
                assert kinds==['PRIOR_BACKUP_START','PRIOR_BACKUP_END'],current
                assert not current['run'][1].get('hasPriorBackup'),current
            assert current['history'][-1][2]==(not ddl),current
            assert [v['type'] for v in current['logs'] if v['type'].startswith('DATABASE_SYNC')]==(
                ['DATABASE_SYNC_START','DATABASE_SYNC_END'] if ddl else []),current
            projections=[]
            for url,(_,execute,*_) in zip(urls,managed):
                snapshot=json.loads(sql(url,'''SELECT json_build_array(h.metadata,h.raw_dump)
                    FROM changelog c JOIN sync_history h ON h.resource_id=c.sync_history
                    WHERE c.db_name='alpha' ORDER BY c.created_at DESC LIMIT 1'''))
                assert snapshot==current['schema'],snapshot
                actual=execute('SHOW CREATE TABLE ledger')
                assert ('`fee`' in actual)==(number>=13) and ('`by_fee`' in actual)==(number>=14),actual
                rows=execute('SELECT * FROM ledger')
                assert rows==('' if number==11 else '1\t42' if number==12 else '1\t42\t0'),rows
                projections.append(dict(ddl=actual,rows=rows))
            assert projections[0]==projections[1],projections
            current['ledger']=projections[0]
        # The second release file fails after a non-idempotent debit. Retrying
        # must skip that version and an all-applied release must be a no-op.
        import hashlib
        from verify_task_versioned import RELEASE,log_view
        for url in urls:
            files=[]
            for version,statement in [
                    ('000a','CREATE TABLE credits (id INT PRIMARY KEY, amount BIGINT NOT NULL, tax INT NOT NULL DEFAULT 0, points BIGINT NOT NULL DEFAULT 0) ENGINE=InnoDB;'),
                    ('000b','ALTER TABLE credits ADD COLUMN fee INT NOT NULL DEFAULT 0;'),
                    ('000c','INSERT INTO credits (id, amount) VALUES (1, 4); UPDATE credits SET fee=1, tax=3 WHERE id=1; INSERT INTO credits (fee, id, amount, points) VALUES (-5,2,12,55), (8,3,22,77);'),
                    ('000d','INSERT INTO credits (tax, id, amount, fee) VALUES (DEFAULT,4,24,DEFAULT),(5,5,17,8); UPDATE credits SET fee=DEFAULT, points=12 WHERE id=5; INSERT INTO credits (id, amount, tax) VALUES (5, 99, 6) ON DUPLICATE KEY UPDATE tax=VALUES(tax);'),
                    ('001','UPDATE ledger SET amount=amount - 2 WHERE id=1;'),
                    ('002','INSERT INTO ledger (id, amount, fee) VALUES (3, 8, -2), (2, 2, 5);'),
                    ('003','ALTER TABLE ledger ADD INDEX by_amount (amount);')]:
                digest=hashlib.sha256(statement.encode()).hexdigest()
                files.append(dict(version=version,path=f'v{version}.sql',sheetSha256=digest))
                sql(url,f"""INSERT INTO sheet_blob(sha256,content) VALUES (decode('{digest}','hex'),$s${statement}$s$);
                    INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{digest}','hex'))""")
            release=json.dumps(dict(type='VERSIONED',files=files))
            sql(url,f"""INSERT INTO release(project,train,iteration,release_id,creator,payload)
                    VALUES ('alpha','train',1,'train','a@example.com','{release}');
                INSERT INTO plan(project,id,creator,name,description)
                    SELECT 'alpha',n,'a@example.com','Release','' FROM generate_series(18,20) n;
                INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
                    SELECT 'alpha',n,n,'local','prod','alpha','DATABASE_MIGRATE','{{"release":"{RELEASE}","enablePriorBackup":true}}'
                    FROM generate_series(18,20) n""")
        for number,status,versions in [(18,'FAILED',['000a','000b','000c','000d','001','002']),(19,'DONE',['002','003']),(20,'DONE',[])]:
            for url,(_,execute,*_) in zip(urls,managed):
                if number==18:
                    execute('INSERT INTO ledger (id,amount) VALUES (2,99)')
                elif number==19:
                    execute('DELETE FROM ledger WHERE id=2')
                    removed=sql(url,"""DELETE FROM sheet_blob_ref WHERE project='alpha'
                        AND sha256 IN (SELECT decode(payload->>'sheetSha256','hex') FROM revision
                        WHERE instance='local' AND db_name='alpha' AND deleted_at IS NULL)
                        RETURNING 1""")
                    assert removed.splitlines()==['1']*5,removed
                sql(url,f"INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',{number},{number},0,'AVAILABLE')")
            compare(number,status,'1\t20\n2\t5')
            current=records[-1]
            assert not any(e['type'].startswith('PRIOR_BACKUP') for e in current['logs']),current
            assert [e['releaseFileExecute']['version'] for e in current['logs'] if e['type']=='RELEASE_FILE_EXECUTE']==versions,current
            assert not current['history'][-1][2],current
            results=[]
            for url,port,(_,execute,*_) in zip(urls,[g,r],managed):
                data=json.loads(sql(url,"""SELECT json_build_object(
                    'versions',(SELECT json_agg(json_build_array(version,payload) ORDER BY version) FROM revision
                        WHERE instance='local' AND db_name='alpha' AND deleted_at IS NULL),
                    'release',(SELECT metadata->>'release' FROM db WHERE instance='local' AND name='alpha'))"""))
                data['log']=log_view(url,port,number,number)
                data['rows']=execute('SELECT id,amount FROM ledger ORDER BY id')
                data['ddl']=execute('SHOW CREATE TABLE ledger')
                assert data['rows']==('1\t40\n2\t99' if number==18 else '1\t40\n2\t2\n3\t8'),data
                assert ('by_amount' in data['ddl'])==(number!=18),data
                assert data['release']==(None if number==18 else RELEASE),data
                assert len(data['versions'])==(5 if number==18 else 7),data
                data['fees']=execute('SELECT id,fee FROM ledger ORDER BY id')
                assert data['fees']==('1\t0\n2\t0' if number==18 else '1\t0\n2\t5\n3\t-2'),data
                data['credits']=execute('SELECT * FROM credits ORDER BY id')
                assert data['credits']=='1\t4\t3\t0\t1\n2\t12\t0\t55\t-5\n3\t22\t0\t77\t8\n4\t24\t0\t0\t0\n5\t17\t6\t12\t0',data
                assert not execute('SHOW TABLES FROM bbdataarchive')
                results.append(data)
            assert results[0]==results[1],results
            current['versioned']=results[0]
    return records


def main():
    parser = argparse.ArgumentParser()
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key,required=True,type=Path)
    parser.add_argument('--cancel-backup-only',action='store_true')
    parser.add_argument('--backup-only',action='store_true')
    parser.add_argument('--upsert-backup-only',action='store_true')
    parser.add_argument('--editor-only',action='store_true')
    parser.add_argument('--sync-denial-only',action='store_true')
    parser.add_argument('--dml-only',action='store_true')
    parser.add_argument('--create-only',action='store_true')
    parser.add_argument('--prefix',type=Path,default=Path('/usr'))
    parser.add_argument("--tls-only",action="store_true")
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-mysql-preview-') as tmp:
        root=Path(tmp)
        if args.upsert_backup_only:
            cases=workers(root,args.prefix.resolve(),args.go_binary.resolve(),args.binary.resolve(),create=False,dml=False,upsert_only=True)
            assert len(cases)==6
            print(dict(source=PIN,scope='upsert-backup-only',cases=len(cases),web_calls=0,status='passed',services_cleaned=True))
            return
        if args.backup_only or args.cancel_backup_only:
            cases=workers(root,args.prefix.resolve(),args.go_binary.resolve(),args.binary.resolve(),create=False,dml=False,cancel_only=args.cancel_backup_only)
            print(dict(source=PIN,scope='cancel-backup-only' if args.cancel_backup_only else 'backup-only',cases=len(cases),web_calls=0,status='passed',services_cleaned=True))
            return
        if args.sync_denial_only:
            cases=workers(root,args.prefix.resolve(),args.go_binary.resolve(),args.binary.resolve(),denial_only=True)
            assert len(cases)==3
            print(dict(source=PIN,scope='sync-denial-only',cases=3,web_calls=0,status='passed',services_cleaned=True))
            return
        if args.dml_only:
            cases=workers(root,args.prefix.resolve(),args.go_binary.resolve(),args.binary.resolve(),create=False,backup=False)
            assert len(cases)==30  # 27 DML cases and three sync denials.
            print(dict(dml_summary(cases[:-3]),cases=len(cases),sync_denial=3))
            return
        if args.create_only:
            cases=workers(root,args.prefix.resolve(),args.go_binary.resolve(),args.binary.resolve(),dml=False,backup=False)
            print(dict(source=PIN,scope='create-only',cases=len(cases),web_calls=0,status='passed',services_cleaned=True))
            return
        restore_password=secrets.token_hex(24)
        with target(root,args.prefix.resolve(),restore_password=restore_password,tls=True) as number, servers(
                root,args.go_binary.resolve(),args.binary.resolve(),prefix='mysql-preview') as (urls,go,rust):
            records=verify(urls,[go,rust],number,'MYSQL')
            desc=auth_descriptor(source,'go',root)
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/pg-preview.mjs',
                f'http://127.0.0.1:{go}',f'http://127.0.0.1:{rust}',desc,'MYSQL'],input=jwt(OWNER),text=True))
            records.extend(check_tls(root,urls,[go,rust],number,'MYSQL',desc,web))
            if args.tls_only:
                print(dict(scope='tls-only',source=PIN,cases=len(records),web_calls=len(web),status='passed'))
                return
            records.extend(sync_catalog(urls,[go,rust],number,args.prefix.resolve(),restore_password))
            records.extend(editor(urls,[go,rust]))
            web.extend(json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/sql-query.mjs',
                f'http://127.0.0.1:{go}',f'http://127.0.0.1:{rust}',desc,'MYSQL'],input=jwt(OWNER),text=True)))
        if not args.editor_only:
            records.extend(workers(root,args.prefix.resolve(),args.go_binary.resolve(),args.binary.resolve()))
    summary=dict(rust_guards=22,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    output=Path('benchmarks/results/mysql-preview-cases.json')
    if args.editor_only:
        summary['scope']='editor-only'
        output=output.with_name('mysql-editor-cases.json')
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(
        json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
