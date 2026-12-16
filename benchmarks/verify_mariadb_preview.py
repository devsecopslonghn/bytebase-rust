#!/usr/bin/env python3
"""Run MariaDB database previews against a disposable, loopback-only target."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from run_go_baseline import free_port
from verify_login import PIN, jwt, servers, call, sql
from verify_logout import auth_descriptor
from verify_org_read import OWNER
from verify_pg_preview import verify
from verify_mysql_preview import sync_catalog, editor, enable_tls, check_tls, dml_summary


@contextmanager
def target(root, prefix, *, worker=False, tls=False):

    daemon = next(path for path in (prefix/'libexec/mariadbd', prefix/'sbin/mariadbd') if path.is_file())
    share = next(path for path in (prefix/'share/mariadb',prefix/'share/mysql') if (path/'english/errmsg.sys').is_file())
    env = dict(PATH=str(prefix/'bin')+os.pathsep+os.environ['PATH'], HOME=str(root), LD_LIBRARY_PATH=str(prefix/'lib64'))
    config = ['--no-defaults', f'--basedir={prefix}', f'--datadir={root}/data']
    with (root/'target.log').open('w') as log:
        subprocess.run([prefix/'bin/mariadb-install-db', *config, '--skip-test-db',
                        '--auth-root-authentication-method=socket'], env=env, cwd=root,
                       stdout=log, stderr=log, timeout=90, check=True)
        number = str(free_port())
        init = root/'init.sql'
        init.write_text("""CREATE USER 'preview'@'127.0.0.1' IDENTIFIED BY 'synthetic-pg-fixture';
CREATE DATABASE zulu;
CREATE DATABASE alpha;
CREATE DATABASE `team db`;
CREATE DATABASE oceanbase;
CREATE DATABASE __public;
GRANT SHOW DATABASES ON *.* TO 'preview'@'127.0.0.1';
GRANT SELECT ON `team db`.* TO 'preview'@'127.0.0.1';
GRANT SELECT, CREATE, REFERENCES, INSERT, UPDATE ON zulu.* TO 'preview'@'127.0.0.1';
GRANT SELECT, CREATE, ALTER, DROP, INSERT, UPDATE, REFERENCES ON alpha.* TO 'preview'@'127.0.0.1';
""")
        if worker:
            config.append("--innodb-lock-wait-timeout=8")
            with init.open("a") as out:
                print("GRANT PROCESS ON *.* TO 'preview'@'127.0.0.1';",file=out)
                print("GRANT SELECT, CREATE, INSERT, ALTER ON bbdataarchive.* TO 'preview'@'127.0.0.1';",file=out)
                print("GRANT UPDATE, DELETE, INDEX ON alpha.* TO 'preview'@'127.0.0.1';",file=out)
                for name in ('sales','teamops','durable','waiting'):
                    print(f"GRANT SELECT, CREATE ON {name}.* TO 'preview'@'127.0.0.1';", file=out)
        cmd = [daemon, *config, '--bind-address=127.0.0.1', '--port='+number, f'--init-file={init}',
               f'--tmpdir={root}', f'--socket={root}/m.sock', f'--pid-file={root}/target.pid',
               f'--lc-messages-dir={share}', '--skip-name-resolve', '--skip-log-bin',
               '--innodb-buffer-pool-size=32M', '--max-connections=16']
        if tls:
            enable_tls(root,cmd,init,worker=worker)
        process = subprocess.Popen(cmd, env=env, cwd=root, stdout=log, stderr=log)
        try:
            for _ in range(300):
                assert process.poll() is None, 'MariaDB fixture exited'
                if (root/'m.sock').exists():
                    test = subprocess.run([prefix/'bin/mariadb','--no-defaults','--protocol=TCP',
                                           '-h127.0.0.1','-P'+number,'-upreview','--batch','-e','SELECT 1'],
                                          env=dict(env, MYSQL_PWD='synthetic-pg-fixture'), cwd=root,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                    if test.returncode == 0:
                        break
                time.sleep(.1)
            else:
                raise TimeoutError('MariaDB startup')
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



def connection_changes(urls, ports, number):
    from verify_instance_sources import state
    from verify_org_read import USER
    from verify_project_create import snapshot

    records = []
    admin = dict(id='admin',type='ADMIN',host='127.0.0.1',port=number,
                 username='preview',password='synthetic-pg-fixture')
    name = 'instances/maria'
    local = 'projects/alpha/instances/local'
    def compare(label, method, request, status=200, actor=OWNER, *, changes=True):
        answers = []
        for url, port in zip(urls, ports):
            sql(url,'DELETE FROM audit_log')
            before = state(url)
            reply = call(port,request,'','/bytebase.v1.InstanceService/'+method,
                         {'Authorization':'Bearer '+jwt(actor)})
            after = state(url)
            assert reply['status']==status, (label,reply)
            assert (before!=after)==changes,label
            # A successful creation synchronizes the live catalog immediately.
            # Compare each clock to UTC before comparing persisted metadata.
            from datetime import datetime, timezone
            audit = snapshot(url)['audit']
            for row in after:
                if row[0]=='maria':
                    stamp = row[-1]['lastSyncTime']
                    assert stamp.endswith('Z') and abs((datetime.now(timezone.utc)-datetime.fromisoformat(stamp)).total_seconds()) < 120
                    row[-1]['lastSyncTime']='recent'
                    for payload in [reply['body'], *((a.get('response') or {}) for a in audit or [])]:
                        if 'lastSyncTime' in payload:
                            assert payload['lastSyncTime']==stamp
                            payload['lastSyncTime']='recent'
            answers.append((reply,audit,after))
        assert 'synthetic-pg-fixture' not in json.dumps(answers)
        assert answers[0]==answers[1],label
        reply,audit,_ = answers[0]
        assert 'obfuscatedPassword' not in json.dumps([reply,audit])
        records.append(dict(name=label,status=status,changed=changes,audits=len(audit or [])))
        return reply['body']

    create = dict(instanceId='maria',instance=dict(engine='MARIADB',title='MariaDB',dataSources=[admin]))
    compare('create denied','CreateInstance',create,403,USER,changes=False)
    compare('create saved connection','CreateInstance',create)
    compare('duplicate connection','CreateInstance',create,409,changes=False)
    source = dict(name=name,dataSource=dict(id='admin',database='alpha'),updateMask='database')
    compare('edit denied','UpdateDataSource',source,403,USER,changes=False)
    for url, port in zip(urls, ports):
        sql(url,"""CREATE FUNCTION reject_source() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'fixture rollback'; END $$;
            CREATE TRIGGER reject_write AFTER UPDATE ON instance FOR EACH ROW
            WHEN (NEW.resource_id='maria') EXECUTE FUNCTION reject_source()""")
        try:
            before = state(url)
            result = call(port,source,'','/bytebase.v1.InstanceService/UpdateDataSource',
                          {'Authorization':'Bearer '+jwt(OWNER)})
            assert result['status']==500 and 'fixture rollback' in result['body']['message'],result
            assert state(url)==before
        finally:
            sql(url,"DROP TRIGGER reject_write ON instance; DROP FUNCTION reject_source()")
    records.append(dict(name='source rollback',status=500,changed=False))
    compare('preserve credential','UpdateDataSource',source)
    listed = compare('preview saved connection','ListInstanceDatabase',dict(name=name),changes=False)
    assert listed['databases']==['alpha','team db','zulu']
    replace = dict(instance=dict(name=local,dataSources=[dict(admin,database='alpha')]),updateMask='dataSources')
    compare('replace project source','UpdateInstance',replace)
    for url in urls:
        stored = json.loads(sql(url,"SELECT metadata->'dataSources'->0 FROM instance WHERE resource_id='local'"))
        assert stored['database']=='alpha' and stored['obfuscatedPassword']
    return records


def table_sync(prefix, number, urls, ports):
    from verify_project_create import snapshot
    def execute(statement, database='alpha'):
        return subprocess.run([prefix/'bin/mariadb','--no-defaults','--protocol=TCP',
                               '-h127.0.0.1','-P'+number,'-upreview','--batch',database],
                              input=statement,text=True,stdout=subprocess.PIPE,
                              env=dict(LD_LIBRARY_PATH=str(prefix/'lib64'),MYSQL_PWD='synthetic-pg-fixture'),
                              check=True,timeout=10).stdout

    name = 'projects/alpha/instances/local/databases/alpha'
    headers = {'Authorization':'Bearer '+jwt(OWNER)}
    query = "SELECT json_build_array(metadata,raw_dump,config) FROM db_schema WHERE instance='local' AND db_name='alpha'"
    records = []
    def refresh(label):
        states = []
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            reply = call(port,dict(name=name),'','/bytebase.v1.DatabaseService/SyncDatabase',headers)
            assert reply['status']==200,(label,reply)
            states.append((reply,json.loads(sql(url,query)),snapshot(url)['audit']))
        assert states[0]==states[1],(label,states)
        reply,projection,audit = states[0]
        assert not audit
        records.append(dict(name=label,reply=reply,projection=projection))
        return projection

    execute("""CREATE TABLE sample (id INT PRIMARY KEY AUTO_INCREMENT,
        qty INT NOT NULL DEFAULT 7, note VARCHAR(40) DEFAULT 'hello',
        doubled BIGINT GENERATED ALWAYS AS (qty * 2) STORED,
        remaining BIGINT GENERATED ALWAYS AS (qty - 1) VIRTUAL,
        created TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        changed TIMESTAMP(6) NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP(6),
        logged DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
        internal_code INT DEFAULT 42 INVISIBLE,
        KEY by_note (note) IGNORED) ENGINE=InnoDB;
        CREATE TABLE unkeyed (a BIGINT, b CHAR(1), c DECIMAL(8,2) DEFAULT -4.25) ENGINE=InnoDB;""")
    metadata,dump,_ = refresh('MariaDB tables')
    assert len(metadata['schemas'][0]['tables'])==2 and ' IGNORED' in dump
    sample = next(t for t in metadata['schemas'][0]['tables'] if t['name']=='sample')
    assert [c['generation']['type'] for c in sample['columns'] if 'generation' in c]==['TYPE_STORED','TYPE_VIRTUAL']
    columns={c['name']:c for c in sample['columns']}
    assert columns['changed']['nullable'] and columns['changed']['onUpdate']=='CURRENT_TIMESTAMP(6)'
    assert columns['logged']['onUpdate']=='CURRENT_TIMESTAMP(3)'
    assert columns['internal_code']['isInvisible']
    assert 'SQL_GENERATE_INVISIBLE_PRIMARY_KEY' not in dump
    execute("""CREATE TABLE parents (tenant INT NOT NULL, code INT NOT NULL,
        PRIMARY KEY (tenant,code)) ENGINE=InnoDB;
        CREATE TABLE children (id INT PRIMARY KEY, tenant INT, code INT,
           qty INT NOT NULL CHECK (qty > 0), cap INT NOT NULL,
           CONSTRAINT within_cap CHECK (qty <= cap),
           CONSTRAINT by_parent FOREIGN KEY (tenant,code) REFERENCES parents(tenant,code)
           ON DELETE CASCADE ON UPDATE RESTRICT) ENGINE=InnoDB;""")
    metadata,dump,_ = refresh('MariaDB keys and checks')
    child = next(t for t in metadata['schemas'][0]['tables'] if t['name']=='children')
    assert child['foreignKeys'][0]['columns']==['tenant','code']
    assert len(child['checkConstraints'])==2
    assert 'ON DELETE CASCADE' in dump and 'ON UPDATE RESTRICT' not in dump

    from verify_schema_export import invoke
    for label,params,sdl,status in [
            ('database',dict(type='DATABASE'),False,200),
            ('table',dict(type='TABLE',object='children'),False,200),
            ('missing table',dict(type='TABLE',object='missing'),False,404),
            ('schema',dict(type='SCHEMA'),False,500),
            ('single SDL',dict(format='SINGLE_FILE'),True,400),
            ('multi SDL',dict(format='MULTI_FILE'),True,400)]:
        paired = [invoke(port,params,name=name,sdl=sdl) for port in ports]
        assert paired[0]==paired[1] and paired[0]['status']==status,(label,paired)
        if status==200:
            ddl = paired[0]['body']['schemaString']
            assert ddl in dump and 'within_cap' in ddl
        records.append(dict(name='MariaDB '+label,reply=paired[0]))

    execute(dump,'zulu')
    for table in ['sample','unkeyed','parents','children']:
        show = 'SHOW CREATE TABLE '+table
        assert execute(show)==execute(show,'zulu')
    for database in ('alpha','zulu'):
        assert execute('INSERT INTO sample(qty) VALUES (6); SELECT doubled,remaining FROM sample;',database).splitlines()[-1]=='12\t5'
        assert execute('SELECT created IS NOT NULL,changed IS NULL,logged IS NOT NULL,internal_code FROM sample;',database).splitlines()[-1]=='1\t1\t1\t42'
        visible=execute('SELECT * FROM sample;',database).splitlines()[0]
        assert 'logged' in visible and 'internal_code' not in visible
        updated = execute('''SET time_zone='+00:00';
            SET timestamp=1700000000.123456;
            UPDATE sample SET qty=7;
            SELECT changed,logged,doubled,remaining FROM sample;''', database)
        assert updated.splitlines()[-1]=='2023-11-14 22:13:20.123456\t2023-11-14 22:13:20.123\t14\t6',updated
    execute('ALTER TABLE children DROP FOREIGN KEY by_parent, DROP CONSTRAINT within_cap; ALTER TABLE sample DROP INDEX by_note;')
    _,dump,_ = refresh('MariaDB index removed')
    # Dropping the foreign key leaves its supporting index in MariaDB.
    assert 'by_note' not in dump and 'within_cap' not in dump and 'FOREIGN KEY' not in dump
    assert 'KEY `by_parent`' in dump,dump

    # A partially supported schema must never replace the stored projection.
    execute('CREATE TABLE guarded (qty INT) ENGINE=MyISAM')
    before = sql(urls[1],query)
    result = call(ports[1],dict(name=name),'','/bytebase.v1.DatabaseService/SyncDatabase',headers)
    assert result['body']['code']=='unimplemented',result
    assert before and sql(urls[1],query)==before
    return records


def workers(root, prefix, go, rust, *, create=True, dml=True, backup=True):
    from contextlib import ExitStack
    from verify_mysql_preview import backups, create_databases, transactions
    with ExitStack() as stack:
        ports = []
        for side in ('go-target','rust-target'):
            path = root/side
            path.mkdir()
            ports.append(stack.enter_context(target(path,prefix,worker=True,tls=dml)))
        records=[]
        if create:
            records.extend(create_databases(root,prefix,go,rust,ports,engine='MARIADB'))
        if dml:
            data=transactions(root,prefix,go,rust,ports,[root/'go-target',root/'rust-target'],engine='MARIADB')
            assert len(data)==24,len(data)
            records.extend(data)
        if backup:
            records.extend(backups(root,prefix,go,rust,ports,False,engine='MARIADB'))
        return records


def main():
    parser = argparse.ArgumentParser()
    for arg in ('--source', '--go-binary', '--binary', '--prefix'):
        parser.add_argument(arg, type=Path, required=True)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--create-only',action='store_true')
    mode.add_argument('--dml-only',action='store_true')
    mode.add_argument('--backup-only',action='store_true')
    mode.add_argument('--schema-only',action='store_true')
    parser.add_argument("--tls-only",action="store_true")
    args = parser.parse_args()
    source = args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-maria-') as tmp:
        root = Path(tmp)
        if args.create_only or args.dml_only or args.backup_only:
            cases = workers(root,args.prefix.resolve(),args.go_binary.resolve(),args.binary.resolve(),
                            create=args.create_only,dml=args.dml_only,backup=args.backup_only)
            if args.dml_only:
                print(dml_summary(cases))
            else:
                print(dict(cases=len(cases),scope='create-only' if args.create_only else 'backup-only',
                           status='passed',source=PIN,services_cleaned=True))
            return
        with target(root,args.prefix.resolve(),tls=True) as number, servers(
                root,args.go_binary.resolve(),args.binary.resolve(),prefix='mariadb-preview') as (urls,go,rust):
            records=verify(urls,[go,rust],number,'MARIADB')
            desc=auth_descriptor(source,'go',root)
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/pg-preview.mjs',
                f'http://127.0.0.1:{go}',f'http://127.0.0.1:{rust}',desc,'MARIADB'],input=jwt(OWNER),text=True))
            records.extend(check_tls(root,urls,[go,rust],number,'MARIADB',desc,web))
            if args.tls_only:
                print(dict(scope='tls-only',source=PIN,cases=len(records),web_calls=len(web),status='passed'))
                return
            records.extend(connection_changes(urls,[go,rust],number))
            records.extend(sync_catalog(urls,[go,rust],number,args.prefix.resolve(),None,empty_only=True))

            records.extend(editor(urls,[go,rust]))
            web.extend(json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/sql-query.mjs',
                f'http://127.0.0.1:{go}',f'http://127.0.0.1:{rust}',desc,'MARIADB'],input=jwt(OWNER),text=True)))

            records.extend(table_sync(args.prefix.resolve(), number, urls, [go,rust]))

        if args.schema_only:
            print(dict(cases=len(records),web_calls=len(web),rust_guards=22,scope='schema-only',status='passed',source=PIN,services_cleaned=True))
            return
        records.extend(workers(root,args.prefix.resolve(),args.go_binary.resolve(),args.binary.resolve()))
    summary = dict(rust_guards=22,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    output = Path('benchmarks/results/mariadb-preview-cases.json')
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
