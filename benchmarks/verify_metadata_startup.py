#!/usr/bin/env python3
"""Start the actual servers on separate empty databases, then exercise versioned upgrades."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time
from verify_login import PIN, call
from verify_logout import app
from verify_sessions import sql, pg_tool
from verify_signup import METHOD, ORIGIN
from verify_task_pg import wait_for
from verify_pg_preview import target

VERSIONS = '3.24.2,3.25.0,3.25.1,3.25.2,3.25.3'


def source_check(source):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    src=source/'backend/migrator/migration'
    local=Path(__file__).resolve().parents[1]/'resources/migrations'
    def version(p):
        return (*map(int,p.parent.name.split('.')),int(p.name.split('##')[0]))
    files=sorted((p for p in src.glob('*/*.sql') if version(p)>(3,5,14)),key=version)
    assert len(files)==234
    paths=[Path('LATEST.sql'),*(p.relative_to(src) for p in files)]
    for path in paths:
        raw=(src/path).read_bytes()
        if path.name!='LATEST.sql' and version(path)<=(3,13,20):
            raw=b'\n'.join(line.rstrip(b' \t') for line in raw.split(b'\n')).rstrip(b'\n')+b'\n'
        assert (local/path).read_bytes()==raw,path
    versions=[(*map(int,p.parent.name.split('.')),int(p.name.split('##')[0]))
              for p in src.glob('*/*.sql')]
    assert sorted(versions)[-5:]==[(3,24,2),*( (3,25,n) for n in range(4) )]
    return src/'LATEST.sql'


def history(url):
    return sql(url,"SELECT string_agg(version,',' ORDER BY id) FROM instance_change_history")


def schema(url):
    dump=subprocess.check_output([pg_tool('pg_dump'),'--schema-only','--no-owner','--no-acl',url],text=True)
    # Newer pg_dump versions generate a random psql restriction key.
    return '\n'.join(l for l in dump.splitlines() if not l.startswith(('\\restrict ','\\unrestrict ')))


def server(root,binary,url,is_go,label):
    return app(binary,url,root,go=is_go,go_args=['--ha'],prefix='startup-'+label)


def fresh(root,binary,url,is_go,check_transport=None):
    credentials=dict(email='signup@example.com',password='first-fixture')
    with server(root,binary,url,is_go,'fresh') as port:
        if check_transport:
            check_transport(url,is_go)
        assert history(url)=='3.25.3'
        assert sql(url,'SELECT count(*) FROM workspace')=='0'
        secret=sql(url,"SELECT payload->>'authSecret' FROM server_config")
        assert len(secret)==32 and secret.isascii() and secret.isalnum()
        reply=call(port,dict(**credentials,title='Initial'),ORIGIN,METHOD)
        assert reply['status']==200,reply['status']
        workspace=reply['body']['user']['workspace']
        assert workspace.startswith('workspaces/') and len(workspace.split('/')[1])==16
        assert sql(url,"SELECT resource_id FROM workspace")==workspace.split('/')[1]
        assert sql(url,"SELECT count(*) FROM principal WHERE email='signup@example.com'")=='1'
        assert sql(url,"SELECT count(*) FROM web_refresh_token")=='1'
        iam=json.loads(sql(url,"SELECT payload FROM policy WHERE type='IAM' AND resource_type='WORKSPACE'"))
        assert any(b['role']=='roles/workspaceAdmin' and 'users/signup@example.com' in b['members']
                   for b in iam['bindings'])
    with server(root,binary,url,is_go,'restart') as port:
        assert sql(url,"SELECT payload->>'authSecret' FROM server_config")==secret
        assert history(url)=='3.25.3'
        reply=call(port,dict(**credentials,web=True),ORIGIN)
        assert reply['status']==200 and reply['body']['user']['workspace']==workspace
        audit=sql(url,"SELECT payload->>'method' FROM audit_log ORDER BY created_at").splitlines()
        assert METHOD in audit
    return dict(name='first signup and login across restart',iam=iam,audit=audit)


def previous(url,latest):
    # Reconstruct the affected 3.24.2 shapes only. Preserve unrelated tables.
    subprocess.run([pg_tool('psql'),'-X','-q','-v','ON_ERROR_STOP=1',url,'-f',latest],check=True)
    sql(url,r"""INSERT INTO instance_change_history(version) VALUES ('3.24.2');
        ALTER TABLE db_schema DROP COLUMN synced_at;
        ALTER TABLE review_run DROP CONSTRAINT review_run_pkey;
        ALTER TABLE review_run ADD COLUMN type text NOT NULL;
        ALTER TABLE review_run ADD PRIMARY KEY(project,issue_id,type);
        INSERT INTO workspace(resource_id) VALUES ('ws-a'),('ws-b');
        INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','alpha','Alpha'),('ws-b','beta','Beta');
        INSERT INTO policy(workspace,resource_type,resource,type,payload)
            SELECT resource_id,'WORKSPACE','workspaces/'||resource_id,'IAM',
            '{"bindings":[{"role":"roles/sqlEditorUser","members":["users/test@example.com"]}]}'
            FROM workspace;
        INSERT INTO policy(workspace,resource_type,resource,type,payload)
            VALUES ('ws-b','WORKSPACE','workspaces/ws-b','QUERY_DATA','{"disableExport":true}');
        INSERT INTO instance(workspace,resource_id,metadata) VALUES ('ws-a','managed','{"engine":"POSTGRES"}');
        INSERT INTO db(instance,project,name,metadata)
            VALUES ('managed','alpha','past','{"lastSyncTime":"2025-01-02T00:00:00Z"}'),
                   ('managed','alpha','future','{"lastSyncTime":"2099-01-02T00:00:00Z"}'),
                   ('managed','alpha','missing','{}');
        INSERT INTO db_schema(instance,db_name) SELECT instance,name FROM db;
        INSERT INTO issue(project,id,creator,name,type,status)
            SELECT resource_id,1,'test@example.com','Review','DATABASE_CHANGE','DONE' FROM project;
        INSERT INTO issue_comment(project,issue_id,payload) VALUES
            ('alpha',1,'{"reviewMetadata":{"runType":"AI"},"comment":" First \n\nDetails"}'),
            ('beta',1,'{"reviewMetadata":{"runType":"AI","title":"Keep"},"comment":"Unchanged"}');
        INSERT INTO review_run(project,issue_id,status,type,attempt) VALUES
            ('alpha',1,'DONE','REVIEW',3),('alpha',1,'DONE','AI',1),('beta',1,'DONE','REVIEW',7);
        CREATE FUNCTION reject_step() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'synthetic version failure'; END $$;
        CREATE TRIGGER reject_step BEFORE INSERT ON instance_change_history
        FOR EACH ROW WHEN (NEW.version='3.25.1') EXECUTE FUNCTION reject_step();""")


def failure(root,binary,url,is_go,label,needle):
    try:
        with server(root,binary,url,is_go,label):
            raise RuntimeError('unexpected startup success')
    except AssertionError as error:
        assert needle in str(error),str(error)[-600:]


def upgrade(root,binary,url,is_go,latest):
    previous(url,latest)
    failure(root,binary,url,is_go,'rollback','SQLSTATE P0001')
    assert history(url)=='3.24.2,3.25.0'
    assert sql(url,"SELECT count(*) FROM information_schema.columns WHERE table_name='db_schema' AND column_name='synced_at'")=='0'
    sql(url,"DROP TRIGGER reject_step ON instance_change_history; DROP FUNCTION reject_step()")
    with server(root,binary,url,is_go,'resume'):
        assert history(url)==VERSIONS
        state=json.loads(sql(url,"""SELECT json_build_object(
          'bindings',(SELECT json_agg(json_build_array(workspace,type,payload) ORDER BY workspace,type) FROM policy),
          'runs',(SELECT json_agg(json_build_array(project,issue_id,attempt) ORDER BY project) FROM review_run),
          'comments',(SELECT json_agg(payload ORDER BY project) FROM issue_comment),
          'stamps',(SELECT json_agg(CASE db_name WHEN 'past' THEN synced_at='2025-01-02T00:00:00Z'
            WHEN 'future' THEN synced_at BETWEEN now()-interval '1 minute' AND now()
            ELSE synced_at IS NULL END ORDER BY db_name) FROM db_schema))"""))
        assert state['runs']==[['alpha',1,3],['beta',1,7]]
        assert state['stamps']==[True]*3
        assert state['comments'][0]['reviewMetadata']['title']=='First'
        assert state['comments'][0]['comment']=='Details' and state['comments'][1]['comment']=='Unchanged'
        a,b,q=state['bindings']
        assert [r['role'] for r in a[2]['bindings']]==['roles/sqlEditorUser','roles/sqlEditorExporter']
        assert len(b[2]['bindings'])==1 and q[2]==dict(disableDownload=True)
    return dict(name='rollback version record and resume',history=history(url),state=state)


def legacy(root,binary,url,is_go):
    baseline=Path(__file__).resolve().parent/'fixtures/metadata-3.5.14.sql'
    assert hashlib.sha256(baseline.read_bytes()).hexdigest()=='61d44c8ff340effd5953055bf5659d1febf83a4f3dd7311f034de31220017448'
    subprocess.run([pg_tool('psql'),'-X','-q','-v','ON_ERROR_STOP=1',url,'-f',baseline],check=True)
    sql(url,"""INSERT INTO instance_change_history(version) VALUES ('3.5.14');
        INSERT INTO setting(name,value) VALUES
            ('bb.auth.secret','synthetic-legacy-only'),
            ('bb.workspace.id','38844808-74ac-4f33-8c0b-68a05fa35a6d')""")
    failure(root,binary,url,is_go,'legacy-no-owner','3.15.6')
    assert history(url).split(',')[-1]=='3.15.5'
    assert sql(url,"SELECT is_nullable FROM information_schema.columns WHERE table_name='task_run' AND column_name='creator'")=='NO'
    sql(url,"INSERT INTO principal(type,name,email,password_hash) VALUES ('END_USER','Initial','legacy@example.com','synthetic')")
    with server(root,binary,url,is_go,'legacy'):
        versions=history(url).split(',')
        assert len(versions)==235 and versions[0]=='3.5.14' and versions[-1]=='3.25.3'
        assert sql(url,"SELECT payload->>'authSecret' FROM server_config")=='synthetic-legacy-only'
        assert sql(url,'SELECT resource_id FROM workspace')=='38844808-74ac-4f33-8c0b-68a05fa35a6d'
        assert sql(url,"SELECT count(*) FROM setting WHERE name IN ('AUTH_SECRET','WORKSPACE_ID','bb.auth.secret','bb.workspace.id')")=='0'
    return dict(name='legacy settings and schema upgrade from 3.5.14',versions=versions)


def audit_upgrade(root,binary,url,is_go):
    baseline=Path(__file__).resolve().parent/'fixtures/metadata-3.13.20.sql'
    assert hashlib.sha256(baseline.read_bytes()).hexdigest()=='1f4aaa23555f7f8eaab0e9bc0074be46fe21349b571ce0dfb46f1a0b179d3ddc'
    subprocess.run([pg_tool('psql'),'-X','-q','-v','ON_ERROR_STOP=1',url,'-f',baseline],check=True)
    sql(url,"""INSERT INTO instance_change_history(version) VALUES ('3.13.20');
        INSERT INTO principal(id,type,name,email,password_hash)
            VALUES (91,'END_USER','Synthetic','old@example.com','synthetic');
        INSERT INTO audit_log(payload)
            SELECT jsonb_build_object('user',CASE i
                WHEN 10001 THEN 'users/+91' WHEN 10002 THEN 'users/0091'
                WHEN 10003 THEN 'users/9999' WHEN 10004 THEN 'users/deleted'
                WHEN 10005 THEN 'users/existing@example.com' WHEN 10006 THEN 'serviceAccounts/91'
                ELSE 'users/91' END,'sequence',i,'method','fixture')
            FROM generate_series(1,10006) i ORDER BY i;
        CREATE FUNCTION reject_audit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'synthetic audit batch failure'; END $$;
        CREATE TRIGGER reject_audit BEFORE UPDATE ON audit_log FOR EACH ROW
            WHEN (OLD.payload->>'sequence'='10002') EXECUTE FUNCTION reject_audit();""")
    failure(root,binary,url,is_go,'audit-batch','P0001')
    assert history(url)=='3.13.20'
    assert sql(url,"SELECT count(*) FROM audit_log WHERE payload->>'user'='users/old@example.com'")=='10000'
    assert sql(url,"SELECT payload->>'user' FROM audit_log WHERE payload->>'sequence'='10001'")=='users/+91'
    sql(url,"DROP TRIGGER reject_audit ON audit_log; DROP FUNCTION reject_audit()")
    with server(root,binary,url,is_go,'audit-resume'):
        versions=history(url).split(',')
        assert len(versions)==124 and versions[0]=='3.13.20' and versions[-1]=='3.25.3'
        counts=json.loads(sql(url,"""SELECT json_object_agg(u,n) FROM
            (SELECT payload->>'user' u,count(*) n FROM audit_log
             WHERE payload->>'method'='fixture' GROUP BY 1) x"""))
        assert counts=={'users/old@example.com':10002,'users/9999':1,'users/deleted':1,
                        'users/existing@example.com':1,'serviceAccounts/91':1},counts
        assert sql(url,"""SELECT count(DISTINCT payload->>'sequence'),count(DISTINCT workspace)
            FROM audit_log WHERE payload->>'method'='fixture'""")=='10006|1'
    return dict(name='3.13.20 audit identity upgrade with second batch rollback',counts=counts,versions=versions)


def historical(root,binary,url,is_go):
    baseline=Path(__file__).resolve().parent/'fixtures/metadata-3.21.0.sql'
    assert hashlib.sha256(baseline.read_bytes()).hexdigest()=='071ec54f44e0462208c9bf908fbd387f176a9b536fc20361d88c31e66f4a7265'
    subprocess.run([pg_tool('psql'),'-X','-q','-v','ON_ERROR_STOP=1',url,'-f',baseline],check=True)
    sql(url,"""INSERT INTO instance_change_history(version) VALUES ('3.21.0');
        INSERT INTO workspace(resource_id) VALUES ('ws-a'),('ws-b');
        INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','alpha','Alpha'),('ws-b','zulu','Zulu');
        INSERT INTO project(workspace,resource_id,name)
            SELECT 'ws-a','other-'||i,'unused' FROM generate_series(1,101) AS i;
        INSERT INTO instance(resource_id,workspace,metadata) VALUES ('shared','ws-a','{"engine":"POSTGRES","syncDatabases":["sales"]}');
        INSERT INTO db(instance,project,name) VALUES ('shared','alpha','sales');
        INSERT INTO setting(workspace,name,value) VALUES ('ws-a','WORKSPACE_PROFILE','{"directorySyncToken":"synthetic-fixture"}');
        INSERT INTO worksheet(resource_id,creator,project,instance,db_name,name,statement,visibility)
            VALUES ('report','test@example.com','alpha','shared','sales','Report','SELECT 1','PRIVATE');
        INSERT INTO worksheet_organizer(worksheet,principal,payload)
            VALUES ('report','test@example.com','{"starred":true,"folders":["reports","weekly"]}');
        INSERT INTO plan(id,project,creator,name,description,config)
            SELECT i,'alpha','test@example.com','example','description','{"specs":[{"changeDatabaseConfig":{}}]}'
            FROM generate_series(1,108) AS i;
        UPDATE plan SET deleted=true WHERE id=104;
        UPDATE plan SET created_at=now()-interval '31 days' WHERE id=105;
        UPDATE plan SET config='{"specs":[{"changeDatabaseConfig":{"release":"release"}}]}' WHERE id=106;
        UPDATE plan SET config='{"specs":[{"changeDatabaseConfig":{}},{"createDatabaseConfig":{}}]}' WHERE id=107;
        INSERT INTO issue(id,project,creator,plan_id,name,status,type)
            VALUES (156,'alpha','test@example.com',108,'linked','DONE','DATABASE_CHANGE');
        INSERT INTO plan(id,project,creator,name,description,config)
            VALUES (2,'zulu','z@example.com','other','text','{"specs":[{"createDatabaseConfig":{}}]}');
        CREATE FUNCTION reject_batch() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'synthetic draft failure'; END $$;
        CREATE TRIGGER reject_batch BEFORE INSERT ON issue FOR EACH ROW WHEN (NEW.plan_id=102)
            EXECUTE FUNCTION reject_batch();""")
    with ThreadPoolExecutor(max_workers=1) as executor:
        with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as lock:
            try:
                lock.stdin.write("BEGIN; SELECT 1 FROM pg_advisory_xact_lock(1005,hashtext('alpha/1'));\n")
                lock.stdin.flush()
                assert lock.stdout.readline().strip()=='1'
                failed=executor.submit(failure,root,binary,url,is_go,'draft-batch','P0001')
                wait_for(url,"""SELECT count(*) FROM pg_locks WHERE locktype='advisory'
                    AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                    AND classid=1005 AND NOT granted""",'1')
                sql(url,"""UPDATE plan SET config=config||'{"hasRollout":true}' WHERE project='alpha' AND id=1;
                    INSERT INTO plan(id,project,creator,name,description,config)
                        SELECT 200,project,creator,name,description,config FROM plan WHERE project='alpha' AND id=2""")
            finally:
                lock.communicate('ROLLBACK;\n',timeout=5)
        failed.result(timeout=60)
    assert history(url)=='3.21.0'
    assert sql(url,"SELECT min(id),max(id),min(plan_id),max(plan_id),count(*) FROM issue WHERE payload ? 'draft'")=='157|255|2|100|99'
    sql(url,'DROP TRIGGER reject_batch ON issue; DROP FUNCTION reject_batch()')
    with server(root,binary,url,is_go,'historical'):
        versions=history(url).split(',')
        assert versions==['3.21.0']+[f'3.{minor}.{n}' for minor,start,end in
                 [(21,1,5),(22,0,15),(23,0,6),(24,0,3),(25,0,4)] for n in range(start,end)]
        data=json.loads(sql(url,"""SELECT json_build_object(
            'drafts',(SELECT json_agg(json_build_array(project,id,plan_id,creator,name,description,status,type,
                payload,ts_vector::text,created_at=updated_at) ORDER BY project,id) FROM issue WHERE payload ? 'draft'),
            'settings',(SELECT bool_and(setting->>'allowLastPlanEditorApproval'='true') FROM project),
            'profile',(SELECT value FROM setting WHERE workspace='ws-a' AND name='WORKSPACE_PROFILE'),
            'sync',(SELECT metadata->'syncDatabases' FROM instance WHERE resource_id='shared'),
            'saved',(SELECT json_build_array(folder,payload,bindings,statement) FROM saved_query WHERE resource_id='report'),
            'stars',(SELECT json_agg(principal ORDER BY principal) FROM saved_query_star WHERE saved_query='report'))"""))
        assert [(d[0],d[1],d[2]) for d in data['drafts']]==[
            ('alpha',i+155,i) for i in range(2,104)]+[('alpha',259,200),('zulu',101,2)]
        assert all(d[6:9]==['OPEN','DATABASE_CHANGE',{'draft':True}] and d[10] for d in data['drafts'])
        assert data['settings'] and data['sync']==dict(databases=['sales'])
        assert data['profile']==dict(directorySyncTokenHash=hashlib.sha256(b'synthetic-fixture').hexdigest())
        assert data['stars']==['test@example.com'] and data['saved'][0]=='reports/weekly'
        assert data['saved'][1]['database']=='instances/shared/databases/sales'
    return dict(name='3.21.0 upgrade with interrupted second batch',state=data,versions=versions)


def contention(root,url,binaries):
    with ExitStack() as stack, ThreadPoolExecutor(max_workers=2) as executor:
        with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as lock:
            try:
                lock.stdin.write("BEGIN; SELECT 1 FROM pg_advisory_xact_lock(1002::bigint);\n")
                lock.stdin.flush()
                assert lock.stdout.readline().strip()=='1'
                stacks=[stack.enter_context(ExitStack()) for _ in binaries]
                futures=[executor.submit(owner.enter_context,server(root,bin_,url,i==0,'contended'))
                         for i,(owner,bin_) in enumerate(zip(stacks,binaries))]
                wait_for(url,"""SELECT count(*) FROM pg_locks WHERE locktype='advisory'
                    AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                    AND objid=1002 AND NOT granted""",'2')
                assert sql(url,"SELECT to_regclass('principal') IS NULL")=='t'
            finally:
                lock.communicate('ROLLBACK;\n',timeout=5)
        for future in futures:
            future.result(timeout=60)
        assert history(url)=='3.25.3'
        assert sql(url,'SELECT count(*) FROM server_config')=='1'
    return dict(name='Go and Rust cold start under shared lock',versions=history(url))


def verify(root,latest,binaries):
    pg=root/'pg'
    subprocess.run([pg_tool('initdb'),'-D',pg,'-A','trust','--no-locale','-E','UTF8'],check=True,stdout=subprocess.DEVNULL)
    subprocess.run([pg_tool('pg_ctl'),'-D',pg,'-l',root/'postgres.log','-o',f"-h '' -k {root}",'-w','start'],check=True,stdout=subprocess.DEVNULL)
    def database(name):
        subprocess.run([pg_tool('createdb'),'-h',root,name],check=True)
        return f'postgresql:///{name}?host={root}&sslmode=disable'
    cases=[]
    try:
        for label,scenario,args in [('fresh',fresh,()),('upgrade',upgrade,(latest,)),('historical',historical,()),('audit',audit_upgrade,()),('legacy',legacy,())]:
            states=[]
            dumps=[]
            for i,binary in enumerate(binaries):
                url=database(f'{label}_{i}')
                states.append(scenario(root,binary,url,i==0,*args))
                dumps.append(schema(url))
            if states[0]!=states[1] and label=='historical':
                for left,right in zip(states[0]['state']['drafts'],states[1]['state']['drafts'],strict=True):
                    assert left==right,(left,right)
            assert states[0]==states[1],states
            assert dumps[0]==dumps[1]
            cases.append(dict(**states[0],schema_sha256=hashlib.sha256(dumps[0].encode()).hexdigest()))
        cases.append(contention(root,database('race'),binaries))
        url=database('unrelated')
        sql(url,'CREATE TABLE unrelated(id int)')
        failure(root,binaries[1],url,False,'nonempty','nonempty public schema')
        assert sql(url,"SELECT to_regclass('principal') IS NULL")=='t'
        url=database('future')
        sql(url,"CREATE TABLE principal(id int); CREATE TABLE instance_change_history(id int,version text); INSERT INTO instance_change_history VALUES (1,'4.0.0')")
        failure(root,binaries[1],url,False,'unsupported','unsupported metadata schema version')
        assert history(url)=='4.0.0'
    finally:
        subprocess.run([pg_tool('pg_ctl'),'-D',pg,'-m','immediate','-w','stop'],check=True,stdout=subprocess.DEVNULL)
    return cases


def encrypted_sessions(url,is_go,mutual):
    sessions = ''' FROM pg_stat_activity a JOIN pg_stat_ssl s USING(pid)
                   WHERE a.datname=current_database() AND a.pid<>pg_backend_pid()
                   AND a.backend_type='client backend' '''
    condition = 'ssl AND client_dn IS NOT NULL' if mutual else 'ssl'
    secure = f'SELECT count(*)>0 AND bool_and({condition})' + sessions
    wait_for(url,secure,'t')
    if not is_go:
        listener = sessions + " AND query='LISTEN bytebase_signal' AND state='idle'"
        wait_for(url,'SELECT count(*)'+listener,'1')
        old = int(sql(url,'SELECT pid'+listener))
        assert sql(url,'SELECT pg_terminate_backend(pid)'+listener+f' AND pid={old}')=='t'
        wait_for(url,'SELECT count(*)'+listener+f' AND pid<>{old}','1')
        assert sql(url,secure)=='t'


def verify_tls(root,binaries):
    cases=[]
    for mutual in (False,True):
        label='mtls' if mutual else 'tls'
        directory=root/label
        directory.mkdir()
        with target(directory,tls=True,client_cert=mutual) as number:
            pg=directory/'target'
            prefix=f'postgresql://preview:synthetic-pg-fixture@127.0.0.1:{number}/'
            params=f'?sslmode=verify-full&sslrootcert={pg}/ca.pem'
            if mutual:
                failure(directory,binaries[1],prefix+'zulu'+params,False,'client-required','certificate')
                params+=f'&sslcert={pg}/client.crt&sslkey={pg}/client.key'
            else:
                failure(directory,binaries[1],prefix.replace('127.0.0.1','localhost')+'zulu'+params,
                        False,'wrong-name','NotValidForName')
                failure(directory,binaries[1],prefix+'zulu'+params.replace('ca.pem','client.crt'),
                        False,'untrusted','UnknownIssuer')
            assert sql(prefix+'zulu'+params,"SELECT to_regclass('principal') IS NULL")=='t'
            states=[]
            for i,(binary,name) in enumerate(zip(binaries,('alpha','zulu'),strict=True)):
                states.append(fresh(directory,binary,prefix+name+params,i==0,
                                    lambda url,go: encrypted_sessions(url,go,mutual)))
            assert states[0]==states[1],states
            cases.append(dict(states[0],name=label+' signup, audit and login across restart',
                              encrypted=True,rust_listener_reconnected=True))
    return cases


def rotation(root,binaries):
    # Each replica sees its own role password and mTLS credentials. Inspect
    # activity from the local fixture socket, independently of the rotated URL.
    results=[]
    for i,binary in enumerate(binaries):
        directory=root/f'rotate-{i}'
        directory.mkdir()
        with target(directory,tls=True,client_cert=True) as number:
            pg=directory/'target'
            local=f'postgresql://preview@/alpha?host={directory}&port={number}'
            initial=(f'postgresql://preview:synthetic-pg-fixture@127.0.0.1:{number}/alpha'
                     f'?sslmode=verify-full&sslrootcert={pg}/ca.pem'
                     f'&sslcert={pg}/client.crt&sslkey={pg}/client.key&application_name=before')
            file=directory/'url'
            file.write_text(initial+'\n')
            file.chmod(0o600)
            credentials=dict(email='rotate@example.com',password='fixture-login')
            sessions=""" FROM pg_stat_activity a JOIN pg_stat_ssl s USING(pid)
                      WHERE datname=current_database() AND ssl AND client_dn IS NOT NULL """
            with server(directory,binary,str(file),i==0,'rotation') as port:
                created=call(port,dict(**credentials,title='Rotation'),ORIGIN,METHOD)
                assert created['status']==200
                workspace=created['body']['user']['workspace']
                wait_for(local,'SELECT count(*)>0'+sessions+" AND application_name='before'",'t')
                file.write_text(initial.replace('synthetic-pg-fixture','invalid-fixture'))
                time.sleep(1.5)
                assert call(port,dict(**credentials,web=True),ORIGIN)['status']==200
                # Hold a login across the swap to exercise the old pool drain.
                with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',local],
                        stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as lock, ThreadPoolExecutor(max_workers=1) as executor:
                    lock.stdin.write('BEGIN; LOCK TABLE principal IN ACCESS EXCLUSIVE MODE; SELECT pg_backend_pid();\n')
                    lock.stdin.flush()
                    pid=int(lock.stdout.readline().strip())
                    try:
                        pending=executor.submit(call,port,dict(**credentials,web=True),ORIGIN)
                        wait_for(local,'SELECT count(*)>0'+sessions+f" AND {pid}=ANY(pg_blocking_pids(a.pid))",'t')
                        sql(local,"ALTER ROLE preview PASSWORD 'rotated-fixture'")
                        rotated=initial.replace('synthetic-pg-fixture','rotated-fixture').replace('=before','=after')
                        file.write_text(rotated+'\n')
                        wait_for(local,'SELECT count(*)>0'+sessions+" AND application_name='after'",'t')
                        if i:
                            wait_for(local,'SELECT count(*)'+sessions+
                                     " AND application_name='after' AND query='LISTEN bytebase_signal'",'1')
                    finally:
                        lock.communicate('ROLLBACK;\n',timeout=5)
                    assert pending.result(timeout=5)['status']==200
                reply=call(port,dict(**credentials,web=True),ORIGIN)
                assert reply['status']==200 and reply['body']['user']['workspace']==workspace
            with server(directory,binary,str(file),i==0,'rotated-restart') as port:
                reply=call(port,dict(**credentials,web=True),ORIGIN)
                assert reply['status']==200 and reply['body']['user']['workspace']==workspace
                audit=sql(local,"SELECT payload->>'method' FROM audit_log ORDER BY created_at").splitlines()
                results.append(dict(name='mutual TLS metadata credential rotation',audit=audit,
                                    tokens=int(sql(local,'SELECT count(*) FROM web_refresh_token')),
                                    versions=history(local)))
    assert results[0]==results[1],results
    return results[0]


def main():
    parser=argparse.ArgumentParser()
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key,required=True,type=Path)
    scope=parser.add_mutually_exclusive_group()
    scope.add_argument('--transport-only',action='store_true')
    scope.add_argument('--rotation-only',action='store_true')
    args=parser.parse_args()
    latest=source_check(args.source.resolve())
    with tempfile.TemporaryDirectory(prefix='bb-startup-') as tmp:
        binaries=[args.go_binary.resolve(),args.binary.resolve()]
        cases=[] if args.rotation_only else verify_tls(Path(tmp),binaries)

        cases.append(rotation(Path(tmp),binaries))
        if not (args.transport_only or args.rotation_only):
            cases.extend(verify(Path(tmp),latest,binaries))
    summary=dict(source=PIN,cases=len(cases),web_calls=0,rust_guards=0 if args.rotation_only else 3 if args.transport_only else 5,status='passed',services_cleaned=True)
    Path('benchmarks/results/metadata-startup-cases.json').write_text(json.dumps(dict(summary=summary,cases=cases),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
