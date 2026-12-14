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
from verify_login import PIN, call
from verify_logout import app
from verify_sessions import sql, pg_tool
from verify_signup import METHOD, ORIGIN
from verify_task_pg import wait_for

VERSIONS = '3.24.2,3.25.0,3.25.1,3.25.2,3.25.3'


def source_check(source):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    src=source/'backend/migrator/migration'
    local=Path(__file__).resolve().parents[1]/'resources/migrations'
    paths=[Path('LATEST.sql'),*(p.relative_to(src) for p in sorted((src/'3.25').glob('*.sql')))]
    assert len(paths)==5
    for path in paths:
        assert (local/path).read_bytes()==(src/path).read_bytes(),path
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


def fresh(root,binary,url,is_go):
    credentials=dict(email='signup@example.com',password='first-fixture')
    with server(root,binary,url,is_go,'fresh') as port:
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
        for label,scenario,args in [('fresh',fresh,()),('upgrade',upgrade,(latest,))]:
            states=[]
            dumps=[]
            for i,binary in enumerate(binaries):
                url=database(f'{label}_{i}')
                states.append(scenario(root,binary,url,i==0,*args))
                dumps.append(schema(url))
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


def main():
    parser=argparse.ArgumentParser()
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key,required=True,type=Path)
    args=parser.parse_args()
    latest=source_check(args.source.resolve())
    with tempfile.TemporaryDirectory(prefix='bb-startup-') as tmp:
        cases=verify(Path(tmp),latest,[args.go_binary.resolve(),args.binary.resolve()])
    summary=dict(source=PIN,cases=len(cases),web_calls=0,rust_guards=2,status='passed',services_cleaned=True)
    Path('benchmarks/results/metadata-startup-cases.json').write_text(json.dumps(dict(summary=summary,cases=cases),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
