#!/usr/bin/env python3
"""Stop the two fixture servers on either side of target commit, then restart."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import time
import verify_refresh as refresh
from contextlib import ExitStack
import json
from pathlib import Path
import signal
import subprocess
import tempfile

from verify_login import PIN,pg_tool,servers,sql
from verify_logout import SECRET,app
from verify_org_read import seed as seed_org
from verify_pg_preview import target
from verify_task_pg import seed,add,state,wait_for


def barrier(url,phase):
    table,event,condition=(
        ('task_run_log','INSERT',"NEW.payload->>'type'='COMMAND_RESPONSE'") if phase in (1,3)
        else ('changelog','UPDATE',"NEW.status='DONE'"))
    # PostgreSQL can finish an in-flight query after the caller dies.
    # Force the blocked metadata write to abort even in that case.
    sql(url,f"""CREATE FUNCTION pause_worker() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          PERFORM pg_advisory_xact_lock(707070);
          RAISE EXCEPTION 'interrupted fixture write';
        END $$;
        CREATE TRIGGER pause_worker BEFORE {event} ON {table} FOR EACH ROW
        WHEN ({condition}) EXECUTE FUNCTION pause_worker();""")
    return table


def run_phase(root,urls,targets,binaries,phase):
    def start(stack,stage):
        return [stack.enter_context(app(binary,url,root,go=i==0,go_args=['--ha'],
                    prefix='task-pg-recovery',logsuffix=f'-{phase}-{stage}',with_process=True))[1]
                for i,(binary,url) in enumerate(zip(binaries,urls))]
    with ExitStack() as stack:
        locks=[]
        for url in urls:
            table=barrier(url,phase)
            lock=stack.enter_context(subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            lock.stdin.write('BEGIN;SELECT 1 FROM pg_advisory_xact_lock(707070);\n')
            lock.stdin.flush()
            assert lock.stdout.readline().strip()=='1'
            locks.append(lock)
        processes=start(stack,'running')
        statement=f"UPDATE public.accounts SET balance={20+phase},note='stage; {phase}' WHERE id=1;"
        if phase==3:
            # A replay would append a second suffix and record a third trigger event.
            statement="UPDATE public.accounts SET balance=23,note=note || '; 3' WHERE id=1 AND note ILIKE 'STAGE;%';"
            statement="-- txn-mode=off\n"+statement+" UPDATE public.accounts SET note='unexpected replay' WHERE id=1;"
        expected={1:'42',2:'22',3:'23'}[phase]
        for url in urls:
            add(url,phase,statement)
        for url,managed in zip(urls,targets):
            wait_for(url,"SELECT count(*) FROM pg_locks WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND locktype='advisory' AND objid=707070 AND NOT granted",'1')
            assert sql(managed,'SELECT balance FROM accounts WHERE id=1')==expected
        for process in processes:
            assert process.poll() is None
            process.kill()
            process.wait(timeout=10)
        for lock in locks:
            lock.communicate('ROLLBACK;\n',timeout=5)
    for url,managed in zip(urls,targets):
        wait_for(managed,f"SELECT count(*) FROM pg_stat_activity WHERE application_name='bytebase-taskrun-{phase}'",'0')
        sql(url,f"""DROP TRIGGER pause_worker ON {table};
            DROP FUNCTION pause_worker();
            UPDATE replica_heartbeat SET last_heartbeat=now()-interval '2 minutes';""")
        assert sql(url,f'SELECT status FROM task_run WHERE id={phase}')=='RUNNING'
        assert sql(url,"SELECT count(*) FROM changelog WHERE status='PENDING'")==str(phase)
    with ExitStack() as stack:
        start(stack,'restart')
        for url in urls:
            wait_for(url,f'SELECT status FROM task_run WHERE id={phase}','FAILED')
        go,rust=[state(url,managed) for url,managed in zip(urls,targets)]
        assert go==rust,(go,rust)
        notes=[sql(managed,"SELECT coalesce(note,'initial') FROM accounts WHERE id=1") for managed in targets]
        assert notes[0]==notes[1]==['initial','stage; 2','stage; 2; 3'][phase-1],notes
        writes=[json.loads(sql(managed,"SELECT coalesce(json_agg(note ORDER BY id),'[]') FROM writes")) for managed in targets]
        assert writes[0]==writes[1]==['stage; 2','stage; 2; 3'][:phase-1],writes
        go['note']=notes[0]
        go['writes']=writes[0]
        assert go['balance']==expected
        assert go['delivery'] is None
        assert all(r[1]=='FAILED' and r[2]['detail']=='Task run abandoned: owning replica stopped responding' for r in go['runs'])
        assert [h[0] for h in go['history']]==['DONE']+['PENDING']*phase
        return go


def enable_tls(pg,url,managed):
    # Both directories and all credentials belong to this disposable test.
    subprocess.run(['go','run',Path(__file__).parent/'fixtures/pg-tls/main.go',pg],check=True)
    (pg/'pg_hba.conf').write_text("local all all trust\nhostssl all all 127.0.0.1/32 scram-sha-256 clientcert=verify-full\n")
    with (pg/'postgresql.conf').open('a') as config:
        config.write("\nssl=on\nssl_ca_file='ca.pem'\n")
    assert sql(managed,'SELECT pg_reload_conf()')=='t'
    wait_for(managed,'SHOW ssl','on')
    fields=dict(useSsl=True,verifyTlsCertificate=True)
    secret=SECRET.encode()
    for field,name in [('Ca','ca.pem'),('Cert','client.crt'),('Key','client.key')]:
        raw=(pg/name).read_bytes()
        fields['obfuscatedSsl'+field]=base64.b64encode(bytes(b^secret[i%len(secret)] for i,b in enumerate(raw))).decode()
    sql(url,f"""UPDATE instance SET metadata=jsonb_set(metadata,'{{dataSources,0}}',
        (metadata#>'{{dataSources,0}}') || $m${json.dumps(fields)}$m$::jsonb)
        WHERE resource_id='local'""")


def concurrent_stop(root,urls,targets,binaries,first):
    shutdown=first!=4
    secure=first==8
    ids=f"({first},{first+1})"
    leases=f"""SELECT count(*) FROM task_run r JOIN replica_heartbeat h
        ON r.replica_id=h.replica_id WHERE r.id IN {ids}"""

    def start(stack,stage):
        return [stack.enter_context(app(binary,url,root,go=i==0,go_args=['--ha'],
                    prefix='task-pg-recovery',logsuffix=f'-overlap-{first}-{stage}',with_process=True))[1]
                for i,(binary,url) in enumerate(zip(binaries,urls))]
    sessions=f"""SELECT count(*) FROM pg_stat_activity
        WHERE application_name IN ('bytebase-taskrun-{first}','bytebase-taskrun-{first+1}')"""
    with ExitStack() as stack:
        locks=[]
        for managed in targets:
            if first==6:
                sql(managed,"INSERT INTO accounts VALUES(3,71,'left'),(4,72,'right')")
            elif first==4:
                sql(managed,"INSERT INTO accounts VALUES(2,55,'untouched')")
            lock=stack.enter_context(subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',managed],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            lock.stdin.write("BEGIN; SELECT id FROM accounts WHERE id IN (1,2) ORDER BY id FOR UPDATE;\n")
            lock.stdin.flush()
            assert [lock.stdout.readline().strip() for _ in range(2)]==['1','2']
            locks.append(lock)
        sequence='SELECT last_value FROM writes_id_seq'
        before=[int(sql(managed,sequence)) for managed in targets]
        processes=start(stack,'running')
        for url in urls:
            for i in (first,first+1):
                staged=f"UPDATE public.accounts SET balance=balance+1 WHERE id={i-first+3}; " if shutdown else ""
                add(url,i,staged+f"UPDATE public.accounts SET balance={i},note=note || ' interrupted' WHERE id={i-first+1} AND note NOT LIKE 'skip%';")
        for url,managed in zip(urls,targets):
            wait_for(managed,sessions+" AND wait_event_type='Lock'",'2')
            assert sql(url,f"SELECT count(*) FROM task_run WHERE status='RUNNING' AND id IN {ids}")=='2'
            wait_for(url,leases,'2')
            encrypted=sessions+" AND pid IN (SELECT pid FROM pg_stat_ssl WHERE ssl AND client_dn IS NOT NULL)"
            assert sql(managed,encrypted)==('2' if secure else '0')
        if shutdown:
            # Sequences advance even if the transaction later rolls back.
            for managed,base in zip(targets,before):
                assert int(sql(managed,sequence))==base+2
            # Pause the Rust replica just before deregistration. Both target
            # sessions must disappear while the fixture still owns both locks.
            sql(urls[1],"""CREATE FUNCTION pause_delete() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN PERFORM pg_advisory_xact_lock(707071); RETURN OLD; END $$;
                CREATE TRIGGER pause_delete BEFORE DELETE ON replica_heartbeat
                FOR EACH ROW EXECUTE FUNCTION pause_delete()""")
            gate=stack.enter_context(subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',urls[1]],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            gate.stdin.write('BEGIN; SELECT 1 FROM pg_advisory_xact_lock(707071);\n')
            gate.stdin.flush()
            assert gate.stdout.readline().strip()=='1'
        for process in processes:
            assert process.poll() is None
            process.send_signal(signal.SIGTERM if shutdown else signal.SIGKILL)
        if shutdown:
            wait_for(urls[1],"""SELECT count(*) FROM pg_locks WHERE locktype='advisory'
                AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                AND objid=707071 AND NOT granted""",'1')
            assert sql(targets[1],sessions)=='0'
            gate.communicate('ROLLBACK;\n',timeout=5)
        for process in processes:
            code=process.wait(timeout=15)
            assert code==(0 if shutdown else -signal.SIGKILL),code
        if shutdown:
            for url in urls:
                assert sql(url,leases)=='0'
            sql(urls[1],"DROP TRIGGER pause_delete ON replica_heartbeat; DROP FUNCTION pause_delete()")
        for lock in locks:
            lock.communicate('ROLLBACK;\n',timeout=5)
    for url,managed in zip(urls,targets):
        wait_for(managed,sessions,'0')
        if not shutdown:
            sql(url,"UPDATE replica_heartbeat SET last_heartbeat=now()-interval '2 minutes'")
    with ExitStack() as stack:
        start(stack,'restart')
        results=[]
        for url,managed in zip(urls,targets):
            wait_for(url,f"SELECT count(*) FROM task_run WHERE status='FAILED' AND id IN {ids}",'2')
            data=state(url,managed)
            data['logs'].sort(key=lambda entry:entry[0])
            data['history'].sort(key=lambda entry:entry[1].get('taskRun',''))
            data['rows']=json.loads(sql(managed,"SELECT json_agg(json_build_array(balance,note) ORDER BY id) FROM accounts"))
            expected=[[23,'stage; 2; 3'],[55,'untouched']]
            if shutdown:
                expected.extend([[71,'left'],[72,'right']])
            assert data['rows']==expected,data
            assert sql(managed,'SELECT count(*) FROM writes')=='2'
            assert [h[0] for h in data['history']]==['DONE']+['PENDING']*(first+1)
            assert all(r[2]['detail']=='Task run abandoned: owning replica stopped responding' for r in data['runs'])
            assert data['delivery'] is None
            data['stop']='SIGTERM' if shutdown else 'SIGKILL'
            data['mutual_tls']=secure
            results.append(data)
        assert results[0]==results[1],results
        return results[0]


def cancel_metadata(root,binaries,urls):
    token='deadline-fixture'
    digest=base64.urlsafe_b64encode(hashlib.sha256(token.encode()).digest()).decode().rstrip('=')
    answers=[]
    for i,(binary,url) in enumerate(zip(binaries,urls,strict=True)):
        sql(url,f"""TRUNCATE web_refresh_token;
            INSERT INTO web_refresh_token(token_hash,user_email,expires_at)
            VALUES ('{digest}','a@example.com',to_timestamp({refresh.EXPIRY}))""")
        headers={'Cookie':'access-token='+refresh.jwt(expiry=int(time.time())-60)+'; refresh-token='+token,
                 'Connect-Timeout-Ms':'750'}
        with app(binary,url,root,go=i==0,go_args=['--ha'],prefix='metadata-cancel') as port:
            with refresh.hold_session(url,digest) as pid,ThreadPoolExecutor(max_workers=1) as executor:
                future=executor.submit(refresh.call,port,headers)
                assert refresh.blocked(url,pid)==1
                result=future.result(timeout=5)
                assert result['status']==500
                refresh.settled_cancellation(url,pid)
            assert refresh.rows(url)==[dict(hash=digest,email='a@example.com',expires_us=refresh.EXPIRY*1000000)]
            answers.append({k:result[k] for k in ('status','content_type','encoding','body','cookies')})
    assert answers[0]==answers[1],answers
    return dict(metadata_transport='mutual TLS',deadline_status=answers[0]['status'],
                blocked_query_released=True,session_preserved=True)


def main():
    parser=argparse.ArgumentParser()
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key,required=True,type=Path)
    parser.add_argument('--metadata-tls-only',action='store_true')
    args=parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=args.source,check=True)
    binaries=[args.go_binary.resolve(),args.binary.resolve()]
    cases=[]
    with tempfile.TemporaryDirectory(prefix='bb-crash-') as tmp,ExitStack() as stack:
        root=Path(tmp)
        targets=[]
        numbers=[]
        for key in ('a','b'):
            (root/key).mkdir()
            port=stack.enter_context(target(root/key))
            numbers.append(port)
            managed=f'postgresql://preview@/alpha?host={root}/{key}&port={port}'
            sql(managed,"""CREATE TABLE accounts(id integer PRIMARY KEY,balance integer,note text);
                INSERT INTO accounts VALUES(1,42);
                CREATE TABLE writes(id serial PRIMARY KEY,note text);
                CREATE FUNCTION record_write() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN INSERT INTO writes(note) VALUES (NEW.note); RETURN NEW; END $$;
                CREATE TRIGGER record_write AFTER UPDATE ON accounts FOR EACH ROW EXECUTE FUNCTION record_write()""")
            targets.append(managed)
        def exercise(urls):
            seed_org(urls)
            for url,port in zip(urls,numbers):
                seed(url,port)
            # Copy only the synthetic bootstrap into a separate hostssl cluster.
            # The precommit crash must leave the managed rows intact for phase 1.
            directory=root/'metadata'
            directory.mkdir()
            with target(directory,tls=True,client_cert=True) as port:
                pg=directory/'target'
                secure=[]
                for url,db in zip(urls,('alpha','zulu'),strict=True):
                    dest=(f'postgresql://preview:synthetic-pg-fixture@127.0.0.1:{port}/{db}'
                          f'?sslmode=verify-full&sslrootcert={pg}/ca.pem'
                          f'&sslcert={pg}/client.crt&sslkey={pg}/client.key')
                    dump=subprocess.check_output([pg_tool('pg_dump'),'-Fp','--no-owner','--no-acl',url])
                    subprocess.run([pg_tool('psql'),'-X','-q','-v','ON_ERROR_STOP=1',dest],
                                   input=dump,check=True,stdout=subprocess.DEVNULL)
                    secure.append(dest)
                recovered=run_phase(directory,secure,targets,binaries,1)
                cases.append(dict(recovered,metadata_transport='mutual TLS'))
                cases.append(cancel_metadata(directory,binaries,secure))
            if args.metadata_tls_only:
                return
            for phase in [1,2,3]:
                cases.append(run_phase(root,urls,targets,binaries,phase))
            for first in (4,6,8):
                if first==8:
                    for key,url,managed in zip(('a','b'),urls,targets):
                        enable_tls(root/key/'target',url,managed)
                cases.append(concurrent_stop(root,urls,targets,binaries,first))
        with servers(root,*binaries,prefix='task-pg-init',after_stop=exercise):
            pass
    summary=dict(source=PIN,cases=len(cases),web_calls=0,rust_guards=0 if args.metadata_tls_only else 2,status='passed',services_cleaned=True)
    Path('benchmarks/results/task-pg-recovery-cases.json').write_text(json.dumps(dict(summary=summary,cases=cases),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
