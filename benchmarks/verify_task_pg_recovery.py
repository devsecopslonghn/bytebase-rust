#!/usr/bin/env python3
"""Kill only the two fixture servers on either side of target commit, then restart."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN,pg_tool,servers,sql
from verify_logout import app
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


def concurrent_crash(root,urls,targets,binaries):
    def start(stack,stage):
        return [stack.enter_context(app(binary,url,root,go=i==0,go_args=['--ha'],
                    prefix='task-pg-recovery',logsuffix=f'-overlap-{stage}',with_process=True))[1]
                for i,(binary,url) in enumerate(zip(binaries,urls))]
    sessions="""SELECT count(*) FROM pg_stat_activity
        WHERE application_name IN ('bytebase-taskrun-4','bytebase-taskrun-5')"""
    with ExitStack() as stack:
        locks=[]
        for managed in targets:
            sql(managed,"INSERT INTO accounts VALUES(2,55,'untouched')")
            lock=stack.enter_context(subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',managed],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            lock.stdin.write("BEGIN; SELECT id FROM accounts ORDER BY id FOR UPDATE;\n")
            lock.stdin.flush()
            assert [lock.stdout.readline().strip() for _ in range(2)]==['1','2']
            locks.append(lock)
        processes=start(stack,'running')
        for url in urls:
            for i in (4,5):
                add(url,i,f"UPDATE public.accounts SET balance={i},note=note || ' interrupted' WHERE id={i-3} AND note NOT LIKE 'skip%';")
        for url,managed in zip(urls,targets):
            wait_for(managed,sessions+" AND wait_event_type='Lock'",'2')
            assert sql(url,"SELECT count(*) FROM task_run WHERE status='RUNNING' AND id IN (4,5)")=='2'
        for process in processes:
            assert process.poll() is None
            process.kill()
            process.wait(timeout=10)
        for lock in locks:
            lock.communicate('ROLLBACK;\n',timeout=5)
    for url,managed in zip(urls,targets):
        wait_for(managed,sessions,'0')
        sql(url,"UPDATE replica_heartbeat SET last_heartbeat=now()-interval '2 minutes'")
    with ExitStack() as stack:
        start(stack,'restart')
        results=[]
        for url,managed in zip(urls,targets):
            wait_for(url,"SELECT count(*) FROM task_run WHERE status='FAILED' AND id IN (4,5)",'2')
            data=state(url,managed)
            data['logs'].sort(key=lambda entry:entry[0])
            data['history'].sort(key=lambda entry:entry[1].get('taskRun',''))
            data['rows']=json.loads(sql(managed,"SELECT json_agg(json_build_array(balance,note) ORDER BY id) FROM accounts"))
            assert data['rows']==[[23,'stage; 2; 3'],[55,'untouched']],data
            assert sql(managed,'SELECT count(*) FROM writes')=='2'
            assert [h[0] for h in data['history']]==['DONE']+['PENDING']*5
            assert all(r[2]['detail']=='Task run abandoned: owning replica stopped responding' for r in data['runs'])
            assert data['delivery'] is None
            results.append(data)
        assert results[0]==results[1],results
        return results[0]


def main():
    parser=argparse.ArgumentParser()
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key,required=True,type=Path)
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
            for phase in [1,2,3]:
                cases.append(run_phase(root,urls,targets,binaries,phase))
            cases.append(concurrent_crash(root,urls,targets,binaries))
        with servers(root,*binaries,prefix='task-pg-init',after_stop=exercise):
            pass
    summary=dict(source=PIN,cases=len(cases),web_calls=0,status='passed',services_cleaned=True)
    Path('benchmarks/results/task-pg-recovery-cases.json').write_text(json.dumps(dict(summary=summary,cases=cases),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
