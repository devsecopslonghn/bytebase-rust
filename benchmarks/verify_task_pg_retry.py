#!/usr/bin/env python3
"""Exercise transactional DML, rollback and PostgreSQL lock timeout retries."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile
import time

from verify_login import PIN,pg_tool,servers,sql
from verify_org_read import seed as seed_org
from verify_pg_preview import target
from verify_task_pg import seed,add,state,wait_for


def hold(stack,managed):
    lock=stack.enter_context(subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',managed],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
    lock.stdin.write('BEGIN; SELECT id FROM accounts WHERE id=1 FOR UPDATE;\n')
    lock.stdin.flush()
    assert lock.stdout.readline().strip()=='1'
    return lock


def exercise(urls,targets):
    seed_org(urls)
    for url,(number,managed) in zip(urls,targets):
        sql(managed,"""CREATE TABLE accounts(id integer PRIMARY KEY,balance integer,enabled boolean,note text);
                       CREATE TABLE "Mixed;Case"("clé" integer PRIMARY KEY,"net""amount" numeric(7,2));
                       INSERT INTO accounts VALUES(1,42),(2,7)""")
        sql(managed,"""CREATE TABLE observed(level text);
            CREATE FUNCTION observe_txn() RETURNS trigger LANGUAGE plpgsql AS $$
              BEGIN INSERT INTO observed VALUES(current_setting('transaction_isolation')); RETURN NEW; END $$;
            CREATE TRIGGER observe_txn AFTER UPDATE OF balance ON accounts FOR EACH ROW
              WHEN (NEW.id=1 AND NEW.balance>=80) EXECUTE FUNCTION observe_txn()""")
        sql(managed,"ALTER DATABASE alpha SET lock_timeout='250ms'")
        seed(url,number)
        sql(url,"""UPDATE project SET setting='{"executionRetryPolicy":{"maximumRetries":2}}' WHERE resource_id='alpha'""")
    scripts=[
        'INSERT INTO public.accounts(id, balance) VALUES (3, 12); DELETE FROM public.accounts WHERE id=2;',
        'DELETE FROM public.accounts WHERE id=3; INSERT INTO public.accounts(id,balance) VALUES (1, 30);',
        'INSERT INTO public.accounts(id,balance) VALUES (4, 15); UPDATE public.accounts SET balance=0 WHERE id=1;',
        'DELETE FROM public.accounts WHERE id=3; UPDATE public.accounts SET balance=77 WHERE id=1;',
        'UPDATE public.accounts SET balance=13 WHERE id=1;',
        'INSERT INTO public.accounts(id,balance,enabled) VALUES (2,8,true),\n(3,-5,false),(4,NULL,true);',
        'UPDATE public.accounts SET balance=6,enabled=false WHERE id=2 AND enabled=true;\nDELETE FROM public.accounts WHERE id=4 AND enabled=true;',
        'UPDATE public.accounts SET balance=NULL,enabled=true WHERE id=3; INSERT INTO public.accounts(id,balance) VALUES (5,12),(1,0);',
        'DELETE FROM public.accounts WHERE id=3 AND enabled=true;',
        '-- txn-mode = on\n-- txn-isolation = READ COMMITTED\nUPDATE public.accounts SET balance=80 WHERE id=1;\n',
        '\ufeff-- txn-mode = ON\r\n-- txn-isolation = REPEATABLE READ\r\n  UPDATE public.accounts SET balance=81 WHERE id=1;\r\n',
        '-- txn-isolation=SERIALIZABLE\nUPDATE public.accounts SET balance=82 WHERE id=1; UPDATE public.accounts SET balance=83 WHERE id=1;',
        '-- txn-isolation=SERIALIZABLE\nUPDATE public.accounts SET balance=84 WHERE id=1; INSERT INTO public.accounts(id) VALUES (2);',
        '-- txn-mode = off\n-- txn-isolation = SERIALIZABLE\nUPDATE public.accounts SET balance=84 WHERE id=1;',
        '-- txn-mode=OFF\nUPDATE public.accounts SET balance=85 WHERE id=1; INSERT INTO public.accounts(id) VALUES (2);',
        '-- txn-mode=off\nUPDATE public.accounts SET balance=86 WHERE id=1; UPDATE public.accounts SET balance=87 WHERE id=1;',
        '-- txn-mode=off\nUPDATE public.accounts SET balance=88 WHERE id=1;',
        "-- txn-mode=off\nUPDATE public.accounts SET note='Hà Nội; O''Brien' WHERE id=1;",
        "UPDATE public.accounts SET note='' WHERE note='Hà Nội; O''Brien';\nINSERT INTO public.accounts(id,note) VALUES (4,'a;b'),(5,'東京');",
        "UPDATE public.accounts SET note='rolled back' WHERE id=5; INSERT INTO public.accounts(id,note) VALUES (1,'duplicate');",
        "DELETE FROM public.accounts WHERE note='a;b'; DELETE FROM public.accounts WHERE note='東京'; UPDATE public.accounts SET note=NULL WHERE note='' \n",
        'INSERT INTO "public"."Mixed;Case"("clé","net""amount") VALUES (1,42.37),(2,-0.30);',
        'UPDATE public."Mixed;Case" SET "net""amount"=-1.25 WHERE "clé"=1; DELETE FROM public."Mixed;Case" WHERE "net""amount"=-0.30;',
        'UPDATE public."Mixed;Case" SET "net""amount"=1.00 WHERE "clé"=1; INSERT INTO public."Mixed;Case"("clé") VALUES (1);',
    ]
    amounts=[]
    notes=[]
    samples=[]
    for i,stmt in enumerate(scripts,1):
        with ExitStack() as stack:
            locks=[hold(stack,managed) for _,managed in targets] if 3<=i<=5 or i==17 else []
            for url in urls:
                if i==17:
                    sql(url,"""UPDATE project SET setting='{"executionRetryPolicy":{"maximumRetries":1}}' WHERE resource_id='alpha'""")
                if i==15:
                    sql(url,"UPDATE project SET setting=setting-'executionRetryPolicy' WHERE resource_id='alpha'")
                add(url,i,stmt)
            if i in [4,5]:
                # Each server has its own poll cadence. React independently
                # to the first rollback before the next driver attempt.
                waiting=set(range(2))
                deadline=time.monotonic()+30
                while waiting:
                    for index in list(waiting):
                        url=urls[index]
                        if sql(url,f"SELECT count(*) FROM task_run_log WHERE task_run_id={i} AND payload#>>'{{transactionControl,type}}'='ROLLBACK'")=='0':
                            continue
                        if i==4:
                            locks[index].communicate('ROLLBACK;\n',timeout=5)
                        else:
                            sql(url,"""SELECT pg_notify('bytebase_signal','{"type":"CANCEL_TASK_RUN","project":"alpha","uid":"5"}')""")
                        waiting.remove(index)
                    assert time.monotonic()<deadline
                    time.sleep(.01)
            for url in urls:
                if i==5:
                    wait_for(url,"SELECT status FROM task_run WHERE id=5",'CANCELED')
                else:
                    wait_for(url,f"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={i}",'1')
        data=[json.loads(sql(managed,"SELECT json_agg(json_build_array(id,balance) ORDER BY id) FROM accounts")) for _,managed in targets]
        expected=[[1,42],[3,12]] if i<4 else [[1,77]]
        if i==6:expected.extend([[2,8],[3,-5],[4,None]])
        if i>=7:expected.extend([[2,6],[3,-5]])
        if i>=10:expected[0][1]=[80,81,83,83,84,85,87,87][min(i,17)-10]
        if i in (19,20):expected.extend([[4,None],[5,None]])
        if i>=22:
            query='SELECT json_agg("net""amount"::text ORDER BY "clé") FROM "Mixed;Case"'
            actual=[json.loads(sql(managed,query)) for _,managed in targets]
            assert actual[0]==actual[1]==(['42.37','-0.30'] if i==22 else ['-1.25']),actual
            amounts.append(actual[0])
        if 18<=i<=21:
            observed=[json.loads(sql(managed,"SELECT json_agg(note ORDER BY id) FROM accounts")) for _,managed in targets]
            want={18:["Hà Nội; O'Brien",None,None],21:[None]*3}.get(i,['',None,None,'a;b','東京'])
            assert observed[0]==observed[1]==want,(i,observed)
            notes.append(want)
        assert data[0]==data[1]==expected,(i,data)
        if i>=6:
            flags=[json.loads(sql(managed,'SELECT json_agg(enabled ORDER BY id) FROM accounts')) for _,managed in targets]
            assert flags[0]==flags[1]==([None,True,False,True] if i==6 else [None,False,False]+([None,None] if i in (19,20) else [])),flags
        samples.append(data[0])
    levels=[json.loads(sql(managed,"SELECT json_agg(level ORDER BY level) FROM observed")) for _,managed in targets]
    assert levels[0]==levels[1]==['read committed']*5+['repeatable read','serializable','serializable'],levels
    go,rust=[state(url,managed) for url,(_,managed) in zip(urls,targets)]
    assert go==rust,(go,rust)
    expected_status=['CANCELED' if i==5 else 'FAILED' if i in (2,3,8,13,15,17,20,24) else 'DONE'
                     for i in range(1,len(scripts)+1)]
    assert [r[1] for r in go['runs']]==expected_status
    assert [h[0] for h in go['history']]==['DONE']+['FAILED' if status=='CANCELED' else status for status in expected_status]
    assert [i for i,event in go['logs'] if event['type']=='RETRY_INFO']==[3,3,4,17]
    assert len(go['delivery'])==len(scripts)-1
    return dict(state=go,rows_after_each_run=samples,isolation=levels[0],notes=notes,amounts=amounts)


def main():
    parser=argparse.ArgumentParser()
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key,required=True,type=Path)
    args=parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=args.source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-retry-') as tmp,ExitStack() as stack:
        root=Path(tmp)
        targets=[]
        for key in ('a','b'):
            (root/key).mkdir()
            port=stack.enter_context(target(root/key))
            targets.append((port,f'postgresql://preview@/alpha?host={root}/{key}&port={port}'))
        urls,_,_=stack.enter_context(servers(root,args.go_binary.resolve(),args.binary.resolve(),prefix='task-retry'))
        result=exercise(urls,targets)
    summary=dict(source=PIN,cases=len(result['rows_after_each_run']),web_calls=0,status='passed',services_cleaned=True)
    Path('benchmarks/results/task-pg-retry-cases.json').write_text(json.dumps(dict(summary=summary,**result),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
