"""Compare PostgreSQL task execution on independent metadata and managed databases."""
import argparse,base64,hashlib,json,time,tempfile,subprocess
from contextlib import ExitStack
from verify_org_read import OWNER,seed as seed_org
from verify_task_run_cancel import METHOD
from pathlib import Path
from verify_login import PIN,call,jwt,pg_tool,servers,sql
from verify_logout import SECRET
from verify_pg_preview import target

def admin_metadata(port):
    secret=base64.b64encode(bytes(b^SECRET.encode()[i%len(SECRET)] for i,b in enumerate(b'synthetic-pg-fixture'))).decode()
    admin=dict(id='admin',type='ADMIN',host='127.0.0.1',port=port,username='preview',obfuscatedPassword=secret)
    return json.dumps(dict(engine='POSTGRES',dataSources=[admin]))


def seed(url,port):
    meta=admin_metadata(port)
    sql(url,f"""DELETE FROM audit_log;
        INSERT INTO instance(workspace,resource_id,environment,metadata)
            VALUES ('ws-a','local','prod',$m${meta}$m$);
        INSERT INTO db(instance,project,name) VALUES ('local','alpha','alpha');
        INSERT INTO changelog(instance,db_name,status) VALUES ('local','alpha','DONE');""")

def task_sql(i,statement):
    sha=hashlib.sha256(statement.encode()).hexdigest()
    return f"""INSERT INTO plan(project,id,creator,name,description)
        VALUES ('alpha',{i},'a@example.com','migration','');
        INSERT INTO sheet_blob(sha256,content) VALUES (decode('{sha}','hex'),$s${statement}$s$);
        INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{sha}','hex'));
        INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
            VALUES ('alpha',{i},{i},'local','prod','alpha','DATABASE_MIGRATE',
                jsonb_build_object('sheetSha256','{sha}'::text));"""

def add(url,i,statement):
    sql(url,task_sql(i,statement)+f"""INSERT INTO task_run(project,id,task_id,attempt,status)
            VALUES ('alpha',{i},{i},0,'AVAILABLE')""")

def state(url,managed):
    data=json.loads(sql(url,"""SELECT json_build_object(
        'runs',(SELECT json_agg(json_build_array(id,status,result,started_at IS NOT NULL) ORDER BY id) FROM task_run),
        'history',(SELECT json_agg(json_build_array(status,payload,sync_history IS NULL) ORDER BY created_at) FROM changelog),
        'logs',(SELECT json_agg(json_build_array(task_run_id,payload-'replicaId') ORDER BY created_at) FROM task_run_log),
        'delivery',(SELECT json_agg(json_build_array(plan_id,event_type) ORDER BY plan_id) FROM plan_webhook_delivery))"""))
    data['balance']=sql(managed,'SELECT balance FROM accounts WHERE id=1')
    return data


def wait_for(url,query,expected):
    deadline=time.monotonic()+30
    while sql(url,query)!=expected:
        assert time.monotonic()<deadline,(query,sql(url,query))
        time.sleep(.15)


def verify(urls,ports,targets):
    seed_org(urls)
    for url,(number,managed) in zip(urls,targets):
        sql(managed,'CREATE TABLE accounts(id integer PRIMARY KEY,balance integer CHECK (balance>=0),note text); INSERT INTO accounts VALUES(1,42)')
        seed(url,number)
    for i,stmt in enumerate(['UPDATE public.accounts SET balance=balance - 17 WHERE (id=9 OR balance BETWEEN 41 AND 42) AND note IS NULL;',
                              'UPDATE public.accounts SET balance=balance / 5 WHERE id=1 OR balance=20; UPDATE public.accounts SET balance=-1 WHERE id=1;'],1):
        for url in urls:
            add(url,i,stmt)
        for backend,url,(_,managed) in zip(('go','rust'),urls,targets):
            try:
                wait_for(url,f"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id={i}",'1')
            except AssertionError as error:
                raise AssertionError((backend, i, state(url,managed))) from error
            assert sql(managed,'SELECT balance FROM accounts WHERE id=1')=='25',state(url,managed)
    replies=[]
    with ExitStack() as stack:
        for url,(_,managed) in zip(urls,targets):
            lock=stack.enter_context(subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',managed],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            lock.stdin.write('BEGIN;SELECT id FROM accounts WHERE id=1 FOR UPDATE;\n')
            lock.stdin.flush()
            assert lock.stdout.readline().strip()=='1'
            add(url,3,"UPDATE public.accounts SET balance=15,note='canceled; O''Brien' WHERE id=1;")
        for _,managed in targets:
            wait_for(managed,"SELECT count(*) FROM pg_stat_activity WHERE application_name='bytebase-taskrun-3' AND wait_event_type='Lock'",'1')
        parent='projects/alpha/plans/3/rollout/stages/prod/tasks/-'
        name=parent[:-1]+'3/taskRuns/3'
        for port in ports:
            replies.append(call(port,dict(parent=parent,taskRuns=[name]),'',METHOD,{'Authorization':'Bearer '+jwt(OWNER)}))
        assert replies[0]==replies[1] and replies[0]['status']==200,replies
        for url in urls:
            wait_for(url,'SELECT status FROM task_run WHERE id=3','CANCELED')
        for _,managed in targets:
            wait_for(managed,"SELECT count(*) FROM pg_stat_activity WHERE application_name='bytebase-taskrun-3'",'0')
    snapshots=[]
    for url,(_,managed) in zip(urls,targets):
        data=state(url,managed)
        assert sql(managed,"SELECT note IS NULL FROM accounts WHERE id=1")=='t'
        data['audit_count']=int(sql(url,'SELECT count(*) FROM audit_log'))
        snapshots.append(data)
    go,rust=snapshots
    assert go==rust,(go,rust)
    assert [r[1] for r in go['runs']]==['DONE','FAILED','CANCELED']
    assert go['balance']=='25' and go['audit_count']==1
    assert go['delivery']==[[1,'PIPELINE_COMPLETED'],[2,'PIPELINE_FAILED']]
    assert [v[0] for v in go['history']]==['DONE','DONE','FAILED','FAILED']
    # Rust-only guards. Never send intentionally unsupported sheets to a
    # different scheduler or normalize away a lost ownership check.
    url=urls[1]
    managed=targets[1][1]
    sql(url,"""CREATE FUNCTION revoke_owner() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          UPDATE task_run SET status='CANCELED',updated_at=now()
            WHERE project=NEW.project AND id=NEW.task_run_id;
          RETURN NEW;
        END $$;
        CREATE TRIGGER revoke_owner AFTER INSERT ON task_run_log FOR EACH ROW
          WHEN (NEW.task_run_id=37 AND NEW.payload->>'type'='COMMAND_RESPONSE')
          EXECUTE FUNCTION revoke_owner();""")
    for i in range(4,37):
        add(url,i,f'UPDATE public.accounts SET balance={i} WHERE id=1; SELECT 1;')
    add(url,38,"UPDATE public.accounts SET note='unclosed; WHERE id=1;")
    add(url,39,"UPDATE public.accounts SET note='valid; value' WHERE id=1; SELECT 1;")
    add(url,37,"UPDATE public.accounts SET balance=37,note='lost; owner' WHERE id=1;")
    wait_for(url,"SELECT count(*) FROM task_run_log WHERE task_run_id=37 AND payload#>>'{transactionControl,type}'='ROLLBACK'",'1')
    wait_for(url,"SELECT count(*) FROM changelog WHERE status='FAILED'",'3')
    assert sql(url,"SELECT count(*) FROM task_run WHERE id BETWEEN 4 AND 36 AND status='AVAILABLE' AND started_at IS NULL")=='33'
    assert sql(url,"SELECT count(*) FROM task_run WHERE id IN (38,39) AND status='AVAILABLE' AND started_at IS NULL")=='2'
    assert sql(managed,"SELECT note IS NULL FROM accounts WHERE id=1")=='t'
    assert sql(url,"SELECT status FROM task_run WHERE id=37")=='CANCELED'
    assert sql(url,"SELECT count(*) FROM plan_webhook_delivery WHERE plan_id>3")=='0'
    assert sql(managed,'SELECT balance FROM accounts WHERE id=1')=='25'
    return go


def main():
    parser=argparse.ArgumentParser()
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key,required=True,type=Path)
    args=parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=args.source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-dml-') as tmp,ExitStack() as stack:
        root=Path(tmp)
        targets=[]
        for k in ('a','b'):
            (root/k).mkdir()
            number=stack.enter_context(target(root/k))
            targets.append((number,f'postgresql://preview@/alpha?host={root}/{k}&port={number}'))
        urls,go,rust=stack.enter_context(servers(root,args.go_binary.resolve(),args.binary.resolve(),prefix='task-pg'))
        result=verify(urls,[go,rust],targets)
    summary=dict(source=PIN,cases=3,rust_guards=4,web_calls=0,status='passed',services_cleaned=True)
    Path('benchmarks/results/task-pg-cases.json').write_text(json.dumps(dict(summary=summary,state=result),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
