#!/usr/bin/env python3
"""Original real Store.CreateWorkspace vs Rust: defaults, isolation, rollback and contention."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_sessions import database_pair, sql, Probe
from verify_http import PIN

MAIN=r'''package main
import("bufio";"context";"database/sql";"encoding/json";"fmt";"os";"sort";"sync";"time";"github.com/bytebase/bytebase/backend/common";"github.com/bytebase/bytebase/backend/store";storepb "github.com/bytebase/bytebase/backend/generated-go/store";"google.golang.org/protobuf/proto";"google.golang.org/protobuf/encoding/protojson";"google.golang.org/protobuf/reflect/protoreflect";"google.golang.org/protobuf/reflect/protoregistry";"google.golang.org/protobuf/types/known/timestamppb";_ "github.com/jackc/pgx/v5/stdlib")
type input struct{Op,Id,Admin string;Payload json.RawMessage;Additional []struct{Name int32;Message string;Payload json.RawMessage;InvalidTimestamp bool `json:"invalid_timestamp"`}}
func request(v input)*store.WorkspaceMessage{w:=&store.WorkspaceMessage{ResourceID:v.Id};if len(v.Payload)>0&&string(v.Payload)!="null"{w.Payload=&storepb.WorkspacePayload{};if err:=common.ProtojsonUnmarshaler.Unmarshal(v.Payload,w.Payload);err!=nil{panic(err)}};for _,a:=range v.Additional{var p proto.Message;if a.InvalidTimestamp{p=&timestamppb.Timestamp{Seconds:253402300800}}else if a.Message!=""{m,err:=protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(a.Message));if err!=nil{panic(err)};p=m.New().Interface();if err:=common.ProtojsonUnmarshaler.Unmarshal(a.Payload,p);err!=nil{panic(err)}};w.AdditionalSettings=append(w.AdditionalSettings,store.AdditionalSetting{Name:storepb.SettingName(a.Name),Payload:p})};return w}
func run(v input)any{ctx:=context.Background();s,err:=store.New(ctx,os.Getenv("TEST_METADATA_URL"),false);if err!=nil{panic(err)};defer s.Close();if v.Admin==""{v.Admin="a@example.com"};if v.Op!="race"{w,err:=s.CreateWorkspace(ctx,request(v),v.Admin);if err!=nil{return map[string]any{"error":err.Error()}};p,err:=protojson.Marshal(w.Payload);if err!=nil{panic(err)};return map[string]any{"workspace":map[string]any{"resource_id":w.ResourceID,"payload":json.RawMessage(p)}}}
db,err:=sql.Open("pgx",os.Getenv("TEST_METADATA_URL"));if err!=nil{panic(err)};defer db.Close();tx,err:=db.BeginTx(ctx,nil);if err!=nil{panic(err)};defer tx.Rollback();tx.ExecContext(ctx,"SELECT pg_advisory_xact_lock(771234,556677)");var pid int;tx.QueryRowContext(ctx,"SELECT pg_backend_pid()").Scan(&pid);var wg sync.WaitGroup;var mu sync.Mutex;successes:=0;failures:=[]string{};for i:=0;i<2;i++{wg.Add(1);go func(){defer wg.Done();_,err:=s.CreateWorkspace(ctx,request(v),v.Admin);mu.Lock();defer mu.Unlock();if err==nil{successes++}else{failures=append(failures,err.Error())}}()};until:=time.Now().Add(5*time.Second);observed:=false;for time.Now().Before(until){tx.ExecContext(ctx,"SELECT pg_stat_clear_snapshot()");var n int;err:=tx.QueryRowContext(ctx,"SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>$1 AND wait_event_type='Lock' AND query ~* 'insert[[:space:]]+into[[:space:]]+workspace'",pid).Scan(&n);if err!=nil{panic(err)};if n==2{observed=true;break};time.Sleep(10*time.Millisecond)};if !observed{panic("two workspace inserts did not reach observed gate")};if err:=tx.Commit();err!=nil{panic(err)};wg.Wait();sort.Strings(failures);return map[string]any{"successes":successes,"errors":failures,"blocked_creators":2,"lock_observed":true}}
func main(){scanner:=bufio.NewScanner(os.Stdin);scanner.Buffer(make([]byte,4096),1024*1024);for scanner.Scan(){var v input;if err:=json.Unmarshal(scanner.Bytes(),&v);err!=nil{panic(err)};b,err:=json.Marshal(run(v));if err!=nil{panic(err)};fmt.Println(string(b))}}
'''


def reference(source,go,root):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/store','backend/common','backend/component/masker','backend/migrator/migration/LATEST.sql','go.mod'],cwd=source,check=True)
    (root/'main.go').write_text(MAIN);(root/'go.mod').write_text(f'module workspace-create-reference\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
    subprocess.run([go,'build','-mod=mod','-p=4','-o',str(root/'reference'),'.'],cwd=root,check=True)
    return root/'reference'


def snapshot(url):
    return json.loads(sql(url,"""SELECT json_build_object(
'writes',(SELECT coalesce(json_agg(step ORDER BY seq),'[]') FROM creation_trace),
'workspaces',(SELECT coalesce(json_agg(w ORDER BY resource_id),'[]') FROM workspace w),
'settings',(SELECT coalesce(json_agg(s ORDER BY workspace,name),'[]') FROM setting s),
'policies',(SELECT coalesce(json_agg(p ORDER BY workspace,resource_type,resource,type),'[]') FROM policy p),
'projects',(SELECT coalesce(json_agg(p ORDER BY resource_id),'[]') FROM project p),
'auth',(SELECT coalesce(json_agg(s ORDER BY payload::text),'[]') FROM server_config s))"""))


def normalized(state):
    return {table:rows if table == 'writes' else [{k:v for k,v in row.items() if not ((table=='workspaces' and k=='created_at') or (table=='policies' and k=='updated_at'))} for row in rows] for table,rows in state.items()}


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--source',required=True,type=Path);parser.add_argument('--go',default='go');parser.add_argument('--binary',type=Path,default=Path('target/debug/examples/workspace_create_probe'));args=parser.parse_args();records=[]
    with tempfile.TemporaryDirectory(prefix='bytebase-workspace-create-') as folder:
        oracle=reference(args.source.resolve(),args.go,Path(folder))
        with database_pair(args.source.resolve()) as urls:
            probes=[]
            try:
                probes=[Probe(oracle,urls[0]),Probe(args.binary.resolve(),urls[1])]
                def mutate(statement):
                    for url in urls:sql(url,statement)
                mutate("""CREATE TABLE creation_trace(seq bigserial, step text);
                    CREATE FUNCTION record_insert() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN
                        INSERT INTO creation_trace(step) VALUES (TG_TABLE_NAME || '/' || (to_jsonb(NEW)->>TG_ARGV[0]));
                        RETURN NEW;
                    END $$""")
                for table, key in [('workspace','resource_id'),('setting','name'),('policy','type'),('project','resource_id')]:
                    mutate(f"CREATE TRIGGER trace_insert AFTER INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION record_insert('{key}')")
                auth = [{"payload": {"authSecret": "synthetic-workspace-fixture-only"}}]
                mutate("UPDATE server_config SET payload = '" + json.dumps(auth[0]["payload"]) + "'::jsonb")
                assert all(snapshot(u)['auth'] == auth for u in urls)
                def check(name,request,error_prefix=None,marshal_error=False):
                    before=[snapshot(u) for u in urls];values=[p.call(request) for p in probes];after=[snapshot(u) for u in urls]
                    assert all(state['auth'] == auth for state in after), (name, 'server_config changed')
                    if marshal_error:
                        assert values[0]['error'].replace('proto:'+chr(160),'proto: ') == values[1]['error'], (name,values)
                    else:assert values[0]==values[1],(name,request,values)
                    assert normalized(after[0])==normalized(after[1]),(name,'metadata',after)
                    if error_prefix:
                        assert all(v.get('error','').startswith(error_prefix) for v in values),(name,values,error_prefix)
                        assert before==after,(name,'failed transaction changed metadata')
                    else:
                        assert 'error' not in values[0],(name,values)
                        for state in after:
                            for workspace in state['workspaces']:
                                policies=[p for p in state['policies'] if p['workspace']==workspace['resource_id']]
                                assert all(p['updated_at']==workspace['created_at'] for p in policies),(name,'write escaped workspace transaction',workspace,policies)
                    records.append(dict(name=name,request=request,go=values[0],rust=values[1],go_state=after[0],rust_state=after[1],comparison='Go proto prefix nonbreaking space normalized; raw text retained' if marshal_error else 'exact values; only DB creation/update clocks excluded across schemas'))
                    return values
                ai=dict(name=5,message='bytebase.store.AISetting',payload=dict(enabled=True,provider='GEMINI',apiKey='synthetic-api-key',endpoint='https://example.com/ai',model='synthetic-model',sqlReviewEnabled=True))
                email=dict(name=9,message='bytebase.store.EmailSetting',payload=dict(type='SMTP',fromName='Synthetic',smtp=dict(host='smtp.example.com',port=2525,password='synthetic-password',encryption='STARTTLS')))
                check('nil-payload-defaults',dict(id='ws-a'))
                check('custom-payload-extra-settings',dict(id='ws-b',admin='b@example.com',payload=dict(title='Synthetic workspace',logo='fixture-logo'),additional=[ai,email]))
                assert all(sql(u,"SELECT count(*) FROM setting WHERE name='SYSTEM' AND workspace IN ('ws-a','ws-b')")=='2' for u in urls)
                a_before=[sql(u,"SELECT json_build_object('payload',payload,'settings',(SELECT json_agg(s ORDER BY name) FROM setting s WHERE workspace='ws-a'),'iam',(SELECT payload FROM policy WHERE workspace='ws-a' AND type='IAM')) FROM workspace WHERE resource_id='ws-a'") for u in urls]
                for id,payload,admin in [('ws-empty',{},'a@example.com'),('ws-defaults',dict(title='',logo=''),'a@example.com'),('ws-unicode',dict(title='é漢字'),'ÜSER@example.com'),('',None,'a@example.com')]:
                    check('payload-and-id-shape',dict(id=id,payload=payload,admin=admin))
                check('nil-additional-payload',dict(id='ws-nil-extra',additional=[dict(name=5)]))
                check('unspecified-setting-name',dict(id='ws-zero-setting',additional=[dict(name=0,message='bytebase.store.SystemSetting',payload={})]))
                check('unknown-setting-enum-and-float-message',dict(id='ws-unknown-setting',additional=[dict(name=99,message='google.type.Color',payload=dict(red=0.1,green=0.9,alpha=0.7))]))
                check('duplicate-workspace',dict(id='ws-a'),error_prefix='failed to create workspace:')
                check('duplicate-default-setting-rolls-back-extra',dict(id='fail-duplicate-setting',additional=[ai,dict(name=1,message='bytebase.store.SystemSetting',payload={})]),error_prefix='failed to create setting SYSTEM:')
                check('duplicate-additional-setting',dict(id='fail-duplicate-extra',additional=[ai,ai]),error_prefix='failed to create setting AI:')
                check('bad-additional-marshal-rolls-back-defaults',dict(id='fail-marshal',additional=[dict(name=99,message='google.protobuf.Timestamp',invalid_timestamp=True)]),error_prefix='failed to marshal setting 99:',marshal_error=True)
                mutate("INSERT INTO project(resource_id,workspace,name) VALUES ('default-global-collision','ws-a','Synthetic blocker')")
                check('global-project-collision-full-rollback',dict(id='global-collision'),error_prefix='failed to create default project:')
                a_after=[sql(u,"SELECT json_build_object('payload',payload,'settings',(SELECT json_agg(s ORDER BY name) FROM setting s WHERE workspace='ws-a'),'iam',(SELECT payload FROM policy WHERE workspace='ws-a' AND type='IAM')) FROM workspace WHERE resource_id='ws-a'") for u in urls]
                assert a_before==a_after,'other workspace changed across colliding failures'
                triggers=[('workspace','workspace',"NEW.resource_id LIKE 'fail-workspace%'"),('setting','setting',"NEW.workspace LIKE 'fail-setting%'"),('policy','policy',"NEW.workspace LIKE 'fail-policy%'"),('project','project',"NEW.resource_id LIKE 'default-fail-project%'")]
                for table,label,condition in triggers:
                    mutate(f"CREATE FUNCTION reject_create_{label}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF {condition} THEN RAISE EXCEPTION 'synthetic {label} failure';END IF;RETURN NEW;END $$;CREATE TRIGGER reject_create_{label} BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION reject_create_{label}()")
                try:
                    check('workspace-write-error',dict(id='fail-workspace'),error_prefix='failed to create workspace:')
                    check('first-setting-write-error',dict(id='fail-setting'),error_prefix='failed to create setting SYSTEM:')
                    check('first-policy-write-error',dict(id='fail-policy'),error_prefix='failed to create workspace IAM policy:')
                    check('project-write-error',dict(id='fail-project'),error_prefix='failed to create default project:')
                finally:
                    for table,label,_ in triggers:mutate(f'DROP TRIGGER reject_create_{label} ON {table};DROP FUNCTION reject_create_{label}()')
                for name in ['APP_IM','DATA_CLASSIFICATION','WORKSPACE_APPROVAL','WORKSPACE_PROFILE','MCP','ENVIRONMENT','AI']:
                    mutate(f"CREATE FUNCTION reject_specific_setting() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.workspace='fail-specific' AND NEW.name='{name}' THEN RAISE EXCEPTION 'synthetic specific setting failure';END IF;RETURN NEW;END $$;CREATE TRIGGER reject_specific_setting BEFORE INSERT ON setting FOR EACH ROW EXECUTE FUNCTION reject_specific_setting()")
                    try:check('setting-step-'+name,dict(id='fail-specific',additional=[ai]),error_prefix=f'failed to create setting {name}:')
                    finally:mutate('DROP TRIGGER reject_specific_setting ON setting;DROP FUNCTION reject_specific_setting()')
                for kind in ['REVIEW_RULE','MASKING_RULE']:
                    mutate(f"CREATE FUNCTION reject_specific_policy() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.workspace='fail-specific' AND NEW.type='{kind}' THEN RAISE EXCEPTION 'synthetic specific policy failure';END IF;RETURN NEW;END $$;CREATE TRIGGER reject_specific_policy BEFORE INSERT ON policy FOR EACH ROW EXECUTE FUNCTION reject_specific_policy()")
                    try:check('policy-step-'+kind,dict(id='fail-specific'),error_prefix=f'failed to create workspace {kind} policy:')
                    finally:mutate('DROP TRIGGER reject_specific_policy ON policy;DROP FUNCTION reject_specific_policy()')
                mutate("CREATE FUNCTION reject_commit_create() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.resource_id='fail-commit' THEN RAISE EXCEPTION 'synthetic deferred commit failure';END IF;RETURN NULL;END $$;CREATE CONSTRAINT TRIGGER reject_commit_create AFTER INSERT ON workspace DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_commit_create()")
                try:check('deferred-commit-error-full-rollback',dict(id='fail-commit'),error_prefix='failed to commit workspace creation:')
                finally:mutate('DROP TRIGGER reject_commit_create ON workspace;DROP FUNCTION reject_commit_create()')
                mutate("CREATE FUNCTION gate_workspace_create() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.resource_id='create-race' THEN PERFORM pg_advisory_xact_lock(771234,556677);END IF;RETURN NEW;END $$;CREATE TRIGGER gate_workspace_create BEFORE INSERT ON workspace FOR EACH ROW EXECUTE FUNCTION gate_workspace_create()")
                try:
                    values=check('observed-competing-creators',dict(op='race',id='create-race',additional=[ai]));assert values[0]['successes']==1 and len(values[0]['errors'])==1 and values[0]['blocked_creators']==2 and values[0]['lock_observed']
                    assert all(sql(u,"SELECT count(*) FROM setting WHERE workspace='create-race'")=='8' for u in urls)
                    assert all(sql(u,"SELECT count(*) FROM policy WHERE workspace='create-race'")=='3' for u in urls)
                    assert all(sql(u,"SELECT count(*) FROM project WHERE workspace='create-race' AND resource_id='default-create-race'")=='1' for u in urls)
                finally:mutate('DROP TRIGGER gate_workspace_create ON workspace;DROP FUNCTION gate_workspace_create()')
                check('pool-reusable-after-failures',dict(id='ws-after-errors',payload=dict(title='After failures')))
            finally:
                codes=[p.close() for p in probes];assert all(c==0 for c in codes),codes
    Path('benchmarks/results/workspace-create-cases.json').write_text('[\n'+',\n'.join(json.dumps(r,separators=(',',':')) for r in records)+'\n]\n')
    print(json.dumps(dict(source=PIN,cases=len(records),services_cleaned=True,status='passed',marshal_diagnostics='invalid Timestamp text compared modulo Go proto prefix whitespace'),indent=2))

if __name__=='__main__':main()
