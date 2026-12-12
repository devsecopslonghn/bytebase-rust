#!/usr/bin/env python3
"""Compare conditional workspace discovery with actual pinned Go Store and separate real DBs."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_sessions import database_pair,sql,Probe
from verify_http import PIN

PROGRAM=r'''package main
import("bufio";"context";"encoding/json";"fmt";"os";"github.com/bytebase/bytebase/backend/store";"google.golang.org/protobuf/encoding/protojson")
func main(){scanner:=bufio.NewScanner(os.Stdin);for scanner.Scan(){var v struct{Op string `json:"op"`;Workspace *string `json:"workspace"`;Email string `json:"email"`;Include bool `json:"include_all_users"`};if err:=json.Unmarshal(scanner.Bytes(),&v);err!=nil{panic(err)};ctx:=context.Background();s,err:=store.New(ctx,os.Getenv("TEST_METADATA_URL"),false);if err!=nil{panic(err)};find:=&store.FindWorkspaceMessage{WorkspaceID:v.Workspace,Email:v.Email,IncludeAllUser:v.Include};convert:=func(w *store.WorkspaceMessage)any{if w==nil{return nil};b,err:=protojson.Marshal(w.Payload);if err!=nil{panic(err)};return map[string]any{"resource_id":w.ResourceID,"payload":json.RawMessage(b)}};result:=map[string]any{}
if v.Op=="find"{ws,err:=s.FindWorkspace(ctx,find);if err!=nil{result["error"]=err.Error()}else{result["workspace"]=convert(ws)}}else{ws,err:=s.ListWorkspacesByEmail(ctx,find);if err!=nil{result["error"]=err.Error()}else{items:=[]any{};for _,w:=range ws{items=append(items,convert(w))};result["workspaces"]=items}};s.Close();b,err:=json.Marshal(result);if err!=nil{panic(err)};fmt.Println(string(b))};if err:=scanner.Err();err!=nil{panic(err)}}
'''

def main():
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--go',default='go');p.add_argument('--binary',type=Path,default=Path('target/debug/examples/workspace_probe'));a=p.parse_args();source=a.source.resolve();records=[]
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/store','backend/common','backend/generated-go/store','backend/migrator/migration/LATEST.sql'],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bytebase-workspace-') as folder:
        root=Path(folder);(root/'main.go').write_text(PROGRAM);(root/'go.mod').write_text(f'module workspace-reference\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n');oracle=root/'reference'
        subprocess.run([a.go,'build','-mod=mod','-p=4','-o',str(oracle),'.'],cwd=root,check=True)
        with database_pair(source) as urls:
            probes=[]
            try:
                def mutate(statement):
                    for url in urls:sql(url,statement)
                mutate("""INSERT INTO workspace(resource_id,created_at,payload,deleted) VALUES
('ws-z','2000-01-01Z','{"title":"Oldest"}',false),('ws-a','2001-01-01Z','{"title":"Second","logo":"fixture"}',false),('ws-b','2002-01-01Z','{}',false),('ws-deleted','1999-01-01Z','{}',true);
INSERT INTO user_group(id,workspace,email,name,payload) VALUES
('team-a','ws-a','team@example.com','A','{"members":[{"member":"users/a@example.com"}]}'),
('team-b','ws-b','team@example.com','B','{"members":[{"member":"users/b@example.com"}]}'),
('legacy@example.com','ws-a',NULL,'Legacy','{"members":[{"member":"users/a@example.com"}]}');""")
                probes=[Probe(oracle,urls[0]),Probe(a.binary.resolve(),urls[1])]
                def policy(ws,payload,resource=None,resource_type='WORKSPACE',typ='IAM',enforce=True):
                    encoded=json.dumps(payload).replace("'","''");resource=resource or 'workspaces/'+ws
                    mutate(f"DELETE FROM policy WHERE workspace='{ws}';INSERT INTO policy(workspace,resource_type,resource,type,payload,enforce) VALUES ('{ws}','{resource_type}','{resource}','{typ}','{encoded}',{'true' if enforce else 'false'})")
                def binding(member='users/a@example.com',expr=None,**extra):
                    value=dict(role='roles/unused',members=[member]);value.update(extra)
                    if expr is not None:value['condition']=dict(expression=expr)
                    return value
                def check(name,expected=None,error=False,**request):
                    request=dict(dict(op='list',email='a@example.com',include_all_users=False),**request);outputs=[pr.call(request) for pr in probes]
                    if error:assert all('error' in v for v in outputs),(name,request,outputs)
                    else:
                        assert outputs[0]==outputs[1],(name,request,outputs)
                        assert 'error' not in outputs[0],(name,outputs)
                        if expected is not None:
                            ids=[w['resource_id'] for w in outputs[0]['workspaces']] if request['op']=='list' else ([outputs[0]['workspace']['resource_id']] if outputs[0]['workspace'] else [])
                            assert ids==expected,(name,ids,expected)
                    records.append(dict(name=name,request=request,go=outputs[0],rust=outputs[1],comparison='error classification; raw text retained' if error else 'exact'))
                check('no-policy',[])
                for ws in ['ws-a','ws-z','ws-deleted']:policy(ws,dict(bindings=[binding()]))
                check('created-order-active-only',['ws-z','ws-a']);check('find-first',['ws-z'],op='find');check('exact-workspace',['ws-a'],workspace='ws-a');check('deleted-filter',[],workspace='ws-deleted');check('empty-workspace',[],workspace='');check('no-member',[],email='b@example.com');check('case-sensitive',[],email='A@example.com')
                for expr,allowed in [('',True),('true',True),('false',False),('request.time < timestamp("2020-01-01T00:00:00Z")',False),('request.time < timestamp("2030-01-01T00:00:00Z")',True),('resource.database == "x"',True),('resource.database == "x" && false',False),('resource.database == "x" || 1/0 == 0',True),('1/0 == 0',False),('request.time < "invalid"',False),('undeclared == "x"',False),('1',True)]:
                    policy('ws-a',dict(bindings=[binding(expr=expr)]));check('condition-'+expr,['ws-a'] if allowed else [],workspace='ws-a')
                policy('ws-a',dict(bindings=[binding(expr='false'),binding(expr='true'),binding(expr='true')]));check('multiple-valid-deduplicated',['ws-a'],workspace='ws-a')
                policy('ws-a',dict(bindings=[binding(expr='false'),binding(expr='false')]));check('all-bindings-deny',[],workspace='ws-a')
                policy('ws-a',dict(bindings=[binding(member='allUsers')]));check('all-users-off',[],workspace='ws-a');check('all-users-on',['ws-a'],workspace='ws-a',include_all_users=True)
                for ws in ['ws-a','ws-b']:policy(ws,dict(bindings=[binding(member='groups/team@example.com')]))
                assert all(sql(u,"SELECT count(*) FROM user_group WHERE email='team@example.com'")=='2' for u in urls)
                check('group-collision-a',['ws-a'],workspace='ws-a');check('group-collision-b',[],workspace='ws-b');check('group-other-member',['ws-b'],workspace='ws-b',email='b@example.com')
                mutate("UPDATE user_group SET payload='{\"members\":[{\"member\":\"users/b@example.com\"}]}' WHERE workspace='ws-a' AND email='team@example.com'")
                check('target-group-updated',[],workspace='ws-a');check('other-group-unchanged',['ws-b'],workspace='ws-b',email='b@example.com')
                policy('ws-a',dict(bindings=[binding(member='groups/legacy@example.com')]));check('legacy-id-with-at',['ws-a'],workspace='ws-a')
                policy('ws-a',dict(bindings=[binding(member='groups/team-a')]));check('group-id-selection',['ws-a'],workspace='ws-a',email='b@example.com')
                mutate("UPDATE user_group SET payload='{\"members\":[{\"member\":\"users/a@example.com\",\"role\":\"INVALID_ROLE\"}]}' WHERE id='team-a'")
                check('group-sql-does-not-decode-role',['ws-a'],workspace='ws-a')
                policy('ws-a',dict(bindings=[binding()]),resource='workspaces/other',enforce=False);check('source-resource-and-enforce-not-filtered',['ws-a'],workspace='ws-a')
                policy('ws-a',dict(bindings=[binding()]),resource_type='PROJECT');check('resource-type-filter',[],workspace='ws-a')
                policy('ws-a',dict(bindings=[binding()]),typ='QUERY_DATA');check('policy-type-filter',[],workspace='ws-a')
                policy('ws-a',dict(bindings=[binding()],unknown=42));check('unknown-policy-field',['ws-a'],workspace='ws-a')
                mutate("UPDATE workspace SET payload='{\"title\":42}' WHERE resource_id='ws-a'")
                check('bad-selected-payload',error=True,workspace='ws-a');policy('ws-a',dict(bindings=[binding(expr='false')]));check('denied-payload-not-decoded',[],workspace='ws-a')
                mutate("UPDATE workspace SET payload='{}' WHERE resource_id='ws-a'")
                for payload in [dict(bindings=[binding(condition=42)]),dict(bindings=[binding(role=42)])]:
                    policy('ws-a',payload);check('invalid-binding-metadata',error=True,workspace='ws-a')
                for payload in [dict(bindings=42),dict(bindings=None),dict(bindings=[dict(members=42)])]:
                    policy('ws-a',payload);check('sql-json-shape-error',error=True,workspace='ws-a')
                policy('ws-a',dict(bindings=[binding(member='groups/team-a')]))
                mutate("UPDATE user_group SET payload='{\"members\":42}' WHERE id='team-a'");check('malformed-group-sql-array',error=True,workspace='ws-a')
                mutate("UPDATE user_group SET payload='{}' WHERE id='team-a'");check('missing-group-array',[],workspace='ws-a')
                policy('ws-a',dict(bindings=[binding()]))
                mutate('ALTER TABLE policy RENAME TO hidden_policy')
                try:check('missing-policy-table',error=True,workspace='ws-a')
                finally:mutate('ALTER TABLE hidden_policy RENAME TO policy')
                check('restored-policy',['ws-a'],workspace='ws-a')
            finally:
                codes=[pr.close() for pr in probes];assert all(c==0 for c in codes),codes
    Path('benchmarks/results/workspace-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,cases=len(records),status='passed',services_cleaned=True),indent=2))
if __name__=='__main__':main()
