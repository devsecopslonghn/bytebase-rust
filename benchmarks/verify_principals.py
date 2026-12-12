#!/usr/bin/env python3
"""Run source resolvePrincipal with the real Go Store and compare uncached Rust membership."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_sessions import database_pair, sql, Probe
from verify_http import PIN


def go_reference(source,go,temp):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/api/auth/auth.go','backend/store','backend/common','backend/generated-go/store'],cwd=source,check=True)
    auth=(source/'backend/api/auth/auth.go').read_text()
    functions=auth[auth.index('func resolvePrincipal('):auth.index('// authenticateConnect')]
    main=r'''package main
import("bufio";"context";"encoding/json";"fmt";"os";"strings";"time";"github.com/bytebase/bytebase/backend/store";"github.com/bytebase/bytebase/backend/common";"github.com/bytebase/bytebase/backend/component/config";storepb "github.com/bytebase/bytebase/backend/generated-go/store";errs "github.com/pkg/errors";"google.golang.org/protobuf/reflect/protoreflect";"google.golang.org/protobuf/reflect/protoregistry";"google.golang.org/protobuf/types/dynamicpb";"google.golang.org/protobuf/encoding/protojson")
'''+functions+r'''
func metadata(v map[string]json.RawMessage) any {
var name,input string;json.Unmarshal(v["type"],&name);json.Unmarshal(v["json"],&input)
d,err:=protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(name));if err!=nil{panic(err)}
m:=dynamicpb.NewMessage(d.(protoreflect.MessageDescriptor));if err:=common.ProtojsonUnmarshaler.Unmarshal([]byte(input),m);err!=nil{return map[string]any{"error":err.Error()}};b,err:=protojson.Marshal(m);if err!=nil{panic(err)};return map[string]any{"message":json.RawMessage(b)}
}
func run(v map[string]json.RawMessage) any {
var op,subject,workspace string;var saas bool;json.Unmarshal(v["op"],&op);if op=="metadata"{return metadata(v)}
json.Unmarshal(v["subject"],&subject);json.Unmarshal(v["workspace"],&workspace);json.Unmarshal(v["saas"],&saas)
ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
s,err:=store.New(ctx,os.Getenv("TEST_METADATA_URL"),false);if err!=nil{panic(err)};defer s.Close()
u,err:=resolvePrincipal(ctx,s,&config.Profile{SaaS:saas},subject,workspace);if err!=nil{return map[string]any{"error":err.Error()}}
profile,err:=protojson.Marshal(u.Profile);if err!=nil{panic(err)};mfa,err:=protojson.Marshal(u.MFAConfig);if err!=nil{panic(err)}
return map[string]any{"id":u.ID,"email":u.Email,"name":u.Name,"type":u.Type.String(),"phone":u.Phone,"password_hash":u.PasswordHash,"deleted":u.MemberDeleted,"profile":json.RawMessage(profile),"mfa":json.RawMessage(mfa),"created_us":u.CreatedAt.UnixMicro()}
}
func main(){scanner:=bufio.NewScanner(os.Stdin);for scanner.Scan(){var v map[string]json.RawMessage;if err:=json.Unmarshal(scanner.Bytes(),&v);err!=nil{panic(err)};b,err:=json.Marshal(run(v));if err!=nil{panic(err)};fmt.Println(string(b))}}
'''
    (temp/'main.go').write_text(main)
    (temp/'go.mod').write_text(f'module principal-reference\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
    subprocess.run([go,'build','-mod=mod','-p=4','-ldflags=-w -s','-o',str(temp/'reference'),'.'],cwd=temp,check=True)
    return temp/'reference'


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--source',type=Path,required=True);parser.add_argument('--go',default='go');parser.add_argument('--binary',type=Path,default=Path('target/debug/examples/principal_probe'));args=parser.parse_args()
    records=[];source=args.source.resolve();membership_cases=0;metadata_cases=0
    with tempfile.TemporaryDirectory(prefix='bytebase-principal-go-') as folder:
        oracle=go_reference(source,args.go,Path(folder))
        with database_pair(source) as urls:
            probes=[]
            try:
                for url in urls:
                    sql(url,"""INSERT INTO workspace(resource_id) VALUES ('ws-a'),('ws-b');
UPDATE principal SET created_at='2000-01-01Z',profile='{"source":"synthetic","last_login_workspace":"ws-a","lastLoginTime":"2025-01-01T01:00:00+01:00","unknown":"ignored"}',mfa_config='{"otp_secret":"synthetic-only","recoveryCodes":["fixture"]}',phone='+12025550123' WHERE email='a@example.com';
UPDATE principal SET created_at='2000-01-01Z' WHERE email='b@example.com';
INSERT INTO principal(name,email,password_hash,deleted,created_at) VALUES ('Deleted','deleted@example.com','unused',true,'2000-01-01Z'),('Disguised','ghost@service.bytebase.com','unused',false,'2000-01-01Z');
INSERT INTO service_account(email,name,workspace,service_key_hash) VALUES ('ci@service.bytebase.com','CI','ws-a','synthetic-key-hash'),('build@app.service.bytebase.com','Project CI','ws-a','synthetic-key-hash');
INSERT INTO workload_identity(email,name,workspace) VALUES ('job@workload.bytebase.com','Job','ws-a'),('job@app.workload.bytebase.com','Project Job','ws-a');
INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES ('ws-a','WORKSPACE','workspaces/ws-a','IAM','{"bindings":[{"role":"roles/workspaceMember","members":["users/a@example.com"]}]}');
""")
                probes=[Probe(oracle,urls[0]),Probe(args.binary.resolve(),urls[1])]
                def mutation(statement):
                    for url in urls:sql(url,statement)
                def resolve(subject='a@example.com',workspace='ws-a',saas=True,expected=None):
                    nonlocal membership_cases
                    request=dict(op='resolve',subject=subject,workspace=workspace,saas=saas)
                    outputs=[p.call(request) for p in probes]
                    if expected=='error': assert all('error' in v for v in outputs),(request,outputs)
                    else:
                        assert outputs[0]==outputs[1],(request,outputs)
                        if expected=='ok':assert 'error' not in outputs[0],(request,outputs)
                        elif expected is not None: assert outputs[0]==dict(error=expected),(request,outputs,expected)
                    records.append(dict(request=request,go=outputs[0],rust=outputs[1]));membership_cases+=1
                def policy(payload,workspace='ws-a'):
                    # JSON fixtures are local constants; quote SQL string literals explicitly.
                    encoded=json.dumps(payload).replace("'","''")
                    mutation(f"INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES ('{workspace}','WORKSPACE','workspaces/{workspace}','IAM','{encoded}') ON CONFLICT (workspace,resource_type,resource,type) DO UPDATE SET payload=EXCLUDED.payload")
                resolve(expected='ok')
                resolve(subject='b@example.com',expected='user "b@example.com" is not a member of workspace "ws-a"')
                resolve(subject='missing@example.com',expected='principal "missing@example.com" not exists in the access token')
                resolve(subject='deleted@example.com',expected='principal "deleted@example.com" has been deactivated by administrators')
                resolve(workspace='',expected='empty workspace in the token')
                resolve(workspace='ws-b',expected='user "a@example.com" is not a member of workspace "ws-b"')
                resolve(subject='A@example.com',expected='principal "A@example.com" not exists in the access token')
                resolve(subject='ghost@service.bytebase.com',expected='principal "ghost@service.bytebase.com" not exists in the access token')
                mutation("INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES ('ws-b','WORKSPACE','workspaces/ws-a','IAM','{\"bindings\":[{\"members\":[\"users/a@example.com\"]}]}')")
                assert all(sql(url,"SELECT count(*) FROM policy WHERE resource='workspaces/ws-a'")=='2' for url in urls)
                mutation("DELETE FROM policy WHERE workspace='ws-a' AND resource='workspaces/ws-a' AND resource_type='WORKSPACE' AND type='IAM'")
                resolve(expected='user "a@example.com" is not a member of workspace "ws-a"')
                policy(dict(bindings=[dict(members=['users/a@example.com'])]))
                resolve(expected='ok')

                for subject in ['ci@service.bytebase.com','build@app.service.bytebase.com','job@workload.bytebase.com','job@app.workload.bytebase.com','CI@service.bytebase.com']:
                    resolve(subject=subject,expected='ok')
                    # Source dispatch occurs before lowercasing; a different domain case falls back to end-user lookup.
                    resolve(subject=subject,workspace='ws-b',expected='error')
                resolve(subject='ci@SERVICE.BYTEBASE.COM',expected='error')
                mutation("UPDATE workload_identity SET config='{\"allowedAudiences\":42}' WHERE email='job@workload.bytebase.com'")
                resolve(subject='job@workload.bytebase.com',expected='failed to find principal "job@workload.bytebase.com" in the access token')
                mutation("UPDATE workload_identity SET config='{}',deleted=true WHERE email='job@workload.bytebase.com'")
                resolve(subject='job@workload.bytebase.com',expected='principal "job@workload.bytebase.com" has been deactivated by administrators')

                mutation("UPDATE service_account SET deleted=true WHERE email='ci@service.bytebase.com'")
                resolve(subject='ci@service.bytebase.com',expected='principal "ci@service.bytebase.com" has been deactivated by administrators')
                policy(dict(bindings=[dict(role='roles/workspaceMember',members=['allUsers'])]))
                resolve(saas=False,expected='ok');resolve(saas=True,expected='error')
                # Same group email in different workspaces, with distinct membership.
                mutation("""INSERT INTO user_group(id,workspace,email,name,payload) VALUES
('group-a','ws-a','team@example.com','A','{"members":[{"member":"users/a@example.com","role":"MEMBER"}]}'),
('group-b','ws-b','team@example.com','B','{"members":[{"member":"users/b@example.com"}]}'),
('legacy@example.com','ws-a',NULL,'Legacy','{"members":[{"member":"users/a@example.com"}]}');""")
                for ws in ['ws-a','ws-b']:policy(dict(bindings=[dict(role='roles/workspaceMember',members=['groups/team@example.com'])]),ws)
                resolve(expected='ok');resolve(workspace='ws-b',expected='error');resolve(subject='b@example.com',workspace='ws-b',expected='ok')
                policy(dict(bindings=[dict(members=['groups/group-a'])]));resolve(expected='ok')
                policy(dict(bindings=[dict(members=['groups/legacy@example.com'])]));resolve(expected='ok')
                policy(dict(bindings=[dict(members=['groups/missing','users/a@example.com'])]));resolve(expected='ok')
                # Membership is not a role/condition authorization decision in the source.
                policy(dict(bindings=[dict(role='roles/unused',members=['users/a@example.com'],condition=dict(expression='false'))]));resolve(expected='ok')
                mutation("UPDATE policy SET enforce=false WHERE workspace='ws-a'");resolve(expected='ok')
                policy(dict(bindings=[dict(members=['groups/group-a','users/a@example.com'])]))
                mutation("UPDATE user_group SET payload='{"+'"members":42'+"}' WHERE id='group-a'")
                resolve(expected='ok')
                policy(dict(bindings=[dict(members=['groups/group-a'])]));resolve(expected='error')
                policy(dict(bindings=42));resolve(expected='error')
                policy(dict(bindings=[dict(members=['users/a@example.com'])]))
                mutation("UPDATE principal SET profile='{"+'"lastLoginTime":42'+"}' WHERE email='b@example.com'")
                resolve(expected='failed to find principal "a@example.com" in the access token')
                mutation("UPDATE principal SET profile='{}' WHERE email='b@example.com'")
                resolve(expected='ok')
                mutation("UPDATE principal SET deleted=true WHERE email='a@example.com'")
                resolve(expected='principal "a@example.com" has been deactivated by administrators')
                # Decoder cases establish canonical protojson behavior without arbitrary serde structs.
                fixtures={
                    'UserProfile':['{}','{"source":null,"unknown":true}','{"last_login_workspace":"ws-a","lastLoginTime":"2025-01-01T01:00:00+01:00"}','{"lastLoginTime":"2025-01-01T00:00:00.123456789Z"}','{"lastLoginTime":42}','{"source":false}','null','[]'],
                    'MFAConfig':['{"otp_secret":"fixture","recoveryCodes":["one","two"]}','{"tempOtpSecretCreatedTime":"2025-01-01T00:00:00Z"}','{"recoveryCodes":null}','{"recoveryCodes":[42]}','{"otpSecret":"a","otp_secret":"b"}'],
                    'IamPolicy':['{"bindings":[{"role":"a","role":"b"}]}','{"bindings":null}','{"bindings":[{"members":["users/a@example.com"],"condition":{"expression":"false"},"unknown":42}]}','{"bindings":42}'],
                    'GroupPayload':['{"members":[{"role":"MEMBER","member":"users/a@example.com"}]}','{"members":[{"role":99}]}','{"members":[{"role":"UNKNOWN"}]}','{"members":[null]}'],
                    'WorkloadIdentityConfig':['{"provider_type":"OIDC","issuerUrl":"https://issuer.example.com","allowedAudiences":["test"]}','{"providerType":99}','{"providerType":"UNKNOWN"}']}
                for name,values in fixtures.items():
                    for payload in values:
                        request=dict(op='metadata',type='bytebase.store.'+name,json=payload)
                        outputs=[p.call(request) for p in probes]
                        if 'error' in outputs[0]:assert 'error' in outputs[1],(request,outputs)
                        else:assert outputs[0]==outputs[1],(request,outputs)
                        records.append(dict(request=request,go=outputs[0],rust=outputs[1]));metadata_cases+=1
            finally:
                codes=[p.close() for p in probes];assert all(code==0 for code in codes),codes
    Path('benchmarks/results/principal-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,membership_cases=membership_cases,metadata_json_cases=metadata_cases,go_store='real, cache disabled and recreated per request',services_cleaned=True,status='passed'),indent=2))
if __name__=='__main__':main()
