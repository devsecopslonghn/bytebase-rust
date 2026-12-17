#!/usr/bin/env python3
"""Source Login workspace selection and actual password->selection on real metadata."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_sessions import database_pair, sql, Probe
from verify_http import PIN

MAIN=r'''package main
import("bufio";"context";"encoding/json";"fmt";"log/slog";"os";"time";"connectrpc.com/connect";"github.com/pkg/errors";"golang.org/x/crypto/bcrypt";"github.com/bytebase/bytebase/backend/common";"github.com/bytebase/bytebase/backend/common/log";"github.com/bytebase/bytebase/backend/component/config";"github.com/bytebase/bytebase/backend/store";storepb "github.com/bytebase/bytebase/backend/generated-go/store";v1pb "github.com/bytebase/bytebase/backend/generated-go/v1")
type AuthService struct{store *store.Store;profile *config.Profile}
var invalidCredentialsError=connect.NewError(connect.CodeUnauthenticated,errors.New("invalid email or password"))
func main(){scanner:=bufio.NewScanner(os.Stdin);for scanner.Scan(){var v struct{Op,Email,Kind,Preferred,LastWorkspace,Password string;Saas bool};var raw map[string]json.RawMessage;if err:=json.Unmarshal(scanner.Bytes(),&raw);err!=nil{panic(err)};if err:=json.Unmarshal(scanner.Bytes(),&v);err!=nil{panic(err)};json.Unmarshal(raw["last_workspace"],&v.LastWorkspace);if v.Email==""{v.Email="a@example.com"};if v.Kind==""{v.Kind="END_USER"};ctx:=context.Background();s,err:=store.New(ctx,os.Getenv("TEST_METADATA_URL"),false);if err!=nil{panic(err)};a:=&AuthService{store:s,profile:&config.Profile{SaaS:v.Saas}};user:=&store.UserMessage{Email:v.Email,Type:storepb.PrincipalType(storepb.PrincipalType_value[v.Kind]),Profile:&storepb.UserProfile{LastLoginWorkspace:v.LastWorkspace}};result:=map[string]any{};if v.Op=="password_workspace"{user,err=a.getAndVerifyUser(ctx,&v1pb.LoginRequest{Email:v.Email,Password:v.Password})};if err!=nil{var ce *connect.Error;message:=err.Error();if errors.As(err,&ce){message=ce.Message()};result=map[string]any{"code":connect.CodeOf(err).String(),"error":message}}else{workspace,err:=a.resolveWorkspaceForLogin(ctx,user,v.Preferred);if err!=nil{result["error"]=err.Error()}else{result["workspace"]=workspace}};s.Close();b,err:=json.Marshal(result);if err!=nil{panic(err)};fmt.Println(string(b))}}
'''


def reference(source, go, root):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/api/v1/auth_service.go','backend/api/v1/auth_service_lockout.go','backend/store','backend/common','go.mod'],cwd=source,check=True)
    source_auth=(source/'backend/api/v1/auth_service.go').read_text()
    lock=(source/'backend/api/v1/auth_service_lockout.go').read_text()
    functions=[source_auth[source_auth.index('func (s *AuthService) resolveWorkspaceForLogin('):source_auth.index('// SwitchWorkspace switches')],source_auth[source_auth.index('func (s *AuthService) getAndVerifyUser('):source_auth.index('func challengeMFACode(')],lock[lock.index('const ('):lock.index('// challengeMFAAndClear')]]
    (root/'main.go').write_text(MAIN+'\n'+'\n'.join(functions))
    (root/'go.mod').write_text(f'module login-workspace-reference\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
    subprocess.run([go,'build','-mod=mod','-p=4','-o',str(root/'reference'),'.'],cwd=root,check=True)
    return root/'reference'


def state(url):
    return json.loads(sql(url,"SELECT json_build_object('workspaces',(SELECT json_agg(w ORDER BY resource_id) FROM workspace w),'policies',(SELECT json_agg(p ORDER BY workspace,resource,type) FROM policy p),'groups',(SELECT json_agg(g ORDER BY workspace,id) FROM user_group g),'accounts',(SELECT json_agg(s ORDER BY email) FROM service_account s),'attempts',(SELECT json_agg(a ORDER BY identity,kind) FROM login_attempt a))"))


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--source',type=Path,required=True);parser.add_argument('--go',default='go');parser.add_argument('--binary',type=Path,default=Path('target/debug/examples/login_workspace_probe'));args=parser.parse_args();records=[]
    with tempfile.TemporaryDirectory(prefix='bytebase-login-workspace-') as folder:
        oracle=reference(args.source.resolve(),args.go,Path(folder))
        with database_pair(args.source.resolve()) as urls:
            probes=[]
            try:
                probes=[Probe(oracle,urls[0]),Probe(args.binary.resolve(),urls[1])]
                def mutate(statement):
                    for url in urls:sql(url,statement)
                def check(name, expected=None, error=False, **request):
                    request=dict(dict(op='select',email='a@example.com',kind='END_USER'),**request)
                    before=[state(u) for u in urls];values=[p.call(request) for p in probes];after=[state(u) for u in urls]
                    if error:assert all(v.get('error','').startswith('failed to find workspace: failed to unmarshal workspace payload:') for v in values),(name,values)
                    else:
                        assert values[0]==values[1],(name,request,values)
                        if expected is not None:assert values[0]==dict(workspace=expected),(name,values,expected)
                    assert before==after,(name,'unexpected metadata mutation')
                    records.append(dict(name=name,request=request,go=values[0],rust=values[1],comparison='error classification, raw messages retained' if error else 'exact',metadata_unchanged=True))
                    return values
                def policy(ws, member='users/a@example.com', condition='true'):
                    payload=json.dumps(dict(bindings=[dict(role='roles/unused',members=[member],condition=dict(expression=condition))])).replace("'","''")
                    mutate(f"DELETE FROM policy WHERE workspace='{ws}';INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES ('{ws}','WORKSPACE','workspaces/{ws}','IAM','{payload}')")
                check('no-workspace-no-provision','')
                mutate("""INSERT INTO workspace(resource_id,created_at,payload,deleted) VALUES ('ws-old','2000-01-01Z','{}',false),('ws-last','2001-01-01Z','{}',false),('ws-hint','2002-01-01Z','{}',false),('ws-other','2003-01-01Z','{}',false),('ws-deleted','1999-01-01Z','{}',true);
INSERT INTO service_account(name,email,workspace,service_key_hash,created_at) VALUES ('CI','ci@service.bytebase.com','ws-other','unused','2000-01-01Z'),('Other','other@service.bytebase.com','ws-last','unused','2000-01-01Z');
INSERT INTO user_group(id,workspace,email,name,payload) VALUES ('team-hint','ws-hint','team@example.com','Hint','{"members":[{"member":"users/a@example.com"}]}'),('team-other','ws-other','team@example.com','Other','{"members":[{"member":"users/b@example.com"}]}');""")
                check('no-membership-no-provision','',preferred='ws-hint',last_workspace='ws-last')
                for ws in ['ws-old','ws-last','ws-hint','ws-deleted']:policy(ws)
                for saas in [False,True]:
                    check('first-by-created','ws-old',saas=saas)
                    check('preferred-before-last','ws-hint',preferred='ws-hint',last_workspace='ws-last',saas=saas)
                    check('last-before-first','ws-last',last_workspace='ws-last',saas=saas)
                    check('bad-hint-falls-to-last','ws-last',preferred='missing',last_workspace='ws-last',saas=saas)
                    check('nonmember-hint-falls-to-last','ws-last',preferred='ws-other',last_workspace='ws-last',saas=saas)
                    check('bad-last-falls-to-first','ws-old',last_workspace='missing',saas=saas)
                    check('deleted-hint-falls-to-last','ws-last',preferred='ws-deleted',last_workspace='ws-last',saas=saas)
                    check('deleted-last-falls-to-first','ws-old',last_workspace='ws-deleted',saas=saas)
                    check('hint-case-sensitive','ws-last',preferred='WS-HINT',last_workspace='ws-last',saas=saas)
                    check('email-case-sensitive','',email='A@EXAMPLE.COM',preferred='ws-hint',last_workspace='ws-last',saas=saas)
                for expression,expected in [('false','ws-last'),('true','ws-hint'),('request.time < timestamp("2000-01-01T00:00:00Z")','ws-last'),('resource.database == "x"','ws-hint'),('resource.database == "x" && false','ws-last'),('1/0 == 0','ws-last'),('undeclared == "x"','ws-last')]:
                    policy('ws-hint',condition=expression);check('conditional-preference-'+expression,expected,preferred='ws-hint',last_workspace='ws-last')
                policy('ws-hint',condition='false');policy('ws-last',condition='false');check('both-candidates-ineligible','ws-old',preferred='ws-hint',last_workspace='ws-last')
                policy('ws-hint',member='groups/team@example.com');policy('ws-other',member='groups/team@example.com')
                assert all(sql(u,"SELECT count(*) FROM user_group WHERE email='team@example.com'")=='2' for u in urls)
                check('group-scoped-preferred','ws-hint',preferred='ws-hint')
                check('other-scope-group-denied','ws-hint',preferred='ws-other',last_workspace='ws-hint')
                check('other-group-user-allowed','ws-other',email='b@example.com',preferred='ws-other')
                mutate("UPDATE user_group SET payload='{\"members\":[{\"member\":\"users/b@example.com\"}]}' WHERE workspace='ws-hint' AND email='team@example.com'")
                check('group-membership-revoked','ws-old',preferred='ws-hint')
                check('other-group-unaffected','ws-other',email='b@example.com',preferred='ws-other')
                policy('ws-hint',member='allUsers')
                check('selfhosted-all-users','ws-hint',preferred='ws-hint')
                check('saas-excludes-all-users','ws-old',preferred='ws-hint',saas=True)
                for saas in [False,True]:
                    check('sa-owner-ignores-hints','ws-other',kind='SERVICE_ACCOUNT',email='CI@SERVICE.BYTEBASE.COM',preferred='ws-hint',last_workspace='ws-last',saas=saas)
                    check('different-sa-owner','ws-last',kind='SERVICE_ACCOUNT',email='other@service.bytebase.com',saas=saas)
                check('sa-simple-unicode-lowercase','ws-other',kind='SERVICE_ACCOUNT',email='Cİ@SERVICE.BYTEBASE.COM')
                values=check('sa-lookup-does-not-trim',kind='SERVICE_ACCOUNT',email=' CI@SERVICE.BYTEBASE.COM ')
                assert values[0]==dict(error='service account " CI@SERVICE.BYTEBASE.COM " not found')
                values=check('missing-service-account',kind='SERVICE_ACCOUNT',email='missing@service.bytebase.com');assert values[0]==dict(error='service account "missing@service.bytebase.com" not found')
                mutate("UPDATE service_account SET deleted=true WHERE email='ci@service.bytebase.com';UPDATE workspace SET deleted=true WHERE resource_id='ws-other'")
                check('sa-owner-deletion-not-checked-here','ws-other',kind='SERVICE_ACCOUNT',email='ci@service.bytebase.com')
                values=check('workload-login-unsupported',kind='WORKLOAD_IDENTITY');assert values[0]==dict(error='unsupported user type WORKLOAD_IDENTITY for login')
                # Compose original real credential verification and workspace selection, without session/provision stubs.
                hash='$2a$04$04YxQS/wd34BttREEgRwhe1zSjT/z.2XWpXWDSIhHFdybAEymIatq'
                mutate(f"UPDATE principal SET password_hash='{hash}',profile='{{\"lastLoginWorkspace\":\"ws-last\"}}',created_at='2000-01-01Z' WHERE email='a@example.com';UPDATE service_account SET service_key_hash='{hash}',deleted=false WHERE email='ci@service.bytebase.com'")
                policy('ws-last');policy('ws-hint')
                check('password-then-last-selection','ws-last',op='password_workspace',password='fixture-password')
                check('password-then-preferred-selection','ws-hint',op='password_workspace',password='fixture-password',preferred='ws-hint',saas=True)
                check('service-key-then-owning-workspace','ws-other',op='password_workspace',email='CI@SERVICE.BYTEBASE.COM',password='fixture-password')
                policy('ws-hint',condition='false');mutate("UPDATE workspace SET payload='{\"title\":42}' WHERE resource_id='ws-hint'")
                check('ineligible-payload-not-decoded','ws-last',preferred='ws-hint',last_workspace='ws-last')
                policy('ws-hint');check('bad-selected-payload',error=True,preferred='ws-hint',last_workspace='ws-last')
                mutate("UPDATE workspace SET payload='{}' WHERE resource_id='ws-hint';ALTER TABLE service_account RENAME TO hidden_service_account")
                try:
                    for name,request,expected in [('real-sa-read-failure',dict(op='select',kind='SERVICE_ACCOUNT',email='ci@service.bytebase.com'),None),('end-user-independent-of-sa-table',dict(op='select',email='a@example.com'),dict(workspace='ws-old'))]:
                        values=[p.call(request) for p in probes];assert values[0]==values[1],values
                        if expected is not None:assert values[0]==expected
                        else:assert 'failed to get service account:' in values[0]['error']
                        records.append(dict(name=name,request=request,go=values[0],rust=values[1]))
                finally:mutate('ALTER TABLE hidden_service_account RENAME TO service_account')
                mutate('ALTER TABLE policy RENAME TO hidden_policy')
                try:
                    # state() needs policy, so preserve raw exact failures directly while renamed.
                    request=dict(op='select',email='a@example.com',preferred='ws-hint')
                    values=[p.call(request) for p in probes];assert values[0]==values[1] and 'error' in values[0],values
                    records.append(dict(name='real-workspace-read-failure',request=request,go=values[0],rust=values[1]))
                    request=dict(op='select',kind='SERVICE_ACCOUNT',email='ci@service.bytebase.com');values=[p.call(request) for p in probes];assert values==[dict(workspace='ws-other')]*2
                    records.append(dict(name='sa-independent-of-policy-table',request=request,go=values[0],rust=values[1]))
                finally:mutate('ALTER TABLE hidden_policy RENAME TO policy')
            finally:
                codes=[p.close() for p in probes];assert all(c==0 for c in codes),codes
    Path('benchmarks/results/login-workspace-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,cases=len(records),services_cleaned=True,status='passed',parser_diagnostics='selected malformed workspace payload compares error classification; raw messages retained'),indent=2))

if __name__=='__main__':main()
