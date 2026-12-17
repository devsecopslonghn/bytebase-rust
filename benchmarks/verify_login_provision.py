"""Compare the post-credential Login block before audit and restrictions."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

from verify_http import PIN
from verify_sessions import Probe, database_pair, pg_tool, sql

MAIN = r'''package main
import ("bufio";"context";"encoding/json";"fmt";"log/slog";"os";"connectrpc.com/connect";"github.com/pkg/errors"
"github.com/bytebase/bytebase/backend/common";"github.com/bytebase/bytebase/backend/common/log"
"github.com/bytebase/bytebase/backend/component/config";"github.com/bytebase/bytebase/backend/store"
storepb "github.com/bytebase/bytebase/backend/generated-go/store";v1pb "github.com/bytebase/bytebase/backend/generated-go/v1")
type AuthService struct{store *store.Store;profile *config.Profile}
func main(){
 scanner:=bufio.NewScanner(os.Stdin)
 for scanner.Scan(){
  var v struct{Email,Kind,Preferred,Key,Config string;Saas,Web,Deleted bool}
  if err:=json.Unmarshal(scanner.Bytes(),&v);err!=nil{panic(err)}
  os.Setenv("GEMINI_API_KEY",v.Key);os.Setenv("EMAIL_CONFIG",v.Config)
  ctx:=context.Background()
  s,err:=store.New(ctx,os.Getenv("TEST_METADATA_URL"),false);if err!=nil{panic(err)}
  a:=&AuthService{store:s,profile:&config.Profile{SaaS:v.Saas}}
  user:=&store.UserMessage{Email:v.Email,Type:storepb.PrincipalType(storepb.PrincipalType_value[v.Kind]),MemberDeleted:v.Deleted,Profile:&storepb.UserProfile{}}
  req:=&v1pb.LoginRequest{Web:v.Web}
  if v.Preferred!="" {name:="workspaces/"+v.Preferred;req.Workspace=&name}
  id,err:=a.stage(ctx,user,req)
  result:=map[string]any{"workspace":id}
  if err!=nil{var ce *connect.Error;if !errors.As(err,&ce){panic(err)};result=map[string]any{"code":ce.Code().String(),"error":ce.Message()}}
  s.Close();b,err:=json.Marshal(result);if err!=nil{panic(err)};fmt.Println(string(b))
 }
}
'''


def reference(source, go, folder):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend','go.mod'],cwd=source,check=True)
    api=source/'backend/api/v1'
    auth=(api/'auth_service.go').read_text()
    def function(name, text=auth):
        start=text.index('func '+name+'(')
        return text[start:text.index('\n}', start)+2]
    block=auth[auth.index('if err := rejectWebLoginForNonEndUser'):auth.index('setAuditWorkspaceID(ctx, workspaceID)',auth.index('if err := rejectWebLoginForNonEndUser'))]
    stage='func (s *AuthService) stage(ctx context.Context,loginUser *store.UserMessage,request *v1pb.LoginRequest)(string,error){\n'+block.replace('return nil,','return "",')+'return workspaceID,nil\n}'
    functions=[function(n) for n in ['rejectWebLoginForNonEndUser','parseOptionalWorkspace','(*AuthService) getAdditionalWorkspaceSettings','(s *AuthService) resolveWorkspaceForLogin','(s *AuthService) resolveWorkspaceIDByEmail','(s *AuthService) provisionResolvedWorkspace']]
    functions.append(function('validateEmailSetting',(api/'setting_service.go').read_text()))
    (folder/'main.go').write_text('\n'.join([MAIN,stage,*functions]))
    (folder/'go.mod').write_text(f'module login-provision-reference\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
    subprocess.run([go,'build','-mod=mod','-p=4','-o','reference','.'],cwd=folder,check=True)
    return folder/'reference'


def state(url):
    return json.loads(sql(url,"""SELECT json_build_object(
    'workspace',(SELECT json_agg(w ORDER BY resource_id) FROM workspace w),
    'setting',(SELECT json_agg(s ORDER BY workspace,name) FROM setting s),
    'policy',(SELECT json_agg(p ORDER BY workspace,resource,type) FROM policy p),
    'project',(SELECT json_agg(p ORDER BY resource_id) FROM project p),
    'server_config',(SELECT json_agg(s) FROM server_config s))"""))


def compare(urls, probes, records, name, create=False, unchanged=False, code=None, **params):
    request=dict(dict(op='login',email='a@example.com',kind='END_USER'),**params)
    before=[state(u) for u in urls]
    results=[p.call(request) for p in probes]
    after=[state(u) for u in urls]
    if unchanged or code:
        assert before==after,name
    normalized=[]
    for side,(response,db,prior) in enumerate(zip(results,after,before)):
        assert response.get('code')==code,(name,response)
        assert db['server_config']==prior['server_config']
        data=json.dumps([response,db],sort_keys=True)
        for index,record in enumerate(records):
            if record.get("created"):
                data=data.replace(record["results"][side]["workspace"],f"<generated-{index}>")
        if create:
            wid=response['workspace']
            assert re.fullmatch('[0-9a-zA-Z]{16}',wid)
            assert len(db['workspace'])==len(prior['workspace'] or [])+1
            assert any(w['resource_id']==wid and w['payload']=={'title':'Default workspace'} for w in db['workspace'])
            assert any(p['workspace']==wid and p['type']=='IAM' and p['payload']['bindings']==[dict(role='roles/workspaceAdmin',members=['users/'+request['email']])] for p in db['policy'])
            data=data.replace(wid,'<generated>')
        value,metadata=json.loads(data)
        for table,clock in [('workspace','created_at'),('policy','updated_at')]:
            for row in metadata[table] or []:
                del row[clock]
        normalized.append([value,{t:sorted(rows or [],key=json.dumps) for t,rows in metadata.items()}])
    assert normalized[0]==normalized[1],(name,results)
    records.append(dict(name=name,request=request,results=results,states=after,created=create))


def contention(url,binary):
    guard=subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
    probes=[Probe(binary,url) for _ in range(2)]
    emails=['one@example.com','two@example.com']
    try:
        guard.stdin.write("BEGIN; SELECT pg_advisory_xact_lock(1008,hashtext('solo/WORKSPACE/workspaces/solo')); SELECT 'ready';\n")
        guard.stdin.flush()
        assert guard.stdout.readline().strip()=='' and guard.stdout.readline().strip()=='ready'
        with ThreadPoolExecutor(2) as executor:
            futures=[]
            try:
                for i,probe in enumerate(probes):
                    futures.append(executor.submit(probe.call,dict(op='login',email=emails[i],kind='END_USER')))
                    deadline=time.monotonic()+8
                    while int(sql(url,"SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND classid=1008 AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())"))!=i+1:
                        assert time.monotonic()<deadline,'missing IAM advisory waiter'
                        time.sleep(.02)
            finally:
                guard.stdin.write('COMMIT;\n')
                guard.stdin.close()
                assert guard.wait(timeout=5)==0
            assert [f.result() for f in futures]==[{'workspace':'solo'}]*2
        policy=state(url)['policy']
        assert len(policy)==1 and policy[0]['payload']=={'bindings':[dict(role='roles/workspaceMember',members=['users/'+e for e in emails])]},policy
        return policy
    finally:
        if guard.poll() is None:
            guard.kill()
            guard.wait()
        for p in probes:
            assert p.close()==0


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go',default='go')
    parser.add_argument('--binary',type=Path,default=Path('target/release/examples/login_workspace_probe'))
    args=parser.parse_args()
    records=[]
    with tempfile.TemporaryDirectory() as folder:
        binaries=[reference(args.source.resolve(),args.go,Path(folder)),args.binary.resolve()]
        with database_pair(args.source.resolve()) as urls:
            probes=[Probe(b,u) for b,u in zip(binaries,urls)]
            def mutate(statement):
                for u in urls:
                    sql(u,statement)
            def check(name,**kwargs):
                compare(urls,probes,records,name,**kwargs)
            def clear():
                mutate('DELETE FROM policy; DELETE FROM setting; DELETE FROM project; DELETE FROM workspace')
            try:
                mutate("""UPDATE server_config SET payload='{"authSecret":"synthetic-provision-only"}'""")
                check('web-before-deactivation',web=True,deleted=True,kind='SERVICE_ACCOUNT',code='permission_denied')
                check('deleted',deleted=True,code='unauthenticated')
                check('missing-sa',kind='SERVICE_ACCOUNT',code='internal')
                check('unsupported',kind='WORKLOAD_IDENTITY',code='internal')
                check('first-self-hosted',create=True)
                check('admin-unchanged',unchanged=True)
                check('join-singleton',email='b@example.com')
                check('repeat-join',email='b@example.com',unchanged=True)
                check('saas-nonmember',email='c@example.com',saas=True,create=True)
                clear()
                mutate("INSERT INTO workspace(resource_id) VALUES('solo')")
                for phase in ['missing','existing']:
                    policies=[contention(u,b) for u,b in zip(urls,binaries)]
                    records.append(dict(name=phase+'-iam-two-waiters',policies=policies))
                    if phase=='missing':
                        mutate("""UPDATE policy SET payload='{}'""")
                mutate("""UPDATE policy SET payload='{"bindings":[{"role":"roles/workspaceAdmin","members":["users/a@example.com"]}]}'""")
                check('preferred-invite-keeps-admin',preferred='solo',unchanged=True)
                mutate("""UPDATE policy SET payload='{"bindings":[{"role":"roles/workspaceAdmin","members":["users/a@example.com","users/b@example.com"],"condition":{"expression":"false"}},{"role":"roles/workspaceMember","members":["users/c@example.com"]}]}'""")
                check('conditional-nonmember',preferred='solo')
                mutate("""CREATE FUNCTION reject_join() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic join failure'; END $$;
                CREATE TRIGGER reject_join BEFORE UPDATE ON policy FOR EACH ROW EXECUTE FUNCTION reject_join()""")
                check('iam-rollback',email='other@example.com',code='internal')
                mutate('DROP TRIGGER reject_join ON policy')
                clear()
                mutate("INSERT INTO workspace(resource_id,deleted) VALUES('old',TRUE)")
                check('only-deleted',create=True)
                smtp={'from':'a@example.com','type':'SMTP','smtp':{'host':'example.com','port':2525,'encryption':'STARTTLS'}}
                for name,config in [('valid',smtp),('missing-from',dict(smtp,**{'from':''})),('missing-type',dict(smtp,type=0)),('missing-smtp',dict(smtp,smtp=None)),('no-host',dict(smtp,smtp={'port':25})),('bad-port',dict(smtp,smtp={'host':'h','port':-1})),('unknown-field',dict(smtp,unknown=True)),('invalid-json',None)]:
                    clear()
                    check(name,saas=True,key='fixture-only',config=json.dumps(config) if config else '{',create=True)
                clear()
                mutate("""CREATE FUNCTION reject_create() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic project failure'; END $$;
                CREATE TRIGGER reject_create BEFORE INSERT ON project FOR EACH ROW EXECUTE FUNCTION reject_create()""")
                check('create-rollback',code='internal')
            finally:
                assert [p.close() for p in probes]==[0,0]
    Path('benchmarks/results/login-provision-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,cases=len(records),status='passed',services_cleaned=True),indent=2))


if __name__=='__main__':
    main()
