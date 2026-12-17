#!/usr/bin/env python3
"""Login response, session cookies, profile update and partial failures on real stores."""
import argparse
import base64
from datetime import datetime
from email.utils import parsedate_to_datetime
import hashlib
from http.cookies import SimpleCookie
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from verify_http import PIN
from verify_refresh import rows
from verify_sessions import Probe, database_pair, sql

MAIN=r'''package main
import("bufio";"context";"encoding/json";"fmt";"log/slog";"net/http";"os";"time"
"connectrpc.com/connect";"github.com/pkg/errors";"google.golang.org/protobuf/encoding/protojson"
"google.golang.org/protobuf/types/known/timestamppb"
"login-finalize/auth";"github.com/bytebase/bytebase/backend/common";"github.com/bytebase/bytebase/backend/common/log"
"github.com/bytebase/bytebase/backend/enterprise";"github.com/bytebase/bytebase/backend/component/iam"
"github.com/bytebase/bytebase/backend/store";storepb "github.com/bytebase/bytebase/backend/generated-go/store";v1pb "github.com/bytebase/bytebase/backend/generated-go/v1")
type AuthService struct{store *store.Store;licenseService *enterprise.LicenseService;iamManager *iam.Manager}
const setCookieHeader="Set-Cookie"
func main(){
 scanner:=bufio.NewScanner(os.Stdin)
 for scanner.Scan(){
  var v struct{Id int;Email,Kind,Context,Workspace,Origin,Token,Last,Changed,Source,Name,Phone,Otp string;Web,Reset bool}
  if err:=json.Unmarshal(scanner.Bytes(),&v);err!=nil{panic(err)}
  ctx:=context.WithValue(context.Background(),common.WorkspaceIDContextKey,v.Context)
  db,err:=store.New(ctx,os.Getenv("TEST_METADATA_URL"),false);if err!=nil{panic(err)}
  license,err:=enterprise.NewLicenseService(common.ReleaseModeDev,db,false,"");if err!=nil{panic(err)}
  manager,err:=iam.NewManager(db,license,false);if err!=nil{panic(err)}
  service:=&AuthService{store:db,licenseService:license,iamManager:manager}
  user:=&store.UserMessage{ID:v.Id,Email:v.Email,Name:v.Name,Phone:v.Phone,Type:storepb.PrincipalType(storepb.PrincipalType_value[v.Kind]),MFAConfig:&storepb.MFAConfig{OtpSecret:v.Otp},Profile:&storepb.UserProfile{Source:v.Source,LastLoginWorkspace:"old"}}
  if v.Last!=""{stamp,err:=time.Parse(time.RFC3339Nano,v.Last);if err!=nil{panic(err)};user.Profile.LastLoginTime=timestamppb.New(stamp)}
  if v.Changed!=""{stamp,err:=time.Parse(time.RFC3339Nano,v.Changed);if err!=nil{panic(err)};user.Profile.LastChangePasswordTime=timestamppb.New(stamp)}
  header:=http.Header{};header.Set("Origin",v.Origin)
  result,err:=service.finalizeLogin(ctx,header,v.Web,user,v.Token,v.Workspace,v.Reset)
  output:=map[string]any{}
  if err!=nil{var ce *connect.Error;if !errors.As(err,&ce){panic(err)};output["code"]=ce.Code().String();output["error"]=ce.Message()}else{
    raw,err:=protojson.Marshal(result.Msg);if err!=nil{panic(err)}
    output["response"]=json.RawMessage(raw)
    output["cookies"]=append([]string{},result.Header().Values("Set-Cookie")...)
  }
  db.Close();data,err:=json.Marshal(output);if err!=nil{panic(err)};fmt.Println(string(data))
 }
}
'''


def reference(source,go,folder):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend','go.mod'],cwd=source,check=True)
    root=source/'backend/api'
    def function(file,name):
        text=(root/'v1'/(file+'.go')).read_text()
        start=text.index('func '+name+'(')
        return text[start:text.index('\n}',start)+2]
    (folder/'auth').mkdir()
    for name in ['tokens.go','header.go']:
        shutil.copy(root/'auth'/name,folder/'auth'/name)
    constants=re.search(r'const \(.*?\n\)',(root/'auth/auth.go').read_text(),re.S)[0]
    (folder/'auth/constants.go').write_text('package auth\nimport "time"\n'+constants)
    bodies=[function('auth_service','(s *AuthService) '+n) for n in ['finalizeLogin','issueSessionCookies']]
    bodies.extend([function('user_service','convertToUser'),function('common','convertDeletedToState')])
    (folder/'main.go').write_text('\n'.join([MAIN,*bodies]))
    (folder/'go.mod').write_text(f'module login-finalize\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
    subprocess.run([go,'build','-mod=mod','-p=4','-o','reference','.'],cwd=folder,check=True)
    return folder/'reference'


def check_cookies(values,session,request,start,end):
    assert len(values)==2
    jar=SimpleCookie()
    for value in values:
        jar.load(value)
    assert list(jar)==['access-token','refresh-token']
    access,refresh=jar.values()
    assert access.value==request['token']
    assert int(start)+604800<=parsedate_to_datetime(access['expires']).timestamp()<=int(end)+604800
    assert len(base64.urlsafe_b64decode(refresh.value+'='))==32 and '=' not in refresh.value
    digest=base64.urlsafe_b64encode(hashlib.sha256(refresh.value.encode()).digest()).decode().rstrip('=')
    assert session['hash']==digest
    for c in [access,refresh]:
        assert c['path']=='/' and c['httponly'] and c['samesite']=='Strict'
        assert bool(c['secure'])==request.get('origin','').startswith('https')
    assert 604800-(end-start)-1<=int(refresh['max-age'])<=604800
    return [re.sub('Expires=[^;]*','Expires=<checked>',values[0]),re.sub('Max-Age=[0-9]+','Max-Age=<checked>',values[1].replace(refresh.value,'<checked>'))]


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--go',default='go')
    parser.add_argument('--binary',type=Path,default=Path('target/release/examples/login_workspace_probe'))
    args=parser.parse_args()
    records=[]
    with tempfile.TemporaryDirectory() as tmp:
        oracle=reference(args.source.resolve(),args.go,Path(tmp))
        with database_pair(args.source.resolve()) as urls:
            probes=[Probe(oracle,urls[0]),Probe(args.binary.resolve(),urls[1])]
            def mutate(statement):
                for u in urls:
                    sql(u,statement)
            def check(name,/,write=True,fail=None,**params):
                mutate("""DELETE FROM web_refresh_token; UPDATE principal SET profile='{"source":"prior"}'""")
                request=dict(dict(op='finalize',kind='END_USER',id=501,email='a@example.com',workspace='ws-a',last_workspace='old',token='synthetic.access.token'),**params)
                results=[]
                compared=[]
                for url,probe in zip(urls,probes):
                    start=time.time()
                    output=probe.call(request)
                    end=time.time()
                    profiles=json.loads(sql(url,"SELECT json_object_agg(email,profile) FROM principal"))
                    sessions=rows(url)
                    results.append(dict(output=output,profiles=profiles,sessions=sessions))
                    assert profiles['b@example.com']=={'source':'prior'}
                    profile=profiles['a@example.com']
                    if write:
                        assert start-0.001<=datetime.fromisoformat(profile['lastLoginTime']).timestamp()<=end+0.001
                        expected={'lastLoginWorkspace':request['workspace'],'lastLoginTime':profile['lastLoginTime']}
                        if request.get('changed'):expected['lastChangePasswordTime']=request['changed']
                        if request.get('source'):expected['source']=request['source']
                        assert profile==expected,(name,profile,expected)
                    else:
                        assert profile=={'source':'prior'},(name,profile)
                    if request.get('web') and fail!='refresh':
                        assert len(sessions)==1 and sessions[0]['email']==request['email']
                        assert start-0.001<=sessions[0]['expires_us']/1e6-604800<=end+0.001
                    else:
                        assert not sessions
                    if fail:
                        assert output['code']=='internal',(name,output)
                        if fail=='group':
                            assert output['error'].startswith('failed to convert user:'),output
                            compared.append(output['code'])
                        else:
                            compared.append(output)
                    else:
                        assert 'response' in output,(name,output)
                        if request.get('web'):
                            assert 'token' not in output['response']
                            cookies=check_cookies(output['cookies'],sessions[0],request,start,end)
                        else:
                            assert output['response']['token']==request['token'] and not output['cookies']
                            cookies=[]
                        compared.append([output['response'],cookies])
                assert compared[0]==compared[1],(name,compared)
                records.append(dict(name=name,request=request,go=results[0],rust=results[1]))
            try:
                mutate("""UPDATE principal SET id=501 WHERE email='a@example.com';
                INSERT INTO workspace(resource_id) VALUES('ws-a'),('ws-b');
                INSERT INTO user_group(id,workspace,email,name,payload) VALUES
                ('z','ws-a','z@example.com','Z','{"members":[{"member":"users/a@example.com"},{"member":"users/a@example.com"}]}'),
                ('a','ws-a','a-group@example.com','A','{"members":[{"member":"users/a@example.com"}]}'),
                ('id-no-email','ws-a',NULL,'ID','{"members":[{"member":"users/a@example.com"}]}'),
                ('other','ws-b',NULL,'Other','{"members":[{"member":"users/a@example.com"}]}')""")
                check('cli')
                check('web-no-context',web=True)
                check('web-https',web=True,origin='https://example.com',reset=True,context='ws-a',name='Test User',phone='+123',otp='fixture',last='2022-01-01T00:00:00Z',changed='2021-01-01T00:00:00.123Z',source='SCIM')
                check('different-context',web=True,origin='http://example.com',context='ws-b')
                check('service-account',kind='SERVICE_ACCOUNT',email='a@service.bytebase.com',write=False)
                check('missing-principal-nonfatal',web=True,id=999,write=False)
                mutate("""CREATE FUNCTION fail_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic failure'; END $$;
                CREATE TRIGGER reject_profile BEFORE UPDATE ON principal FOR EACH ROW WHEN (NEW.profile ? 'lastLoginTime') EXECUTE FUNCTION fail_write()""")
                check('profile-write-nonfatal',write=False,web=True)
                mutate('DROP TRIGGER reject_profile ON principal; CREATE TRIGGER reject_refresh BEFORE INSERT ON web_refresh_token FOR EACH ROW EXECUTE FUNCTION fail_write()')
                check('refresh-error-before-profile',write=False,web=True,fail='refresh')
                check('cli-ignores-refresh-error')
                mutate("""DROP TRIGGER reject_refresh ON web_refresh_token;
                UPDATE user_group SET payload='{"members":1}' WHERE id='z'""")
                check('conversion-error-after-writes',web=True,context='ws-a',fail='group')
                check('conversion-error-cli',context='ws-a',fail='group')
                check('broken-other-workspace',context='ws-b')
            finally:
                assert [p.close() for p in probes]==[0,0]
    Path('benchmarks/results/login-finalize-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,cases=len(records),group_parser_diagnostics=2,status='passed',services_cleaned=True),indent=2))


if __name__=='__main__':
    main()
