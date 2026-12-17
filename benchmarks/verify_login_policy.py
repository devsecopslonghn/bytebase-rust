#!/usr/bin/env python3
"""Real Go account restrictions, license feature gates and MFA challenge vs Rust."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from unittest.mock import patch
from verify_http import PIN
from verify_session_policy import MAIN
from verify_sessions import Probe, database_pair, sql
from verify_tokens import b64, decoded, SECRET

ADAPTER=r'''
var input struct{Saas,Deleted,Second,Idp,Password,EmailCode,Issue bool;Config,Kind,Email,Otp,Method,Last,Changed string;Created int64}
if err:=json.Unmarshal(scanner.Bytes(),&input);err!=nil{panic(err)}
os.Setenv("EMAIL_CONFIG",input.Config)
s:=&AuthService{store:stores,licenseService:license,profile:&config.Profile{SaaS:input.Saas},secret:"synthetic-test-key"}
user:=&store.UserMessage{Email:input.Email,MemberDeleted:input.Deleted,Type:storepb.PrincipalType(storepb.PrincipalType_value[input.Kind]),MFAConfig:&storepb.MFAConfig{OtpSecret:input.Otp}}
user.Profile=&storepb.UserProfile{}
user.CreatedAt=time.Unix(input.Created,0)
for name,val:=range map[string]string{"last":input.Last,"changed":input.Changed}{
 if val==""{continue};stamp,err:=time.Parse(time.RFC3339Nano,val);if err!=nil{panic(err)}
 if name=="last"{user.Profile.LastLoginTime=timestamppb.New(stamp)}else{user.Profile.LastChangePasswordTime=timestamppb.New(stamp)}
}
req:=&v1pb.LoginRequest{}
if input.Second{req.MfaTempToken=new("fixture")}
if input.Password{req.Password="fixture"}
if input.Idp{req.IdpName="fixture"}
if input.EmailCode{req.EmailCode=new("fixture")}
restriction,err:=s.validateLoginPermissions(ctx,user,str("workspace"),req)
var token *string
if err==nil{
 var response *connect.Response[v1pb.LoginResponse]
 response,err=s.checkMFARequired(ctx,user,str("workspace"),input.Second,loginAuthMethodFromRequest(req))
 if response!=nil{token=response.Msg.MfaTempToken}
}
result:=map[string]any{"restriction":nil,"token":token}
if err!=nil{
 msg:=err.Error();var ce *connect.Error;if errors.As(err,&ce){msg=ce.Message()}
 result=map[string]any{"code":connect.CodeOf(err).String(),"error":msg}
}else if restriction!=nil{
 data,err:=protojson.Marshal(restriction.PasswordRestriction);if err!=nil{panic(err)}
 var password any;if restriction.PasswordRestriction!=nil{password=json.RawMessage(data)}
 result["restriction"]=map[string]any{"disallowSignup":restriction.DisallowSignup,"disallowPasswordSignin":restriction.DisallowPasswordSignin,"allowEmailCodeSignin":restriction.AllowEmailCodeSignin,"passwordResetEnabled":restriction.PasswordResetEnabled,"passwordRestriction":password}
}
if err==nil && token==nil && input.Issue{
 access,err:=s.generateLoginToken(ctx,user,str("workspace"));if err!=nil{panic(err)}
 result["access"]=access
 result["reset"]=loginAuthMethod(input.Method).requiresPasswordReset() && s.needResetPassword(ctx,user,str("workspace"),restriction)
}
stores.Close();b,err:=json.Marshal(result);if err!=nil{panic(err)};fmt.Println(string(b))}}
type AuthService struct{store *store.Store;licenseService *LicenseService;profile *config.Profile;secret string}
'''


def reference(source,go,folder):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend','go.mod'],cwd=source,check=True)
    root=source/'backend'
    api=root/'api/v1'
    def function(file,name):
        text=(api/(file+'.go')).read_text()
        start=text.index('func '+name+'(')
        return text[start:text.index('\n}',start)+2]
    license_source=(root/'enterprise/license.go').read_text()
    (folder/'license.go').write_text(license_source.replace('package enterprise','package main',1))
    shutil.copytree(root/'enterprise/keys',folder/'keys')
    shutil.copy(root/'enterprise/plan.yaml',folder/'plan.yaml')
    (folder/'auth').mkdir()
    shutil.copy(root/'api/auth/tokens.go',folder/'auth/tokens.go')
    constants=re.search(r'const \(.*?\n\)',(root/'api/auth/auth.go').read_text(),re.S)[0]
    (folder/'auth/constants.go').write_text('package auth\nimport "time"\n'+constants)
    auth=(api/'auth_service.go').read_text()
    method=auth[auth.index('type loginAuthMethod string'):auth.index('func loginAuthMethodFromMFATempToken')]
    duration='const '+re.search('mfaTempTokenDuration = .*',auth)[0]
    main=MAIN.split('workspace:=str("workspace")')[0].replace('import(','''import("log/slog";"github.com/bytebase/bytebase/backend/common/log";"google.golang.org/protobuf/types/known/timestamppb";"login-policy-reference/auth";"strings";"github.com/pkg/errors";"connectrpc.com/connect";"google.golang.org/protobuf/encoding/protojson";"github.com/bytebase/bytebase/backend/component/config";storepb "github.com/bytebase/bytebase/backend/generated-go/store";''',1)
    bodies=[function('auth_service',name) for name in ['getAccountRestriction','(s *AuthService) validateLoginPermissions','(s *AuthService) checkMFARequired']]
    bodies.extend([function('user_service','validateEmailWithDomains'),function('user_service','validateEndUserEmail'),function('auth_service_email_code','resolvePreLoginEmailSetting'),function('actuator_service','convertToV1PasswordRestriction')])
    bodies.extend([function('auth_service',name) for name in ['(s *AuthService) generateLoginToken','(s *AuthService) needResetPassword','(m loginAuthMethod) requiresPasswordReset']])
    bodies.append(function('user_service','countUsersInIamPolicy'))
    header=(root/'api/auth/header.go').read_text()
    start=header.index('func GetAccessTokenDuration(')
    bodies.append(header[start:header.index('\n}',start)+2].replace('DefaultAccessTokenDuration','auth.DefaultAccessTokenDuration'))
    code='\n'.join([main,ADAPTER,method,duration,*bodies])
    (folder/'main.go').write_text(code.replace('enterprise.LicenseService','LicenseService').replace('auth.GetAccessTokenDuration','GetAccessTokenDuration'))
    (folder/'go.mod').write_text(f'module login-policy-reference\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
    subprocess.run([go,'build','-mod=mod','-p=4','-o','reference','.'],cwd=folder,check=True)
    return folder/'reference'


def normalized(output,request,started):
    result=output.copy()
    if result.get('token'):
        head,payload,sig=result['token'].split('.')
        assert decoded(head)==dict(alg='HS256',typ='JWT',kid='v1')
        assert hmac.compare_digest(sig,b64(hmac.new(SECRET.encode(),f'{head}.{payload}'.encode(),hashlib.sha256).digest()))
        claims=decoded(payload)
        iat=claims.pop('iat')
        assert started<=iat<=int(time.time())
        assert claims.pop('exp')-iat in (299,300)
        method='idp' if request.get('idp') else 'email_code' if request.get('emailCode') else 'password'
        assert claims==dict(iss='bytebase',sub=request['email'],aud=['bb.user.mfa-temp'],login_method=method)
        result['token']=claims
    if result.get('access'):
        head,payload,sig=result['access'].split('.')
        assert decoded(head)==dict(alg='HS256',typ='JWT',kid='v1')
        assert hmac.compare_digest(sig,b64(hmac.new(SECRET.encode(),f'{head}.{payload}'.encode(),hashlib.sha256).digest()))
        claims=decoded(payload)
        iat=claims.pop('iat')
        assert started<=iat<=int(time.time())
        duration=claims.pop('exp')-iat
        assert duration in [request['ttl']-1,request['ttl']],(duration,request)
        assert claims==dict(iss='bytebase',sub=request['email'],aud=['bb.user.access'],workspace_id=request['workspace'])
        result['access']=claims
    return result


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--go',default='go')
    parser.add_argument('--binary',type=Path,default=Path('target/release/examples/login_workspace_probe'))
    args=parser.parse_args()
    records=[]
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        oracle=reference(args.source.resolve(),args.go,root)
        fixtures=json.loads(subprocess.check_output([oracle,root],text=True))
        licenses={item['name']:item['license'] for item in fixtures}
        with database_pair(args.source.resolve()) as urls,patch.dict(os.environ,TEST_LICENSE_PUBLIC_KEY=str(root/'fixture.pub.pem')):
            probes=[Probe(oracle,urls[0]),Probe(args.binary.resolve(),urls[1])]
            def mutate(statement):
                for u in urls:
                    sql(u,statement)
            def setup(plan,profile,email=None):
                mutate("DELETE FROM setting")
                for key,value in [('SYSTEM',dict(license=licenses[plan])),('WORKSPACE_PROFILE',profile),('EMAIL',email)]:
                    if value is not None:
                        encoded=json.dumps(value).replace("'","''")
                        mutate(f"INSERT INTO setting(workspace,name,value) VALUES('ws-a','{key}','{encoded}')")
                return dict(plan=plan,profile=profile,email=email)
            def check(name,diagnostic=None,**kwargs):
                request=dict(dict(op='policy',kind='END_USER',email='a@example.com',workspace='ws-a'),**kwargs)
                started=int(time.time())
                values=[p.call(request) for p in probes]
                a,b=[normalized(v,request,started) for v in values]
                if diagnostic:
                    assert a['code']==b['code'] and all(v['error'].startswith(diagnostic) for v in values),(name,values)
                else:
                    assert a==b,(name,request,a,b)
                records.append(dict(name=name,settings=settings.copy(),request=request,go=values[0],rust=values[1],diagnostic_prefix=diagnostic))
            try:
                mutate("INSERT INTO workspace(resource_id) VALUES('ws-a'),('ws-b')")
                profile=dict(disallowSignup=True,disallowPasswordSignin=True,allowEmailCodeSignin=True,enforceIdentityDomain=True,domains=['example.com'],passwordRestriction=dict(minLength=14,requireNumber=True,requireLetter=True,requireUppercaseLetter=True,requireSpecialCharacter=True,requireResetPasswordForFirstLogin=True,passwordRotation='10.5s'))
                for plan in ['no-license','plan-FREE','plan-TEAM','plan-ENTERPRISE','expired','invalid-token']:
                    settings=setup(plan,profile,{})
                    for label,factors in [('password',dict(password=True)),('code',dict(emailCode=True)),('idp',dict(idp=True,password=True,emailCode=True)),('other-domain',dict(email='a@other.com')),('subdomain',dict(email='a@sub.example.com')),('second',dict(second=True,password=True)),('saas',dict(saas=True,password=True)),('saas-code',dict(saas=True,emailCode=True)),('sa',dict(kind='SERVICE_ACCOUNT',email='a@service.bytebase.com')),('deleted',dict(deleted=True,second=True))]:
                        check(plan+'-'+label,otp='synthetic',**factors)
                    check(plan+'-without-otp',idp=True)
                settings=setup('plan-ENTERPRISE',dict(profile,disallowPasswordSignin=False,enforceIdentityDomain=False))
                check('unenforced',email='a@other.com',password=True,otp='synthetic')
                check('no-email-setting',emailCode=True)
                check('saas-no-email-setting',saas=True,emailCode=True)
                check('different-workspace',workspace='ws-b')
                for address in ['invalid','a@service.bytebase.com','a@p.service.bytebase.com','a@workload.bytebase.com','a@p.workload.bytebase.com','A@example.com']:
                    check('reserved-or-invalid',email=address)
                settings=setup('plan-ENTERPRISE',{}, {})
                check('nil-password-policy')
                check('disabled-code',emailCode=True)
                check('empty-workspace',workspace='')
                check('deployment-email',workspace='',config='{}',saas=True,emailCode=True)
                check('bad-deployment-email',workspace='',config='{',diagnostic='failed to parse EMAIL_CONFIG:')
                settings=setup('plan-ENTERPRISE',None)
                check('missing-profile')
                check('completion-skips-profile',second=True)
                settings=setup('plan-ENTERPRISE',dict(disallowSignup='bad'))
                check('malformed-profile',diagnostic='failed to find profile setting for workspace ws-a: failed to get setting WORKSPACE_PROFILE: failed to unmarshal setting WORKSPACE_PROFILE:')
                settings=setup('plan-ENTERPRISE',{},dict(smtp=dict(port='bad')))
                check('malformed-email',diagnostic='failed to load email setting: failed to unmarshal setting EMAIL:')
                reset_profile=dict(accessTokenDuration="123s",passwordRestriction=dict(requireResetPasswordForFirstLogin=True,passwordRotation='20s'))
                settings=setup('plan-ENTERPRISE',reset_profile)
                def iam(members):
                    payload={'bindings':[dict(role='roles/workspaceAdmin',members=members)]}
                    settings['iam']=payload
                    mutate(f"""DELETE FROM policy;INSERT INTO policy(workspace,resource_type,resource,type,payload)
                    VALUES('ws-a','WORKSPACE','workspaces/ws-a','IAM','{json.dumps(payload)}')""")
                def issue(name,expected,**kwargs):
                    params=dict(dict(method='password',password=True,ttl=123),**kwargs)
                    check(name,issue=True,**params)
                    assert records[-1]['go'].get('reset') is expected,(name,records[-1]['go'])
                first='users/a@example.com'
                second='users/b@example.com'
                mutate("DELETE FROM principal; INSERT INTO principal(email,name,password_hash) VALUES('a@example.com','A','fixture')")
                issue('no-iam',False)
                iam([first])
                issue('single-admin',False)
                iam([first,'users/A@EXAMPLE.COM','serviceAccounts/b','workloadIdentities/w'])
                issue('case-folded-dedup',False)
                iam([first,second])
                issue('pending-invite-counts',True)
                issue('mfa-password-reloads',True,second=True,password=False)
                issue('mfa-idp',False,second=True,password=False,method='idp')
                issue('mfa-code',False,second=True,password=False,method='email_code')
                issue('idp',False,method='idp',password=False,idp=True)
                issue('sa-fixed-duration',False,kind='SERVICE_ACCOUNT',ttl=3600)
                mutate("INSERT INTO principal(email,name,password_hash,deleted) VALUES('b@example.com','B','fixture',TRUE)")
                issue('deleted-seat',False)
                iam(['allUsers'])
                issue('all-users-deleted',False)
                mutate("UPDATE principal SET deleted=FALSE")
                issue('all-users-active',True)
                mutate("""INSERT INTO user_group(id,workspace,email,name,payload) VALUES
                ('team','ws-a','team@example.com','Team','{"members":[{"member":"users/B@example.com"}]}'),
                ('other','ws-b','team@example.com','Other','{}'),
                ('legacy@example.com','ws-a',NULL,'Legacy','{"members":[{"member":"users/B@example.com"}]}')""")
                for group,expected in [('team',True),('team@example.com',True),('legacy@example.com',True),('other',False),('unknown',False)]:
                    iam([first,'groups/'+group])
                    issue('group-'+group,expected)
                iam([first,second])
                mutate("""UPDATE principal SET profile='{"lastLoginTime":"broken"}' WHERE email='b@example.com'""")
                issue('malformed-count-fallback',False)
                mutate("UPDATE principal SET profile='{}'")
                last='2023-01-01T00:00:00Z'
                future='2100-01-01T00:00:00.123456789Z'
                issue('expired-created',True,last=last)
                issue('future-created',False,last=last,created=4102444800)
                issue('changed-overrides-created',False,last=last,changed=future)
                issue('expired-changed',True,last=last,changed=last,created=4102444800)
                settings=setup('plan-ENTERPRISE',dict(passwordRestriction=dict(passwordRotation='0s')))
                issue('first-skips-rotation',False,ttl=3600)
                issue('zero-rotation',True,last=last,ttl=3600)
                settings=setup('no-license',reset_profile)
                issue('free-plan',False,ttl=3600)
                settings=setup('plan-ENTERPRISE',None)
                issue('mfa-reload-error',False,second=True,ttl=3600)
                assert any(r['go'].get('token') for r in records)
            finally:
                assert [p.close() for p in probes]==[0,0]
    Path('benchmarks/results/login-policy-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,cases=len(records),access_tokens=sum(bool(r['go'].get('access')) for r in records),challenges=sum(bool(r['go'].get('token')) for r in records),parser_diagnostics=sum(bool(r['diagnostic_prefix']) for r in records),status='passed',services_cleaned=True),indent=2))


if __name__=='__main__':
    main()
