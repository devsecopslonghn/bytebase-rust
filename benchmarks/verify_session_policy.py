#!/usr/bin/env python3
"""Exercise signed licensing/session policy against unchanged source bodies and real Go Store."""
import argparse
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from verify_sessions import database_pair,sql,Probe
from verify_http import PIN

MAIN=r'''package main
import("bufio";"context";"crypto/rand";"crypto/rsa";"crypto/x509";"encoding/json";"encoding/pem";"fmt";"os";"time";"github.com/golang-jwt/jwt/v5";"github.com/bytebase/bytebase/backend/common";"github.com/bytebase/bytebase/backend/store";v1pb "github.com/bytebase/bytebase/backend/generated-go/v1")
var fixtureNow time.Time
func fixtures(root string) {
key,err:=rsa.GenerateKey(rand.Reader,2048);if err!=nil{panic(err)};public,err:=x509.MarshalPKIXPublicKey(&key.PublicKey);if err!=nil{panic(err)}
if err:=os.WriteFile(root+"/fixture.pub.pem",pem.EncodeToMemory(&pem.Block{Type:"PUBLIC KEY",Bytes:public}),0600);err!=nil{panic(err)}
now:=time.Now().Unix();base:=jwt.MapClaims{"iss":"bytebase","aud":[]string{"bb.license"},"nbf":now-60,"exp":now+3600,"iat":now,"plan":"ENTERPRISE","workspaceId":"ws-a","instanceCount":3,"instance":10,"seat":7,"ha":true,"orgName":"Synthetic fixture"}
cases:=[]map[string]any{}
add:=func(name string,patch map[string]any,alg jwt.SigningMethod,kid any){claims:=jwt.MapClaims{};for k,v:=range base{claims[k]=v};for k,v:=range patch{if v==nil{delete(claims,k)}else{claims[k]=v}};token:=jwt.NewWithClaims(alg,claims);token.Header["kid"]=kid;var signingKey any=key;if alg==jwt.SigningMethodHS256{signingKey=[]byte("synthetic")};encoded,err:=token.SignedString(signingKey);if err!=nil{panic(err)};cases=append(cases,map[string]any{"name":name,"license":encoded})}
for _,alg:=range []jwt.SigningMethod{jwt.SigningMethodRS256,jwt.SigningMethodRS384,jwt.SigningMethodRS512}{add(alg.Alg(),nil,alg,"v1")}
for _,plan:=range []string{"FREE","TEAM","ENTERPRISE","PLAN_TYPE_UNSPECIFIED","UNKNOWN"}{add("plan-"+plan,map[string]any{"plan":plan},jwt.SigningMethodRS256,"v1")}
add("missing-exp",map[string]any{"exp":nil},jwt.SigningMethodRS256,"v1");add("expired",map[string]any{"exp":now-60},jwt.SigningMethodRS256,"v1");add("epoch-exp",map[string]any{"exp":0},jwt.SigningMethodRS256,"v1");add("go-zero-exp",map[string]any{"exp":-62135596800},jwt.SigningMethodRS256,"v1")
add("future-nbf",map[string]any{"nbf":now+3600},jwt.SigningMethodRS256,"v1");add("future-iat",map[string]any{"iat":now+3600},jwt.SigningMethodRS256,"v1")
add("wrong-iss",map[string]any{"iss":"other"},jwt.SigningMethodRS256,"v1");add("wrong-aud",map[string]any{"aud":[]string{"other"}},jwt.SigningMethodRS256,"v1");add("string-aud",map[string]any{"aud":"bb.license"},jwt.SigningMethodRS256,"v1")
add("wrong-workspace",map[string]any{"workspaceId":"ws-b"},jwt.SigningMethodRS256,"v1");add("trial-other-workspace",map[string]any{"workspaceId":"ws-b","trialing":true},jwt.SigningMethodRS256,"v1");add("team-other-workspace",map[string]any{"plan":"TEAM","workspaceId":"ws-b"},jwt.SigningMethodRS256,"v1")
add("bad-kid",nil,jwt.SigningMethodRS256,"other");add("numeric-kid",nil,jwt.SigningMethodRS256,1);add("hmac",nil,jwt.SigningMethodHS256,"v1");add("pss",nil,jwt.SigningMethodPS256,"v1")
add("bad-int",map[string]any{"seat":1.5},jwt.SigningMethodRS256,"v1");add("int32-overflow",map[string]any{"seat":int64(1)<<33|7},jwt.SigningMethodRS256,"v1");add("bad-bool",map[string]any{"trialing":"true"},jwt.SigningMethodRS256,"v1");add("bad-date",map[string]any{"iat":"bad"},jwt.SigningMethodRS256,"v1")
cases=append(cases,map[string]any{"name":"no-license","license":""},map[string]any{"name":"invalid-token","license":"not.jwt"})
b,err:=json.Marshal(cases);if err!=nil{panic(err)};os.Stdout.Write(b)
}
func main(){if len(os.Args)>1{fixtures(os.Args[1]);return};scanner:=bufio.NewScanner(os.Stdin);for scanner.Scan(){var v map[string]json.RawMessage;if err:=json.Unmarshal(scanner.Bytes(),&v);err!=nil{panic(err)};str:=func(k string)string{var text string;json.Unmarshal(v[k],&text);return text};var ns int64;json.Unmarshal(v["now_ns"],&ns);fixtureNow=time.Unix(0,ns)
ctx:=context.Background();stores,err:=store.New(ctx,os.Getenv("TEST_METADATA_URL"),false);if err!=nil{panic(err)}
license,err:=NewLicenseService(common.ReleaseModeDev,stores,false,"");if err!=nil{panic(err)};public,err:=os.ReadFile(os.Getenv("TEST_LICENSE_PUBLIC_KEY"));if err!=nil{panic(err)};license.config.PublicKey,err=jwt.ParseRSAPublicKeyFromPEM(public);if err!=nil{panic(err)}
workspace:=str("workspace");sub:=license.LoadEffectiveSubscription(ctx,workspace);var expiry any;if sub.ExpiresTime!=nil{expiry=float64(sub.ExpiresTime.AsTime().Unix())}
access:=GetAccessTokenDuration(ctx,stores,license,workspace);refresh:=GetRefreshTokenDuration(ctx,stores,license,workspace)
var rawDuration int64=refresh.Nanoseconds();if len(v["cookie_duration_ns"])>0{json.Unmarshal(v["cookie_duration_ns"],&rawDuration)}
result:=map[string]any{"subscription":map[string]any{"plan":sub.Plan.String(),"active_instances":sub.ActiveInstances,"instances":sub.Instances,"seats":sub.Seats,"expires":expiry,"trialing":sub.Trialing,"org_name":sub.OrgName,"ha":sub.Ha},"durations":map[string]any{"access_ns":access.Nanoseconds(),"refresh_ns":refresh.Nanoseconds()},"features":map[string]any{"control":license.IsFeatureEnabled(ctx,workspace,v1pb.PlanFeature_FEATURE_TOKEN_DURATION_CONTROL)==nil,"password":license.IsFeatureEnabled(ctx,workspace,v1pb.PlanFeature_FEATURE_PASSWORD_RESTRICTIONS)==nil,"iam":license.IsFeatureEnabled(ctx,workspace,v1pb.PlanFeature_FEATURE_IAM)==nil},"access_cookie":GetTokenCookie(ctx,stores,license,workspace,str("origin"),str("token")).String(),"refresh_cookie":GetRefreshTokenCookie(str("origin"),str("token"),time.Duration(rawDuration)).String()}
stores.Close();b,err:=json.Marshal(result);if err!=nil{panic(err)};fmt.Println(string(b))}}
'''

def go_reference(source,go,temp):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/enterprise','backend/api/auth/header.go','backend/store/setting.go'],cwd=source,check=True)
    original=(source/'backend/enterprise/license.go').read_text().replace('package enterprise','package main',1)
    (temp/'license.go').write_text(original)
    shutil.copytree(source/'backend/enterprise/keys',temp/'keys');shutil.copy(source/'backend/enterprise/plan.yaml',temp/'plan.yaml')
    header=(source/'backend/api/auth/header.go').read_text()
    body=header[header.index('func GetTokenCookie('):header.index('// GetRefreshTokenFromCookie')]
    body=body.replace('enterprise.LicenseService','LicenseService').replace('time.Now()','fixtureNow')
    constants='const (AccessTokenCookieName="access-token";RefreshTokenCookieName="refresh-token";DefaultAccessTokenDuration=time.Hour;DefaultRefreshTokenDuration=7*24*time.Hour)\n'
    (temp/'headers.go').write_text('package main\nimport("context";"net/http";"strings";"time";"github.com/bytebase/bytebase/backend/store";v1pb "github.com/bytebase/bytebase/backend/generated-go/v1")\n'+constants+body)
    (temp/'main.go').write_text(MAIN)
    (temp/'go.mod').write_text(f'module policy-reference\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
    subprocess.run([go,'build','-mod=mod','-p=4','-o',str(temp/'reference'),'.'],cwd=temp,check=True)
    return temp/'reference'

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--source',type=Path,required=True);parser.add_argument('--go',default='go');parser.add_argument('--binary',type=Path,default=Path('target/debug/examples/session_policy_probe'));args=parser.parse_args()
    records=[]
    with tempfile.TemporaryDirectory(prefix='bytebase-session-policy-') as folder:
        root=Path(folder);oracle=go_reference(args.source.resolve(),args.go,root)
        fixtures=json.loads(subprocess.check_output([str(oracle),str(root)],text=True));key=root/'fixture.pub.pem'
        parts=fixtures[0]['license'].split('.')
        fixtures.append(dict(name='wrong-signature',license='.'.join(parts[:2]+[('A' if parts[2][0]!='A' else 'B')+parts[2][1:]])))
        claims=json.loads(base64.urlsafe_b64decode(parts[1]+'='*(-len(parts[1])%4)));claims['seat']=99
        payload=base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=')
        fixtures.append(dict(name='tampered-payload',license='.'.join([parts[0],payload,parts[2]])))
        with database_pair(args.source.resolve()) as urls:
            probes=[];old=os.environ.get('TEST_LICENSE_PUBLIC_KEY');os.environ['TEST_LICENSE_PUBLIC_KEY']=str(key)
            try:
                for url in urls:sql(url,"INSERT INTO workspace(resource_id) VALUES ('ws-a'),('ws-b')")
                probes=[Probe(oracle,urls[0]),Probe(args.binary.resolve(),urls[1])]
                def settings(license,profile,workspace='ws-a'):
                    for url in urls:
                        sql(url,f"DELETE FROM setting WHERE workspace='{workspace}'")
                        system=json.dumps(dict(license=license)).replace("'","''")
                        sql(url,f"INSERT INTO setting(workspace,name,value) VALUES ('{workspace}','SYSTEM','{system}')")
                        if profile is not None:
                            encoded=json.dumps(profile).replace("'","''")
                            sql(url,f"INSERT INTO setting(workspace,name,value) VALUES ('{workspace}','WORKSPACE_PROFILE','{encoded}')")
                def compare(name,request):
                    outputs=[p.call(request) for p in probes];assert outputs[0]==outputs[1],(name,request,outputs)
                    records.append(dict(name=name,request=request,go=outputs[0],rust=outputs[1]))
                    return outputs[0]
                profile=dict(accessTokenDuration='1800s',refreshTokenDuration='7200s',passwordRestriction=dict(passwordRotation='3600s'))
                now_ns=time.time_ns();request=dict(workspace='ws-a',now_ns=now_ns,origin='https://example.com',token='synthetic.token')
                for fixture in fixtures:
                    settings(fixture['license'],profile);compare(fixture['name'],request)
                valid=fixtures[0]['license']
                for profile_case in [None,{},dict(access_token_duration='2.5s',refresh_token_duration='8.25s'),dict(accessTokenDuration='0.5s',refreshTokenDuration='0.9s'),dict(accessTokenDuration='-1s',refreshTokenDuration='0s'),dict(refreshTokenDuration='10s',passwordRestriction=dict(passwordRotation='20s')),dict(accessTokenDuration='315576000000s',refreshTokenDuration='315576000000s'),dict(accessTokenDuration='invalid'),dict(passwordRestriction=42)]:
                    settings(valid,profile_case);compare('profile-'+str(profile_case),request)
                settings(valid,profile)
                for origin in ['','http://example.com','https://example.com','httpsx','HTTPS://example.com']:
                    for duration in [0,-1,-1_000_000_000,999_999_999,1_999_999_999]:compare('cookie-duration',dict(request,origin=origin,cookie_duration_ns=duration))
                compare('clear-cookies',dict(request,token=''))
                compare('empty-workspace',dict(request,workspace=''))
                settings('',{},workspace='ws-b');compare('workspace-scope',dict(request,workspace='ws-b'))
                settings(valid,profile,workspace='ws-b');compare('wrong-bound-workspace',dict(request,workspace='ws-b'))
                trial=next(f['license'] for f in fixtures if f['name']=='trial-other-workspace')
                settings(trial,dict(accessTokenDuration='12s',refreshTokenDuration='25s'),workspace='ws-b')
                assert all(sql(url,"SELECT count(*) FROM setting WHERE name='WORKSPACE_PROFILE'")=='2' for url in urls)
                scoped=compare('scoped-paid-profile',dict(request,workspace='ws-b'))
                assert scoped['durations']==dict(access_ns=12000000000,refresh_ns=25000000000),scoped
                scoped=compare('other-profile-unchanged',request)
                assert scoped['durations']==dict(access_ns=1800000000000,refresh_ns=3600000000000),scoped
                for url in urls:sql(url,"UPDATE setting SET value='{\"license\":42}' WHERE name='SYSTEM' AND workspace='ws-a'")
                malformed=compare('malformed-system-setting',request);assert malformed['subscription']['plan']=='FREE'
                settings(valid,profile)
                for url in urls:sql(url,"ALTER TABLE setting RENAME TO hidden_setting")
                try:compare('setting-database-error',request)
                finally:
                    for url in urls:sql(url,"ALTER TABLE hidden_setting RENAME TO setting")
            finally:
                codes=[p.close() for p in probes]
                if old is None:os.environ.pop('TEST_LICENSE_PUBLIC_KEY',None)
                else:os.environ['TEST_LICENSE_PUBLIC_KEY']=old
                assert all(code==0 for code in codes),codes
    Path('benchmarks/results/session-policy-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,cases=len(records),rsa_fixture_key_bits=2048,private_key_committed=False,services_cleaned=True,status='passed'),indent=2))
if __name__=='__main__':main()
