#!/usr/bin/env python3
"""Bidirectional token interoperability using pinned source functions, not a fake oracle."""
import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
from verify_http import PIN

SECRET = 'synthetic-test-key'

def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip('=')

def decoded(part):
    return json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))

def signed(claims, header=None, secret=SECRET):
    head = b64(json.dumps(header or dict(alg='HS256',kid='v1',typ='JWT')).encode())
    payload = b64(json.dumps(claims).encode())
    message = f'{head}.{payload}'
    return message + '.' + b64(hmac.new(secret.encode(),message.encode(),hashlib.sha256).digest())

def go_reference(source, go, temp):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip() == PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/api/auth/tokens.go','backend/api/auth/auth.go'],cwd=source,check=True)
    tokens = (source/'backend/api/auth/tokens.go').read_text().replace('package auth','package main',1)
    tokens = tokens.replace('"github.com/bytebase/bytebase/backend/common"','').replace('common.FederatedIdentity','FederatedIdentity')
    (temp/'tokens.go').write_text(tokens)
    auth = (source/'backend/api/auth/auth.go').read_text()
    constants = re.search(r'const \(.*?\n\)',auth,re.S)[0]
    start = auth.index('func GetUserEmailAndLoginMethodFromMFATempToken(')
    end = auth.index('\n// AuthenticateToken',start)
    mfa = auth[start:end]
    provenance = auth[auth.index('func isMCPProvenance('):auth.index('// authenticate is the shared')]
    auth_start = auth.index('func (in *APIAuthInterceptor) authenticate(')
    auth_end = auth.index('\n\tuser, err := resolvePrincipal', auth_start)
    verification = auth[auth.index('\tclaims := &claimsMessage{}', auth_start):auth_end]
    verification = verification.replace('in.secret','secret').replace('return nil, nil,','return nil,')
    access = 'func verifyAccess(accessTokenStr, secret string) (*claimsMessage,error) {\n' + verification + '\nreturn claims,nil\n}\n' 
    (temp/'main.go').write_text('''package main
import ("encoding/json";"bufio";"os";"fmt";"time";"slices";"errors";"log/slog";"strings";"github.com/golang-jwt/jwt/v5";"connectrpc.com/connect";errs "github.com/pkg/errors")
type FederatedIdentity struct { Issuer, Subject string }
''' + constants + '\n' + mfa + '\n' + provenance + '\n' + access + '''
func audienceContains(a jwt.ClaimStrings, s string) bool { return slices.Contains(a,s) }
func run(v map[string]json.RawMessage) any {
str := func(k string) string { var s string; json.Unmarshal(v[k], &s); return s }
var d int64; json.Unmarshal(v["duration"], &d)
secret := str("secret")
switch str("op") {
case "hash": return map[string]any{"hash":HashToken(str("token"))}
case "mint":
var token string; var err error
duration := time.Duration(d)*time.Second
switch str("kind") {
case "api": token,err=GenerateAPIToken(str("subject"),str("workspace"),secret)
case "mfa": token,err=GenerateMFATempTokenWithLoginMethod(str("subject"),str("login_method"),secret,duration)
case "workload": token,err=GenerateWorkloadIdentityToken(str("subject"),str("workspace"),FederatedIdentity{Issuer:str("actor_issuer"),Subject:str("actor_subject")},secret)
case "oauth2": token,err=GenerateOAuth2AccessToken(str("subject"),str("client_id"),str("workspace"),str("audience"),str("scope"),secret,duration)
default: token,err=GenerateAccessToken(str("subject"),str("workspace"),secret,duration)
}
if err != nil { return map[string]any{"error":true} }; return map[string]any{"token":token}
case "extract":
c,err:=ExtractClaimsFromExpiredToken(str("token"),secret); if err!=nil { return map[string]any{"error":true} }
a:=[]string{}; a=append(a,c.Audience...)
return map[string]any{"subject":c.Subject,"workspace":c.WorkspaceID,"audience":a,"token_use":c.TokenUse}
case "access":
c,err:=verifyAccess(str("token"),secret);if err!=nil{return map[string]any{"error":true}}
a:=[]string{}; a=append(a,c.Audience...)
return map[string]any{"subject":c.Subject,"workspace":c.WorkspaceID,"audience":a,"token_use":c.TokenUse}
case "mfa":
email,method,err:=GetUserEmailAndLoginMethodFromMFATempToken(str("token"),secret); if err!=nil { return map[string]any{"error":true} }
return map[string]any{"subject":email,"login_method":method}
}
return nil
}
func main() { scanner:=bufio.NewScanner(os.Stdin); for scanner.Scan() { var v map[string]json.RawMessage; if err:=json.Unmarshal(scanner.Bytes(),&v);err!=nil{panic(err)}; b,err:=json.Marshal(run(v)); if err!=nil{panic(err)};fmt.Println(string(b)) } }
''')
    mod = (source/'go.mod').read_text()
    dependencies = ['github.com/golang-jwt/jwt/v5','connectrpc.com/connect','github.com/pkg/errors']
    versions = [dep+' '+re.search(re.escape(dep)+r' (\S+)',mod)[1] for dep in dependencies]
    (temp/'go.mod').write_text('module token-reference\ngo 1.27.5\nrequire (\n'+'\n'.join(versions)+'\n)\n')
    subprocess.run([go,'build','-mod=mod','-o',str(temp/'reference'),'.'],cwd=temp,check=True)
    return temp/'reference'

def call(binary, requests):
    return [json.loads(line) for line in subprocess.check_output([str(binary)],input=''.join(json.dumps(v)+'\n' for v in requests),text=True).splitlines()]

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--go',default='go')
    parser.add_argument('--binary',type=Path,default=Path('target/debug/examples/token_probe'))
    args=parser.parse_args()
    rust=args.binary.resolve()
    records=[]
    with tempfile.TemporaryDirectory(prefix='bytebase-token-') as folder:
        go=go_reference(args.source.resolve(),args.go,Path(folder))
        mint_cases=[]
        for kind in ['web','api','mfa','workload','oauth2']:
            for empty in [False,True]:
                mint_cases.append(dict(op='mint',kind=kind,secret=SECRET,subject='' if empty else 'person@example.com',workspace='' if empty else 'ws-test',duration=3600,login_method='' if empty else 'idp',actor_issuer='https://issuer.example.com',actor_subject='build:test',client_id='' if empty else 'client-test',audience='https://database.example.com/mcp',scope='' if empty else 'mcp:read mcp:write'))
        go_minted=call(go,mint_cases)
        for case,result in zip(mint_cases,go_minted):
            claims=decoded(result['token'].split('.')[1]); case['now']=claims['iat']
        rust_minted=call(rust,mint_cases)
        for case,g,r in zip(mint_cases,go_minted,rust_minted):
            assert decoded(g['token'].split('.')[0])==decoded(r['token'].split('.')[0])
            assert decoded(g['token'].split('.')[1])==decoded(r['token'].split('.')[1]),(case,g,r)
            bidirectional=[dict(op=op,secret=SECRET,token=issued['token'],now=case['now']) for issued in [g,r] for op in ['extract','mfa','access']]
            assert call(go,bidirectional)==call(rust,bidirectional)
            records.append(dict(case=case,go=g,rust=r))
        now=int(time.time())
        base=dict(sub='person@example.com',workspace_id='ws-test',aud=['bb.user.mfa-temp'],login_method='email_code',iat=now,exp=now+3600)
        mutations=[{},dict(exp=now-60),dict(exp=None),dict(nbf=now+3600),dict(iat=now+3600),dict(aud='bb.user.mfa-temp'),dict(aud=['other','bb.user.mfa-temp']),dict(aud=['bb.user.access']),dict(aud=['bb.user.access'],token_use='mcp'),dict(aud=['bb.user.access','bb.oauth2.access']),dict(aud=['bb.user.access','bb.user.mfa-temp']),dict(aud=None),dict(aud=1),dict(aud=[1]),dict(sub=1),dict(sub=None),dict(exp='123.5'),dict(exp='invalid'),dict(exp=True),dict(exp=0),dict(exp=-0.5),dict(exp=now+0.75),dict(exp='1e9'),dict(nbf=None),dict(iss=42),dict(workspace_id=False),dict(login_method=[]),dict(token_use={}),dict(iat={}),dict(nbf='0'),dict(token_use='mcp'),dict(act=dict(iss='issuer',sub='external')),dict(act=1),dict(act={}),dict(jti=[])]
        tokens=[('claim-'+str(i),signed(base|mutation)) for i,mutation in enumerate(mutations)]
        for header in [dict(alg='HS256'),dict(alg='HS256',kid=42),dict(alg='HS256',kid='other'),dict(alg='none',kid='v1'),dict(alg='HS512',kid='v1')]:
            tokens.append(('header-'+json.dumps(header),signed(base,header)))
        good=signed(base)
        tokens += [('wrong-secret',signed(base,secret='other')),('signature-tamper',good[:-4]+'AAAA'),('no-signature',good.rsplit('.',1)[0]+'.'),('extra-segment',good+'.more'),('malformed','not.jwt'),('null-claims',signed(None)),('array-claims',signed([]))]
        requests=[dict(op=op,secret=SECRET,now=now,token=token) for _,token in tokens for op in ['extract','mfa','access']]
        expected=call(go,requests); actual=call(rust,requests)
        for request,g,r in zip(requests,expected,actual):
            assert g==r,(request,g,r)
            records.append(dict(case=request,go=g,rust=r))
        hashes=[dict(op='hash',token=token) for token in ['','synthetic-refresh','Unicode-đăng-nhập','\x00']]
        assert call(go,hashes)==call(rust,hashes)
        opaque=call(rust,[dict(op='opaque') for _ in range(32)])
        assert len({v['token'] for v in opaque})==32
        assert all(len(v['token'])==43 and len(base64.urlsafe_b64decode(v['token']+'='))==32 for v in opaque)
    Path('benchmarks/results/token-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,mint_cases=len(mint_cases),verification_cases=len(requests),bidirectional_verification_cases=len(mint_cases)*6,hash_cases=len(hashes),opaque_samples=len(opaque),status='passed'),indent=2))

if __name__=='__main__': main()
