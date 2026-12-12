#!/usr/bin/env python3
"""Identity provider CRUD and login selection on separate pinned schemas."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_http import PIN
from verify_sessions import Probe, database_pair, sql

MAIN=r'''package main
import("bufio";"context";"encoding/json";"fmt";"os";"connectrpc.com/connect";"github.com/pkg/errors"
"google.golang.org/protobuf/encoding/protojson";"github.com/bytebase/bytebase/backend/common"
"github.com/bytebase/bytebase/backend/component/config";"github.com/bytebase/bytebase/backend/store"
storepb "github.com/bytebase/bytebase/backend/generated-go/store")
type AuthService struct { store *store.Store; profile *config.Profile }
type input struct { Op,Kind string; Id,Workspace,Title,Domain *string; Config json.RawMessage; Saas bool }
func str(s *string)string{if s==nil{return ""};return *s}
func output(p *store.IdentityProviderMessage)any{
 if p==nil{return nil}
 var config any
 if p.Config!=nil{raw,err:=protojson.Marshal(p.Config);if err!=nil{panic(err)};config=json.RawMessage(raw)}
 return map[string]any{"id":p.ResourceID,"workspace":p.Workspace,"title":p.Title,"domain":p.Domain,"kind":p.Type.String(),"config":config}
}
func run(ctx context.Context,db *store.Store,v input)(any,error){
 var cfg *storepb.IdentityProviderConfig
 if len(v.Config)>0 && string(v.Config)!="null"{cfg=&storepb.IdentityProviderConfig{};if err:=common.ProtojsonUnmarshaler.Unmarshal(v.Config,cfg);err!=nil{panic(err)}}
 switch v.Op{
 case "create":
  p,err:=db.CreateIdentityProvider(ctx,&store.IdentityProviderMessage{ResourceID:str(v.Id),Workspace:str(v.Workspace),Title:str(v.Title),Domain:str(v.Domain),Type:storepb.IdentityProviderType(storepb.IdentityProviderType_value[v.Kind]),Config:cfg})
  return output(p),err
 case "update":
  p,err:=db.UpdateIdentityProvider(ctx,&store.UpdateIdentityProviderMessage{ResourceID:str(v.Id),Title:v.Title,Domain:v.Domain,Config:cfg})
  return output(p),err
 case "delete":return nil,db.DeleteIdentityProvider(ctx,str(v.Id))
 case "get":p,err:=db.GetIdentityProviderByID(ctx,str(v.Id));return output(p),err
 case "list":
  providers,err:=db.ListIdentityProviders(ctx,&store.FindIdentityProviderMessage{Workspace:v.Workspace,ResourceID:v.Id})
  result:=[]any{};for _,p:=range providers{result=append(result,output(p))};return result,err
 case "login":
  service:=AuthService{store:db,profile:&config.Profile{SaaS:v.Saas}}
  return service.loginIDs(ctx,str(v.Workspace))
 }
 panic("invalid operation")
}
func main(){
 ctx:=context.Background();db,err:=store.New(ctx,os.Getenv("TEST_METADATA_URL"),false);if err!=nil{panic(err)};defer db.Close()
 scanner:=bufio.NewScanner(os.Stdin)
 for scanner.Scan(){
  var v input;if err:=json.Unmarshal(scanner.Bytes(),&v);err!=nil{panic(err)}
  value,err:=run(ctx,db,v)
  if err!=nil{msg:=err.Error();var ce *connect.Error;if errors.As(err,&ce){msg=ce.Message()};value=map[string]any{"error":msg}}
  data,err:=json.Marshal(value);if err!=nil{panic(err)};fmt.Println(string(data))
 }
}
'''


def reference(source,go,root):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend','go.mod'],cwd=source,check=True)
    auth=(source/'backend/api/v1/auth_service.go').read_text()
    block=auth.split('func (s *AuthService) listLoginIdentityProviders(',1)[1].split('var loginIdentityProviders',1)[0].split('error) {',1)[1]
    adapter='func (s *AuthService) loginIDs(ctx context.Context,workspaceID string)([]string,error){'+block+'ids:=[]string{}; for _,p:=range identityProviders{ids=append(ids,p.ResourceID)};return ids,nil}'
    (root/'main.go').write_text(MAIN+adapter)
    (root/'go.mod').write_text(f'module idp-store\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
    subprocess.run([go,'build','-mod=mod','-p=4','-o','reference','.'],cwd=root,check=True)
    return root/'reference'


def snapshot(url):
    return json.loads(sql(url,"SELECT coalesce(json_agg(i ORDER BY resource_id),'[]') FROM idp i"))


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go',default='go')
    parser.add_argument('--binary',type=Path,default=Path('target/release/examples/idp_probe'))
    args=parser.parse_args()
    records=[]
    with tempfile.TemporaryDirectory() as tmp:
        oracle=reference(args.source.resolve(),args.go,Path(tmp))
        with database_pair(args.source.resolve()) as urls:
            probes=[Probe(oracle,urls[0]),Probe(args.binary.resolve(),urls[1])]
            def mutate(statement):
                for url in urls:sql(url,statement)
            def check(op,error=False,**fields):
                request=dict(op=op,**fields)
                before=[snapshot(u) for u in urls]
                values=[p.call(request) for p in probes]
                states=[snapshot(u) for u in urls]
                assert values[0]==values[1],(request,values)
                assert states[0]==states[1],(request,states)
                assert (isinstance(values[0],dict) and 'error' in values[0])==error,(request,values)
                if op in ['list','get','login'] or error:assert states==before
                records.append(dict(request=request,go=values[0],rust=values[1],state=states[0]))
                return values[0]
            try:
                mutate("INSERT INTO workspace(resource_id) VALUES ('a'),('b'),('')")
                oauth=dict(oauth2Config=dict(authUrl='https://example.com/auth',clientId='sample',clientSecret='synthetic-only',authStyle='IN_HEADER',scopes=['openid','email'],fieldMapping=dict(identifier='mail',displayName='name')))
                oidc=dict(oidcConfig=dict(issuer='https://example.com',clientId='oidc',clientSecret='synthetic-only',scopes=['openid'],skipTlsVerify=True))
                ldap=dict(ldapConfig=dict(host='example.com',port=636,securityProtocol='LDAPS',bindDn='test',bindPassword='synthetic-only',userFilter='(uid=%s)'))
                assert check('get',id='missing') is None
                assert check('list')==[]
                check('create',id='z',kind='OAUTH2',config=oauth,title='Global',domain='example.com')
                check('create',id='m',kind='OIDC',workspace='',config=oidc)
                assert check('login',workspace='a',saas=True)==['m','z']
                assert check('login',workspace='a',saas=False)==[]
                assert check('login',workspace='')==['m','z']
                check('create',id='l',kind='LDAP',workspace='a',config=ldap)
                check('create',id='k',kind='OAUTH2',workspace='a',config=oauth)
                check('create',id='j',kind='OIDC',workspace='b',config=oidc)
                assert check('login',workspace='a',saas=True)==['k','l']
                for scope in [None,'','a','b']:
                    check('list',workspace=scope)
                    check('list',workspace=scope,id='k')
                for ident in ['z','m','l','k','j']:
                    check('get',id=ident)
                check('create',id='j',kind='OIDC',workspace='a',config=oidc,error=True)
                check('create',id='bad',kind='OIDC',workspace='missing',config=oidc,error=True)
                for cfg in [None,{}]:
                    check('create',id='bad',kind='OIDC',config=cfg,error=True)
                check('update',id='l',title='é漢字')
                check('update',id='l',domain='example.org')
                check('update',id='k',title='',domain='',config={'oauth2Config':{}})
                check('update',id='none',title='missing',error=True)
                check('update',id='z',error=True)
                check('update',id='z',config={},error=True)
                mutate("""UPDATE idp SET config='{"port":"bad"}' WHERE resource_id='l';
                  UPDATE idp SET config='{"client_id":"legacy","futureField":true}' WHERE resource_id='m'""")
                assert check('get',id='l')['config'] is None
                check('get',id='m')
                check('list',workspace='a')
                check('update',id='l',config=ldap)
                check('delete',id='k')
                check('delete',id='k')
                check('delete',id='l')
                assert check('login',workspace='a',saas=True)==['m','z']
            finally:
                assert [p.close() for p in probes]==[0,0]
    Path('benchmarks/results/idp-store-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,cases=len(records),services_cleaned=True,status='passed'),indent=2))


if __name__=='__main__':
    main()
