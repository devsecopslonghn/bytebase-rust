#!/usr/bin/env python3
"""Compare actual Logout RPC, session effects and audit against the complete pinned Go app."""
import argparse
import base64
from contextlib import contextmanager
import hashlib
import hmac
import gzip
import http.client
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
from run_go_baseline import free_port
from verify_sessions import pg_tool,sql
from verify_http import PIN

SECRET='synthetic-logout-fixture-key'
PATH='/bytebase.v1.AuthService/Logout'

def jwt(subject='a@example.com',workspace='ws-a',expiry=None,**extra):
    def b64(value):return base64.urlsafe_b64encode(value).decode().rstrip('=')
    claims=dict(iss='bytebase',sub=subject,workspace_id=workspace,aud=['bb.user.access'],exp=expiry or int(time.time())+3600,**extra)
    signed=b64(b'{"alg":"HS256","kid":"v1","typ":"JWT"}')+'.'+b64(json.dumps(claims).encode())
    return signed+'.'+b64(hmac.new(SECRET.encode(),signed.encode(),hashlib.sha256).digest())

@contextmanager
def app(binary,url,root,go=False,logsuffix='',prefix='logout',go_args=(),extra_env=None,with_process=False):
    port=free_port();logpath=Path('benchmarks/results')/(prefix+'-'+('go' if go else 'rust')+logsuffix+'.log')
    env={k:v for k,v in os.environ.items() if k in ['PATH','HOME','LANG']}
    if go:env['PG_URL']=url;command=[str(binary),'--port',str(port),'--data',str(root),*go_args]
    else:env.update(BYTEBASE_LISTEN=f'127.0.0.1:{port}',BYTEBASE_METADATA_URL=url);command=[str(binary)]
    if extra_env:env.update(extra_env)
    with logpath.open('w') as log:
        process=subprocess.Popen(command,env=env,stdout=log,stderr=subprocess.STDOUT)
        try:
            deadline=time.monotonic()+60
            while True:
                assert process.poll() is None,logpath.read_text()
                try:
                    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=1);conn.request('GET','/healthz');response=conn.getresponse();body=response.read();conn.close()
                    if response.status==200 and body==b'OK':break
                except OSError:pass
                assert time.monotonic()<deadline,logpath.read_text()
                time.sleep(.1)
            yield (port,process) if with_process else port
        finally:
            if process.poll() is None:process.send_signal(signal.SIGTERM)
            try:process.wait(timeout=15)
            except subprocess.TimeoutExpired:process.kill();process.wait();raise


def call(port,headers,binary=False):
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
    body=b'' if binary else b'{}'
    if headers.get('Content-Encoding')=='gzip':body=gzip.compress(body,mtime=0)
    conn.request('POST',PATH,body=body,headers={'Content-Type':'application/proto' if binary else 'application/json','Connect-Protocol-Version':'1','User-Agent':'migration-fixture',**headers})
    try:
        response=conn.getresponse();body=response.read();values={}
        if response.getheader('Content-Encoding')=='gzip':body=gzip.decompress(body)
        for key,value in response.getheaders():
            if key.lower() in ['content-type','set-cookie','content-encoding']:values.setdefault(key.lower(),[]).append(value)
        return dict(status=response.status,headers=values,body=json.loads(body) if body else None)
    finally:conn.close()


def state(url):
    tokens=json.loads(sql(url,"SELECT coalesce(json_agg(token_hash ORDER BY token_hash),'[]'::json) FROM web_refresh_token"))
    audits=json.loads(sql(url,"SELECT coalesce(json_agg(json_build_object('workspace',workspace,'payload',payload) ORDER BY created_at,resource_id),'[]'::json) FROM audit_log"))
    return dict(tokens=tokens,audits=audits)

def normalized(value):
    value=json.loads(json.dumps(value))
    for row in value['audits']:row['payload'].pop('latency',None)
    return value


def auth_descriptor(source,go,root):
    descriptor=root/'auth-descriptors.bin'
    generator=root/'descriptor-tool';generator.mkdir()
    (generator/'go.mod').write_text(f'module auth-descriptor\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
    (generator/'main.go').write_text(r'''package main
    import("os";"sort";"google.golang.org/protobuf/proto";"google.golang.org/protobuf/reflect/protodesc";"google.golang.org/protobuf/reflect/protoreflect";"google.golang.org/protobuf/types/descriptorpb";errdetails "google.golang.org/genproto/googleapis/rpc/errdetails";v1 "github.com/bytebase/bytebase/backend/generated-go/v1")
    func main(){files:=map[string]*descriptorpb.FileDescriptorProto{};var add func(protoreflect.FileDescriptor);add=func(f protoreflect.FileDescriptor){if files[f.Path()]!=nil{return};files[f.Path()]=protodesc.ToFileDescriptorProto(f);for i:=0;i<f.Imports().Len();i++{add(f.Imports().Get(i).FileDescriptor)}};add((&errdetails.ErrorInfo{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetServiceAccountRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetWorkloadIdentityRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetIdentityProviderRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetQueryHistoryRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.QueryRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.SearchAuditLogsRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.BatchParseRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetPolicyRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.AIChatRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetSettingRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetSubscriptionRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetAccessGrantRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetReleaseRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetRevisionRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetChangelogRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.ListInstanceRolesRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetInstanceRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetDatabaseRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetDatabaseCatalogRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetDatabaseGroupRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetRolloutRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetPlanRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetIssueCommentRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetReviewConfigRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetSavedQueryRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetSheetRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetGroupRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetRoleRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetWorkspaceRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.ListProjectsRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.GetActuatorInfoRequest{}).ProtoReflect().Descriptor().ParentFile());add((&v1.LogoutRequest{}).ProtoReflect().Descriptor().ParentFile());names:=[]string{};for name:=range files{names=append(names,name)};sort.Strings(names);set:=&descriptorpb.FileDescriptorSet{};for _,name:=range names{set.File=append(set.File,files[name])};b,err:=proto.Marshal(set);if err!=nil{panic(err)};if err:=os.WriteFile(os.Args[1],b,0600);err!=nil{panic(err)}}
    ''')
    # Opt in only for one isolated runner or one frozen local revision.
    # Each verifier still gets a private file, never a writable shared input.
    cache = os.environ.get('BB_WEB_DESCRIPTOR_DIR')
    if cache:
        key = hashlib.sha256(PIN.encode()+b'\0-trimpath')
        for file in (generator/'go.mod', generator/'main.go', source/'go.mod', source/'go.sum'):
            key.update(hashlib.sha256(file.read_bytes()).digest())
        key.update(subprocess.check_output([go, 'env', '-json', 'GOVERSION', 'GOOS', 'GOARCH', 'GOFLAGS', 'GOWORK'],cwd=generator))
        path = Path(cache)/key.hexdigest()
        if path.is_file():
            digest, data = path.read_bytes().split(b'\n', 1)
            if not data or hashlib.sha256(data).hexdigest().encode() != digest:
                raise ValueError('corrupt Connect-Web descriptor')
            descriptor.write_bytes(data)
            return descriptor
    subprocess.run([go,'run','-trimpath','-mod=mod','.',str(descriptor)],cwd=generator,check=True)
    if cache:
        data = descriptor.read_bytes()
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            out.write(hashlib.sha256(data).hexdigest().encode()+b'\n'+data)
        os.replace(out.name, path)
    return descriptor


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--source',required=True,type=Path);parser.add_argument('--go',default='go');parser.add_argument('--go-binary',type=Path);parser.add_argument('--node',required=True);parser.add_argument('--binary',type=Path,default=Path('target/debug/bytebase-rust'));args=parser.parse_args()
    source=args.source.resolve();assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    records=[]
    with tempfile.TemporaryDirectory(prefix='bytebase-logout-') as folder:
        root=Path(folder);pg=root/'pg'
        go_binary=args.go_binary.resolve() if args.go_binary else root/'go-bytebase'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',str(go_binary),'./backend/bin/server/main.go'],cwd=source,check=True)
        descriptor=auth_descriptor(source,args.go,root)
        subprocess.run([pg_tool('initdb'),'-D',str(pg),'-A','trust','--no-locale','-E','UTF8'],check=True,stdout=subprocess.DEVNULL)
        subprocess.run([pg_tool('pg_ctl'),'-D',str(pg),'-l',str(root/'postgres.log'),'-o',f"-h '' -k {root}",'-w','start'],check=True,stdout=subprocess.DEVNULL)
        urls=[]
        try:
            for name in ['go_logout','rust_logout']:
                subprocess.run([pg_tool('createdb'),'-h',str(root),name],check=True);urls.append(f'postgresql:///{name}?host={root}&sslmode=disable')
            with app(go_binary,urls[0],root,go=True,logsuffix='-bootstrap'):pass
            sql(urls[0],"""UPDATE server_config SET payload='{"authSecret":"synthetic-logout-fixture-key"}';
INSERT INTO workspace(resource_id) VALUES ('ws-a') ON CONFLICT DO NOTHING;
INSERT INTO principal(name,email,password_hash,deleted) VALUES ('Synthetic A','a@example.com','unused',false),('Deleted','deleted@example.com','unused',true);
INSERT INTO service_account(name,email,workspace,service_key_hash) VALUES ('CI','ci@service.bytebase.com','ws-a','unused');
INSERT INTO workload_identity(name,email,workspace) VALUES ('Job','job@workload.bytebase.com','ws-a');
INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES ('ws-a','WORKSPACE','workspaces/ws-a','IAM','{"bindings":[{"members":["users/a@example.com"]}]}');
""")
            dump=subprocess.check_output([pg_tool('pg_dump'),'-Fp','--no-owner','--no-acl',urls[0]])
            subprocess.run([pg_tool('psql'),'-X','-q','-v','ON_ERROR_STOP=1',urls[1]],input=dump,check=True,stdout=subprocess.DEVNULL)
            with app(go_binary,urls[0],root,go=True) as go_port,app(args.binary.resolve(),urls[1],root) as rust_port:
                token=jwt();expired=jwt(expiry=int(time.time())-60)
                cases=[('anonymous',{}),('bearer',{'Authorization':'Bearer '+token}),('cookie',{'Cookie':'access-token='+token}),('quoted-access',{'Cookie':'access-token="'+token+'"'}),('expired',{'Authorization':'Bearer '+expired}),('invalid',{'Authorization':'Bearer bad.jwt'}),('malformed-header',{'Authorization':'Basic not-bearer'}),('deleted',{'Authorization':'Bearer '+jwt(subject='deleted@example.com')}),('wrong-workspace',{'Authorization':'Bearer '+jwt(workspace='other')}),('service',{'Authorization':'Bearer '+jwt(subject='ci@service.bytebase.com')}),('workload',{'Authorization':'Bearer '+jwt(subject='job@workload.bytebase.com',act=dict(iss='https://issuer.example.com',sub='fixture-job'))}),('real-ip',{'Authorization':'Bearer '+token,'X-Real-IP':'192.0.2.1','X-Forwarded-For':'192.0.2.2, 192.0.2.3'}),('forwarded',{'Authorization':'Bearer '+token,'X-Forwarded-For':'192.0.2.2, 192.0.2.3'}),('mcp',{'Authorization':'Bearer '+jwt(token_use='mcp')}),('no-refresh',{'Authorization':'Bearer '+token}),('quoted-refresh',{'Authorization':'Bearer '+token}),('delete-failure',{'Authorization':'Bearer '+token}),('audit-failure',{'Authorization':'Bearer '+token}),('auth-precedence',{'Authorization':'Bearer bad.jwt','Cookie':'access-token='+token}),('empty-first-access',{'Cookie':'access-token=; access-token='+token}),('gzip',{'Authorization':'Bearer '+token,'Content-Encoding':'gzip','Accept-Encoding':'gzip'})]
                for name,headers in cases:
                    for binary in [False,True]:
                        refresh='refresh-'+name+'-'+str(binary)
                        digest=base64.urlsafe_b64encode(hashlib.sha256(refresh.encode()).digest()).decode().rstrip('=')
                        for url in urls:
                            sql(url,"TRUNCATE audit_log,web_refresh_token")
                            sql(url,f"INSERT INTO web_refresh_token(token_hash,user_email,expires_at) VALUES ('{digest}','a@example.com','2100-01-01Z')")
                        request_headers={**headers,'Cookie':headers.get('Cookie','')+'; refresh-token='+refresh}
                        if name=='no-refresh':request_headers.pop('Cookie',None)
                        if name=='quoted-refresh':request_headers['Cookie']='refresh-token="'+refresh+'"'
                        hidden={'delete-failure':'web_refresh_token','audit-failure':'audit_log'}.get(name)
                        if hidden:
                            for url in urls:sql(url,f'ALTER TABLE {hidden} RENAME TO hidden_logout_table')
                        try:responses=[call(port,request_headers,binary) for port in [go_port,rust_port]]
                        finally:
                            if hidden:
                                for url in urls:sql(url,f'ALTER TABLE hidden_logout_table RENAME TO {hidden}')
                        states=[state(url) for url in urls]
                        assert responses[0]==responses[1],(name,binary,responses)
                        assert normalized(states[0])==normalized(states[1]),(name,binary,states)
                        if name=='malformed-header':assert responses[0]['status']==401 and states[0]['tokens']==[digest]
                        else:assert responses[0]['status']==200 and states[0]['tokens']==([digest] if name in ['no-refresh','quoted-refresh','delete-failure'] else [])
                        audited=name in ['bearer','cookie','quoted-access','service','workload','real-ip','forwarded','no-refresh','quoted-refresh','delete-failure','gzip']
                        assert len(states[0]['audits'])==int(audited),(name,states)
                        records.append(dict(name=name,binary=binary,go_response=responses[0],rust_response=responses[1],go_state=states[0],rust_state=states[1]))
                for url in urls:sql(url,'TRUNCATE audit_log,web_refresh_token')
                web=json.loads(subprocess.check_output([args.node,Path(__file__).resolve().parent/'connect-web-client/logout.mjs',f'http://127.0.0.1:{go_port}',f'http://127.0.0.1:{rust_port}',str(descriptor),token],text=True))
                states=[state(url) for url in urls]
                assert normalized(states[0])==normalized(states[1]) and len(states[0]['audits'])==2,states
                Path('benchmarks/results/logout-web-cases.json').write_text(json.dumps(dict(calls=web,go_state=states[0],rust_state=states[1]),indent=2)+'\n')
        finally:
            subprocess.run([pg_tool('pg_ctl'),'-D',str(pg),'-m','immediate','-w','stop'],check=True,stdout=subprocess.DEVNULL)
    Path('benchmarks/results/logout-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,cases=len(records),oracle='full Go app',connect_web_calls=len(web),audit_and_session_effects=True,services_cleaned=True,status='passed'),indent=2))
if __name__=='__main__':main()
