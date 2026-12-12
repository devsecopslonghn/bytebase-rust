#!/usr/bin/env python3
"""Evaluate a Rust Connect runtime candidate against pinned Connect-Go. Not a Bytebase API test."""
import argparse
import base64
from contextlib import contextmanager
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
from verify_http import PIN

PROGRAM=r'''package main
import("context";"encoding/base64";"fmt";"net/http";"net/http/httptest";"os";"os/signal";"syscall";"time";"connectrpc.com/connect";"google.golang.org/protobuf/proto";"google.golang.org/protobuf/types/descriptorpb";"google.golang.org/protobuf/types/known/structpb";"google.golang.org/protobuf/types/known/wrapperspb")
func echo(ctx context.Context,req *connect.Request[structpb.Struct])(*connect.Response[structpb.Struct],error){
name:=req.Msg.Fields["name"].GetStringValue()
if name=="denied"{return nil,connect.NewError(connect.CodePermissionDenied,fmt.Errorf("synthetic denied"))}
if name=="sleep"{select{case<-ctx.Done():return nil,ctx.Err();case<-time.After(100*time.Millisecond):}}
r:=connect.NewResponse(req.Msg);r.Header().Set("Echo-Auth",req.Header().Get("Authorization"));r.Header().Add("Set-Cookie","access-token=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT");r.Header().Add("Set-Cookie","refresh-token=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT");return r,nil}
func main(){if len(os.Args)>1 && os.Args[1]=="descriptor" {
f:=&descriptorpb.FileDescriptorProto{Name:proto.String("transport.proto"),Package:proto.String("migration.probe"),Syntax:proto.String("proto3"),Dependency:[]string{"google/protobuf/struct.proto","google/protobuf/wrappers.proto"},Service:[]*descriptorpb.ServiceDescriptorProto{{Name:proto.String("Transport"),Method:[]*descriptorpb.MethodDescriptorProto{{Name:proto.String("Echo"),InputType:proto.String(".google.protobuf.Struct"),OutputType:proto.String(".google.protobuf.Struct")},{Name:proto.String("Integer"),InputType:proto.String(".google.protobuf.Int64Value"),OutputType:proto.String(".google.protobuf.Int64Value")}}}}};b,err:=proto.Marshal(f);if err!=nil{panic(err)};fmt.Print(base64.StdEncoding.EncodeToString(b));return}
mux:=http.NewServeMux();mux.Handle("/migration.probe.Transport/Echo",connect.NewUnaryHandler("/migration.probe.Transport/Echo",echo));mux.Handle("/migration.probe.Transport/Integer",connect.NewUnaryHandler("/migration.probe.Transport/Integer",func(ctx context.Context,req *connect.Request[wrapperspb.Int64Value])(*connect.Response[wrapperspb.Int64Value],error){return connect.NewResponse(req.Msg),nil}))
s:=httptest.NewServer(mux);fmt.Fprintln(os.Stderr,"Listening on "+s.Listener.Addr().String());c:=make(chan os.Signal,1);signal.Notify(c,syscall.SIGTERM);<-c;s.Close()}
'''


def go_reference(source,go,temp):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','go.mod','frontend/pnpm-lock.yaml','frontend/src/api/index.ts'],cwd=source,check=True)
    lock=(source/'frontend/pnpm-lock.yaml').read_text()
    for package,version in [('@connectrpc/connect','2.3.0'),('@connectrpc/connect-web','2.3.0'),('@bufbuild/protobuf','2.16.0')]:
        assert f"'{package}@{version}':" in lock,(package,version)
    mod=(source/'go.mod').read_text()
    deps=['connectrpc.com/connect','google.golang.org/protobuf']
    versions=[d+' '+re.search(re.escape(d)+r' (\S+)',mod)[1] for d in deps]
    (temp/'go.mod').write_text('module connect-reference\ngo 1.27.5\nrequire (\n'+'\n'.join(versions)+'\n)\n')
    (temp/'main.go').write_text(PROGRAM)
    subprocess.run([go,'build','-mod=mod','-o',str(temp/'reference'),'.'],cwd=temp,check=True)
    return temp/'reference'


@contextmanager
def server(binary,source_settings=False):
    process=subprocess.Popen([str(binary)],env=dict(os.environ,CONNECT_PROBE_SOURCE_SETTINGS=str(source_settings).lower()),stderr=subprocess.PIPE,text=True)
    try:
        line=process.stderr.readline().strip()
        assert line.startswith('Listening on '),line
        yield line.removeprefix('Listening on ')
    finally:
        if process.poll() is None:process.send_signal(signal.SIGTERM)
        try:assert process.wait(timeout=10)==0
        except subprocess.TimeoutExpired:process.kill();process.wait();raise


def invoke(address,case):
    connection=http.client.HTTPConnection(address,timeout=10)
    try:
        body=case.get('body',b'')
        connection.putrequest(case.get('method','POST'),case.get('path','/migration.probe.Transport/Echo'),skip_accept_encoding=True)
        for name,value in case.get('headers',{}).items():connection.putheader(name,value)
        connection.putheader('Content-Length',str(len(body)))
        connection.endheaders(body)
        response=connection.getresponse();body=response.read();raw=body
        headers={}
        for key,value in response.getheaders():headers.setdefault(key.lower(),[]).append(value)
        if headers.get('content-encoding')==['gzip']:body=gzip.decompress(body)
        content=body
        if headers.get('content-type',[''])[0].startswith('application/json'):
            try:content=json.loads(body)
            except (ValueError,UnicodeDecodeError):content=body.decode(errors='replace')
        elif isinstance(content,bytes):content=dict(base64=base64.b64encode(body).decode())
        if len(body)>65536:
            canonical=json.dumps(content,sort_keys=True,separators=(',',':')).encode() if not isinstance(content,bytes) else content
            content=dict(semantic_bytes=len(canonical),semantic_sha256=hashlib.sha256(canonical).hexdigest())
        important={key:headers[key] for key in ['content-type','content-encoding','allow','set-cookie','echo-auth'] if key in headers}
        return dict(status=response.status,headers=important,body=content,wire_bytes=len(raw))
    finally:connection.close()


def request_record(case):
    return {k:(dict(bytes=len(v),sha256=hashlib.sha256(v).hexdigest()) if len(v)>65536 else dict(base64=base64.b64encode(v).decode())) if k=='body' else v for k,v in case.items()}


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--source',type=Path,required=True);parser.add_argument('--go',default='go');parser.add_argument('--binary',type=Path,default=Path('target/debug/examples/connect_probe'));parser.add_argument('--node',required=True);parser.add_argument('--record-differences',action='store_true');args=parser.parse_args()
    cases=[]
    def add(name,body=b'{}',headers=None,**extra):
        cases.append(dict(name=name,body=body,headers={'Content-Type':'application/json','Connect-Protocol-Version':'1'} if headers is None else headers,**extra))
    add('json-empty');add('json-values',json.dumps(dict(name='normal',nested=[True,None,dict(value=1.5)])).encode(),headers={'Content-Type':'application/json','Connect-Protocol-Version':'1','Authorization':'Bearer synthetic'})
    add('denied',b'{"name":"denied"}')
    add('integer-json',b'"9223372036854775807"',path='/migration.probe.Transport/Integer')
    add('integer-binary',bytes.fromhex('08ffffffffffffffff7f'),headers={'Content-Type':'application/proto','Connect-Protocol-Version':'1'},path='/migration.probe.Transport/Integer')
    add('proto-empty',b'',headers={'Content-Type':'application/proto','Connect-Protocol-Version':'1'})
    add('missing-version',headers={'Content-Type':'application/json'})
    add('wrong-version',headers={'Content-Type':'application/json','Connect-Protocol-Version':'2'})
    add('missing-content-type',headers={})
    add('wrong-content-type',headers={'Content-Type':'text/plain'})
    add('json-charset',headers={'Content-Type':'application/json; charset=utf-8','Connect-Protocol-Version':'1'})
    add('malformed-json',b'{')
    add('json-null',b'null')
    add('malformed-proto',b'\xff',headers={'Content-Type':'application/proto','Connect-Protocol-Version':'1'})
    add('wrong-method',method='PUT')
    add('get-non-idempotent',body=b'',method='GET')
    add('head',body=b'',method='HEAD')
    add('gzip-request',gzip.compress(b'{"name":"gzip"}',mtime=0),headers={'Content-Type':'application/json','Content-Encoding':'gzip','Connect-Protocol-Version':'1'})
    add('gzip-response',json.dumps(dict(name='compressed',data='x'*2048)).encode(),headers={'Content-Type':'application/json','Accept-Encoding':'gzip','Connect-Protocol-Version':'1'})
    add('unknown-encoding',headers={'Content-Type':'application/json','Content-Encoding':'br','Connect-Protocol-Version':'1'})
    add('deadline',b'{"name":"sleep"}',headers={'Content-Type':'application/json','Connect-Timeout-Ms':'5','Connect-Protocol-Version':'1'})
    add('large-message',json.dumps(dict(data='x'*(4*1024*1024+1))).encode())
    records=[];differences={}
    with tempfile.TemporaryDirectory(prefix='bytebase-connect-') as folder:
        go=go_reference(args.source.resolve(),args.go,Path(folder))
        descriptor=subprocess.check_output([str(go),'descriptor'],text=True)
        web=[]
        with server(go) as go_address:
            for configuration in ['default','source-settings']:
                with server(args.binary.resolve(),configuration=='source-settings') as rust_address:
                    for case in cases:
                        g=invoke(go_address,case);r=invoke(rust_address,case)
                        def normalized(result):
                            value={k:v for k,v in result.items() if k!='wire_bytes'}
                            value=json.loads(json.dumps(value))
                            # google protobuf internal/errors.errorPrefix deliberately randomizes this whitespace.
                            if isinstance(value['body'],dict) and isinstance(value['body'].get('message'),str):
                                value['body']['message']=value['body']['message'].replace('proto:\u00a0','proto: ')
                            return value
                        record=dict(configuration=configuration,request=request_record(case),go=g,rust=r)
                        records.append(record)
                        if normalized(g)!=normalized(r):differences[configuration+'/'+case['name']]=dict(go=normalized(g),rust=normalized(r))
                    client=json.loads(subprocess.check_output([args.node,'benchmarks/connect-web-client/probe.mjs','http://'+go_address,'http://'+rust_address,descriptor],text=True))
                    web.extend([dict(configuration=configuration,**record) for record in client])
    expectation=Path('benchmarks/fixtures/connect-runtime-differences.json')
    if args.record_differences:expectation.write_text(json.dumps(differences,indent=2)+'\n')

    Path('benchmarks/results/connect-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    Path('benchmarks/results/connect-web-cases.json').write_text(json.dumps(web,indent=2)+'\n')
    if not args.record_differences:assert differences==json.loads(expectation.read_text()),'runtime differences changed; inspect raw connect-cases.json'
    print(json.dumps(dict(source=PIN,wire_cases=len(records),matching_cases=len(records)-len(differences),differences=list(differences),connect_web_cases=len(web),status='candidate has known compatibility gaps' if differences else 'passed',scope='synthetic unary Connect JSON/binary only; no Bytebase interceptors or business methods'),indent=2))
if __name__=='__main__':main()
