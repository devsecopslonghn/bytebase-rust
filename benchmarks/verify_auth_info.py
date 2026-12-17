#!/usr/bin/env python3
"""Real Go GetAuthenticationInfo vs Rust HTTP using local discovery fixtures."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import gzip
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
from threading import Thread
import time

from verify_logout import auth_descriptor
from verify_login import PIN, servers, call, sql

METHOD = 'GetAuthenticationInfo'


class Discovery(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests[self.path, self.headers.get('Content-Type')] += 1
        name = self.path.split('/')[1]
        if name == 'slow':
            time.sleep(4)
        elif name == 'burst':
            time.sleep(.3)
        doc = {'authorization_endpoint': 'https://public.example/authorize', 'token_endpoint': 'hidden'}
        body = {
            'bad': b'{', 'missing': b'{}', 'wrong': b'{"authorization_endpoint":42}',
            'case-order': b'{"authorization_endpoint":"https://first.example","AUTHORIZATION_ENDPOINT":"https://last.example"}',
            'null-last': b'{"authorization_endpoint":"https://first.example","authorization_endpoint":null}',
            'wrong-first': b'{"authorization_endpoint":42,"authorization_endpoint":"https://last.example"}',
            'extra': b'{"metadata":[{"hidden":true}],"authorization_endpoint":"https://last.example"}',
            'trailing': b'{"authorization_endpoint":"https://last.example"}{}',
        }.get(name, json.dumps(doc).encode())
        if name == "chunked":
            self.protocol_version = "HTTP/1.1"
        self.send_response(503 if name == "down" else 200)
        if name == "chunked":
            self.send_header("Connection","close")
            self.send_header("Transfer-Encoding", "chunked")
            body = b''.join(b'%x\r\n'%len(part)+part+b'\r\n' for part in (body[:17], body[17:]))+b'0\r\n\r\n'
        elif name != "abrupt":
            self.send_header("Content-Length", str(len(body)+(1 if name=='truncated' else 0)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass


def fixture_tls(root, go, certificate=None, *, dns_names=()):
    generator = root/'fixture.go'
    generator.write_text("""package main
import ("crypto/ed25519"; "crypto/rand"; "crypto/x509"; "encoding/pem"; "math/big"; "net"; "os"; "time")
func main() {
    pub, key, err := ed25519.GenerateKey(rand.Reader)
    if err != nil { panic(err) }
    template := &x509.Certificate{SerialNumber:big.NewInt(1), NotBefore:time.Now().Add(-time.Hour),
        NotAfter:time.Now().Add(time.Hour), DNSNames:os.Args[1:], IPAddresses:[]net.IP{net.ParseIP("127.0.0.1")}}
    cert, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
    if err != nil { panic(err) }
    der, err := x509.MarshalPKCS8PrivateKey(key)
    if err != nil { panic(err) }
    pem.Encode(os.Stdout, &pem.Block{Type:"CERTIFICATE", Bytes:cert})
    pem.Encode(os.Stdout, &pem.Block{Type:"PRIVATE KEY", Bytes:der})
}""")
    with tempfile.NamedTemporaryFile(dir=root) as f:
        subprocess.run([go,'run',generator,*dns_names],stdout=f,check=True)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f.name)
        if certificate is not None:
            certificate.write_bytes(Path(f.name).read_bytes().split(b"-----BEGIN PRIVATE KEY")[0])
    return ctx


def wrap_tls(server, root, go):
    server.socket=fixture_tls(root,go).wrap_socket(server.socket,server_side=True)


def http_result(port, method, path, body=None, content_type='application/json', compress=False):
    conn=http.client.HTTPConnection('127.0.0.1', port, timeout=10)
    headers={}
    if body is not None:
        headers.update({'Content-Type':content_type,'Connect-Protocol-Version':'1'})
    if compress:
        body=gzip.compress(body,mtime=0)
        headers.update({'Content-Encoding':'gzip','Accept-Encoding':'gzip'})
    try:
        conn.request(method,path,body,headers)
        response=conn.getresponse()
        data=response.read()
        encoding=response.getheader('Content-Encoding')
        if encoding=='gzip':
            data=gzip.decompress(data)
        assert b'hidden' not in data
        mime=response.getheader('Content-Type')
        if data and mime.startswith('application/json'):
            data=json.loads(data)
        else:
            data=data.hex()
        return dict(status=response.status,body=data,contentType=mime,encoding=encoding,
                    cookies=response.headers.get_all('set-cookie',[]))
    finally:
        conn.close()


def transports(ports, records):
    for method,path in [('GET','/v1/auth/info'+query) for query in [
        '', '?workspace=workspaces%2Fws-a', '?workspace=bad', '?workspace=x&workspace=y',
        '?test=1', '?workspace=%zz','?workspace=a;b','?workspace=workspaces%2Fold',
    ]] + [('GET','/v1/workspaces/'+key+'/auth/info?workspace=bad') for key in ['ws-a','missing','old']] + [
        (method,'/v1/auth/info') for method in ['POST','PUT','HEAD','OPTIONS','DELETE']]:
        left,right=[http_result(port,method,path) for port in ports]
        assert left==right,(method,path,left,right)
        records.append(dict(name='rest-'+method,path=path,go=left,rust=right))
    fixtures=Path(__file__).parent/'fixtures/auth-info-diagnostics.json'
    diagnostics=json.loads(fixtures.read_text())
    for label,body,binary,compress in [
        ('unknown-json',b'{"extra":true}',False,False),
        ('null-json',b'{"workspace":null}',False,False),
        ('gzip-json',b'{"workspace":"workspaces/ws-a"}',False,True),
        ('binary-unknown',b'\x10\x01',True,False),
        ('binary-gzip',b'\x0a\x0fworkspaces/ws-a',True,True),
        ('binary-invalid-workspace',b'\x0a\x03abc',True,False),
        ('wrong-type',b'{"workspace":45}',False,False),
        ('duplicate',b'{"workspace":"bad","workspace":""}',False,False),
        ('unfinished',b'{',False,False),
        ('empty',b'',False,False),
        ('unknown-before-wrong',b'{"extra":1,"workspace":true}',False,False),
        ('multiline',b'{\n "workspace":false}',False,False),
        ('object',b'{"workspace":{}}',False,False),
        ('array',b'{"workspace":[]}',False,False),
        ('gzip-duplicate',b'{"workspace":"a","workspace":"b"}',False,True),
        ('gzip-truncated',b'\x0a\x07ab',True,True),
        ('truncated',b'\x0a\x03a',True,False),
    ]:
        mime='application/proto' if binary else 'application/json'
        path='/bytebase.v1.AuthService/'+METHOD
        left,right=[http_result(port,'POST',path,body,mime,compress) for port in ports]
        if label in diagnostics or label in ('unknown-before-wrong','multiline','object','array','gzip-duplicate','gzip-truncated'):
            for result in (left,right):
                assert result['status']==400 and result['body']['code']=='invalid_argument'
                assert set(result['body'])=={'code','message'}
                # Go protobuf randomizes the space immediately following proto:.
                result['body']['message']=result['body']['message'].replace('proto:\u00a0','proto: ')
            if label in diagnostics:
                assert left['body']['message']==diagnostics[label],(label,left)
        assert left==right,(label,left,right)
        records.append(dict(name=label,requestHex=body.hex(),go=left,rust=right))


def verify(urls, port, rust_port, server, tls, node, descriptor):
    records = []

    def mutate(statement):
        for url in urls:
            sql(url, statement)

    def compare(label, request, expected=200, calls=1, hits=None):
        outputs = []
        times = []
        for target in [port, rust_port]:
            before = server.requests.copy()
            start = time.monotonic()
            with ThreadPoolExecutor(calls) as workers:
                results = list(workers.map(lambda _: call(target, request, '', '/bytebase.v1.AuthService/'+METHOD), range(calls)))
            assert all(v == results[0] for v in results)
            response = results[0]
            times.append(time.monotonic()-start)
            assert server.requests-before == Counter({('/'+k+'/.well-known/openid-configuration','application/json'): v for k,v in (hits or {}).items()}), (label, target, server.requests-before)
            assert 'hidden' not in json.dumps(response)
            outputs.append(response)
        left, right = outputs
        if label == 'abrupt-close' and left != right:
            # A TLS close without framing or close_notify is rejected by rustls.
            normalized = json.loads(json.dumps(left))
            auth = normalized['body']['identityProviders'][1]['authorizationRequest']
            assert auth.pop('endpoint') == 'https://public.example/authorize'
            assert normalized == right and left['status'] == expected
        else:
            assert left == right and left['status'] == expected, (label, left, right)
        if label == 'slow':
            assert all(2.8 < t < 3.9 for t in times), times
        records.append(dict(name=label, calls=calls, request=request, hits=hits, seconds=times, go=left, rust=right))

    compare('singleton', {})
    explicit = dict(workspace='workspaces/ws-a')
    compare('explicit', explicit)
    for hint in ['bad', 'projects/ws-a', 'workspaces/', 'workspaces/missing', 'workspaces/old']:
        compare('invalid', dict(workspace=hint), 400)
    mutate("""INSERT INTO idp(resource_id,workspace,name,domain,type,config) VALUES
        ('global',NULL,'Global','hidden','OAUTH2','{}'),
        ('z','ws-a','Directory','hidden','LDAP','{"bindPassword":"hidden","host":"hidden"}'),
        ('a','ws-a','OAuth','hidden','OAUTH2','{"authUrl":"https://public.example/start","tokenUrl":"hidden","clientId":"browser","scopes":["email","openid"],"clientSecret":"hidden"}')""")
    compare('projection', explicit)
    transports([port,rust_port],records)
    script=Path(__file__).parent/'connect-web-client/auth-info.mjs'
    web=json.loads(subprocess.check_output([node,script,f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust_port}',descriptor]))
    assert len(web)==16 and 'hidden' not in json.dumps(web)
    Path('benchmarks/results/auth-info-web.json').write_text(json.dumps(web,indent=2)+'\n')
    for name in ['ok','bad','wrong','missing','down','burst','slow','case-order','null-last','wrong-first','extra','trailing']:
        issuer = f'http://127.0.0.1:{server.server_port}/{name}/'
        config = dict(issuer=issuer,clientId='public',clientSecret='hidden',scopes=['openid'])
        mutate(f"""DELETE FROM idp WHERE resource_id='m';
            INSERT INTO idp(resource_id,workspace,name,domain,type,config)
            VALUES ('m','ws-a','Issuer','hidden','OIDC','{json.dumps(config)}')""")
        compare(name, explicit, calls=8 if name == 'burst' else 1, hits={name:1})
        compare(name+'-cached', explicit)
        if name == 'ok':
            mutate("""UPDATE idp SET config=config || '{"skipTlsVerify":true}'::jsonb WHERE resource_id='m'""")
            compare('tls-mode', explicit, hits={name:1})
    issuer=f'https://127.0.0.1:{tls.server_port}/self-signed'
    config=dict(issuer=issuer,clientId='public',clientSecret='hidden')
    mutate(f"UPDATE idp SET config='{json.dumps(config)}' WHERE resource_id='m'")
    compare('untrusted', explicit)
    mutate("""UPDATE idp SET config=config || '{"skipTlsVerify":true}'::jsonb WHERE resource_id='m'""")
    compare('untrusted-opt-in', explicit, hits={'self-signed':1})
    mutate("""UPDATE idp SET config=config || '{"skipTlsVerify":false}'::jsonb WHERE resource_id='m'""")
    compare('untrusted-again', explicit)
    for name in ('chunked','truncated'):
        config.update(issuer=f'https://127.0.0.1:{tls.server_port}/{name}',skipTlsVerify=True)
        mutate(f"UPDATE idp SET config='{json.dumps(config)}' WHERE resource_id='m'")
        compare(name, explicit, hits={name:1})
        compare(name+'-cached', explicit)
        auth=records[-1]['go']['body']['identityProviders'][1]['authorizationRequest']
        assert auth.get('endpoint')==('https://public.example/authorize' if name=='chunked' else None), (name,auth)
    config.update(issuer=f'https://127.0.0.1:{tls.server_port}/abrupt',skipTlsVerify=True)
    mutate(f"UPDATE idp SET config='{json.dumps(config)}' WHERE resource_id='m'")
    compare('abrupt-close', explicit, hits={'abrupt':1})
    mutate("ALTER TABLE idp RENAME TO unavailable_idp")
    compare('list-error', explicit, 500)
    left,right=[http_result(p,'GET','/v1/auth/info') for p in [port,rust_port]]
    assert left==right and left['status']==500
    records.append(dict(name='rest-list-error',go=left,rust=right))
    assert [sql(url,'select count(*) from audit_log') for url in urls]==['0','0']
    return records

def verify_saas(urls, port, rust_port):
    records = []
    def compare(name, workspace, ids, email):
        request = dict(workspace=workspace)
        left, right = [call(p,request,'','/bytebase.v1.AuthService/'+METHOD) for p in [port,rust_port]]
        assert left == right and left['status']==200, (name,left,right)
        body = left['body']
        assert body.get('workspace','') == workspace
        assert [v['name'] for v in body.get('identityProviders',[])] == ids
        restriction = body['restriction']
        assert restriction['disallowSignup'] and restriction['disallowPasswordSignin']
        assert restriction.get('allowEmailCodeSignin',False) == email
        assert not restriction.get('passwordResetEnabled',False)
        records.append(dict(name=name,request=request,go=left,rust=right))

    for url in urls:
        sql(url, """INSERT INTO idp(resource_id,workspace,name,domain,type,config)
                    VALUES ('global',NULL,'Global','hidden','OAUTH2','{"clientSecret":"hidden"}');
                    INSERT INTO setting(workspace,name,value) VALUES ('ws-a','EMAIL','{}');""")
    compare('saas-deployment', '', ['idps/global'], False)
    compare('saas-fallback', 'workspaces/ws-a', ['idps/global'], True)
    for url in urls:
        sql(url, """INSERT INTO idp(resource_id,workspace,name,domain,type,config)
                    VALUES ('local','ws-a','Local','hidden','LDAP','{"bindPassword":"hidden"}')""")
    compare('saas-local', 'workspaces/ws-a', ['idps/local'], True)
    compare('saas-unscoped', '', ['idps/global'], False)
    assert 'hidden' not in json.dumps(records)
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go',default='go')
    parser.add_argument('--node',default='node')
    parser.add_argument('--go-binary',type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/bytebase-rust'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-login-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        descriptor=auth_descriptor(source,args.go,root)
        saas=root/'saas'
        saas.mkdir()
        with servers(saas,go,args.binary.resolve(),info=True,saas=True) as params:
            records=verify_saas(*params)
        with servers(root,go,args.binary.resolve(),info=True) as params, ThreadingHTTPServer(('127.0.0.1',0),Discovery) as server, ThreadingHTTPServer(('127.0.0.1',0),Discovery) as tls:
            wrap_tls(tls,root,args.go)
            server.requests=tls.requests=Counter()
            tls_thread=Thread(target=tls.serve_forever)
            tls_thread.start()
            thread=Thread(target=server.serve_forever)
            thread.start()
            try:
                records+=verify(*params,server,tls,args.node,descriptor)
            finally:
                tls.shutdown()
                tls_thread.join()
                server.shutdown()
                thread.join()
    Path('benchmarks/results/auth-info-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    differences=[r['name'] for r in records if r['go']!=r['rust']]
    summary=json.dumps(dict(source=PIN,cases=len(records),matched=len(records)-len(differences),known_differences=differences,oracle='full Go app --ha',rust='release HTTP server',web_calls=16,status='reviewed differences' if differences else 'passed',services_cleaned=True),indent=2)
    Path('benchmarks/results/auth-info-summary.json').write_text(summary+'\n')
    print(summary)


if __name__=='__main__':
    main()
