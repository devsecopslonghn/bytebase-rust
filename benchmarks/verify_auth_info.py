#!/usr/bin/env python3
"""Real Go GetAuthenticationInfo vs Rust handler using local discovery fixtures."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
from threading import Thread
import time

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
        body = {'bad': b'{', 'missing': b'{}', 'wrong': b'{"authorization_endpoint":42}'}.get(name, json.dumps(doc).encode())
        self.send_response(503 if name == "down" else 200)
        if name != "abrupt":
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass


def wrap_tls(server, root, go):
    generator = root/'fixture.go'
    generator.write_text("""package main
import ("crypto/ed25519"; "crypto/rand"; "crypto/x509"; "encoding/pem"; "math/big"; "net"; "os"; "time")
func main() {
    pub, key, err := ed25519.GenerateKey(rand.Reader)
    if err != nil { panic(err) }
    template := &x509.Certificate{SerialNumber:big.NewInt(1), NotBefore:time.Now().Add(-time.Hour),
        NotAfter:time.Now().Add(time.Hour), IPAddresses:[]net.IP{net.ParseIP("127.0.0.1")}}
    cert, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
    if err != nil { panic(err) }
    der, err := x509.MarshalPKCS8PrivateKey(key)
    if err != nil { panic(err) }
    pem.Encode(os.Stdout, &pem.Block{Type:"CERTIFICATE", Bytes:cert})
    pem.Encode(os.Stdout, &pem.Block{Type:"PRIVATE KEY", Bytes:der})
}""")
    with tempfile.NamedTemporaryFile(dir=root) as f:
        subprocess.run([go,'run',generator],stdout=f,check=True)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f.name)
    server.socket=ctx.wrap_socket(server.socket,server_side=True)


def verify(urls, port, probe, server, tls):
    records = []

    def mutate(statement):
        for url in urls:
            sql(url, statement)

    def compare(label, request, expected=200, calls=1, hits=None):
        outputs = []
        times = []
        for reference in [True, False]:
            before = server.requests.copy()
            start = time.monotonic()
            if reference:
                with ThreadPoolExecutor(calls) as workers:
                    results = list(workers.map(lambda _: call(port, request, '', '/bytebase.v1.AuthService/'+METHOD), range(calls)))
                assert all(v == results[0] for v in results)
                response = results[0]
            else:
                response = probe.call(dict(method=METHOD, request=request, calls=calls))
            times.append(time.monotonic()-start)
            assert server.requests-before == Counter({('/'+k+'/.well-known/openid-configuration','application/json'): v for k,v in (hits or {}).items()}), (label, reference, server.requests-before)
            assert 'hidden' not in json.dumps(response)
            outputs.append(response)
        left, right = outputs
        if expected == 200:
            body = right['body']
            for key, value in list(body['restriction'].items()):
                if value is None or value is False:
                    del body['restriction'][key]
            for provider in body['identityProviders']:
                auth = provider.get('authorizationRequest')
                if auth is None:
                    del provider['authorizationRequest']
                else:
                    provider['authorizationRequest'] = {k:v for k,v in auth.items() if v}
            if not body['identityProviders']:
                del body['identityProviders']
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
    for name in ['ok','bad','wrong','missing','down','burst','slow']:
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
    config.update(issuer=f'https://127.0.0.1:{tls.server_port}/abrupt',skipTlsVerify=True)
    mutate(f"UPDATE idp SET config='{json.dumps(config)}' WHERE resource_id='m'")
    compare('abrupt-close', explicit, hits={'abrupt':1})
    mutate("ALTER TABLE idp RENAME TO unavailable_idp")
    compare('list-error', explicit, 500)
    return records

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go',default='go')
    parser.add_argument('--go-binary',type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/examples/login_probe'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-login-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve()) as params, ThreadingHTTPServer(('127.0.0.1',0),Discovery) as server, ThreadingHTTPServer(('127.0.0.1',0),Discovery) as tls:
            wrap_tls(tls,root,args.go)
            server.requests=tls.requests=Counter()
            tls_thread=Thread(target=tls.serve_forever)
            tls_thread.start()
            thread=Thread(target=server.serve_forever)
            thread.start()
            try:
                records=verify(*params,server,tls)
            finally:
                tls.shutdown()
                tls_thread.join()
                server.shutdown()
                thread.join()
    Path('benchmarks/results/auth-info-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    differences=[r['name'] for r in records if r['go']!=r['rust']]
    summary=json.dumps(dict(source=PIN,cases=len(records),matched=len(records)-len(differences),known_differences=differences,oracle='full Go app --ha',rust='handler core',status='reviewed differences' if differences else 'passed',services_cleaned=True),indent=2)
    Path('benchmarks/results/auth-info-summary.json').write_text(summary+'\n')
    print(summary)


if __name__=='__main__':
    main()
