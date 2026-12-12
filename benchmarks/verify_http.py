#!/usr/bin/env python3
"""Execute pinned Go HTTP functions and compare with the live Rust process."""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile

PIN = '746a8d401e9ecce10deec8e0069efe67660cef11'
CASES = [(method, path, proto) for method, path in [
    ('GET', '/healthz'), ('GET', '/healthz?probe=1'), ('HEAD', '/healthz'),
    ('POST', '/healthz'), ('OPTIONS', '/healthz'), ('GET', '/missing'),
    ('POST', '/missing'), ('GET', '/healthz/'),
] for proto in ['', 'https', 'HTTPS', 'http']]
HEADERS = ['content-type', 'allow', 'cross-origin-opener-policy', 'x-frame-options',
           'x-content-type-options', 'strict-transport-security', 'content-security-policy']


def reference(source, go, temp):
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN, '--', 'backend/server/echo_routes.go', 'backend/server/server_frontend_not_embed.go', 'go.mod'], cwd=source, check=True)
    routes = (source / 'backend/server/echo_routes.go').read_text()
    middleware = routes[routes.index('func securityHeadersMiddleware'):]
    health = re.search(r'e.GET\("/healthz",.*?\n\t\}\)', routes, re.S).group()
    version = re.search(r'github.com/labstack/echo/v5 (\S+)', (source / 'go.mod').read_text())[1]
    (temp / 'go.mod').write_text(f'module http-reference\n\ngo 1.27.5\n\nrequire github.com/labstack/echo/v5 {version}\n')
    program = '''package main
import ("encoding/json"; "net/http"; "net/http/httptest"; "os"; "strings"; "github.com/labstack/echo/v5")
func loadCSPHashes() []string { return []string{} }
''' + middleware + '''
func main() {
var cases []struct { Method, Path, Proto string }
if err := json.NewDecoder(os.Stdin).Decode(&cases); err != nil { panic(err) }
for _, saas := range []bool{false, true} {
e := echo.New()
e.Use(securityHeadersMiddleware(saas))
''' + health + '''
e.GET("/*", func(c *echo.Context) error { return c.HTML(http.StatusOK, "This Bytebase build does not bundle frontend and backend together.") })
for _, c := range cases {
r := httptest.NewRequest(c.Method, c.Path, nil)
r.Header.Set("X-Forwarded-Proto", c.Proto)
w := httptest.NewRecorder(); e.ServeHTTP(w, r)
body := w.Body.String(); if c.Method == "HEAD" { body = "" }
json.NewEncoder(os.Stdout).Encode(map[string]any{"status":w.Code,"headers":w.Header(),"body":body})
}
}
}
'''
    (temp / 'main.go').write_text(program)
    subprocess.run([go, 'build', '-mod=mod', '-o', str(temp / 'reference'), '.'], cwd=temp, check=True)
    output = subprocess.check_output([str(temp / 'reference')], input=json.dumps([
        dict(Method=m, Path=p, Proto=h) for m, p, h in CASES]), text=True)
    return [json.loads(line) for line in output.splitlines()]


def start(binary, saas):
    env = dict(os.environ, BYTEBASE_LISTEN='127.0.0.1:0', BYTEBASE_SAAS=str(saas).lower())
    proc = subprocess.Popen([binary], env=env, stderr=subprocess.PIPE, text=True)
    line = proc.stderr.readline().strip()
    if not line.startswith('Listening on '):
        proc.kill(); proc.wait()
        raise RuntimeError(line)
    return proc, int(line.rsplit(':', 1)[1])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--go', default='go')
    parser.add_argument('--binary', default='target/debug/bytebase-rust')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='bytebase-http-') as temp:
        expected = reference(args.source.resolve(), args.go, Path(temp))
    count = 0
    records = []
    for saas in [False, True]:
        proc, port = start(str(Path(args.binary).resolve()), saas)
        try:
            for method, path, proto in CASES:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request(method, path, headers={'X-Forwarded-Proto': proto})
                response = conn.getresponse()
                body = response.read().decode()
                headers = dict((k.lower(), v) for k, v in response.getheaders())
                oracle = expected[count]
                want = {k.lower(): ', '.join(v) for k, v in oracle['headers'].items() if k.lower() in HEADERS}
                actual = {k: v for k, v in headers.items() if k in HEADERS}
                assert (response.status, actual, body) == (oracle['status'], want, oracle['body']), (saas, method, path, proto, response.status, actual, body, oracle)
                records.append(dict(saas=saas, method=method, path=path, forwarded_proto=proto, go=oracle, rust=dict(status=response.status, headers=actual, body=body)))
                conn.close()
                count += 1
        finally:
            proc.send_signal(signal.SIGTERM)
            assert proc.wait(timeout=12) == 0
    # Real process failures must not claim successful startup.
    env = dict(os.environ, BYTEBASE_SAAS='invalid')
    bad = subprocess.run([args.binary], env=env, capture_output=True)
    assert bad.returncode != 0 and b'must be true or false' in bad.stderr
    proc, port = start(str(Path(args.binary).resolve()), False)
    try:
        bad = subprocess.run([args.binary], env=dict(os.environ, BYTEBASE_LISTEN=f'127.0.0.1:{port}'), capture_output=True)
        assert bad.returncode != 0
    finally:
        proc.send_signal(signal.SIGINT)
        assert proc.wait(timeout=12) == 0
    Path('benchmarks/results/http-cases.json').write_text(json.dumps(records, indent=2) + '\n')
    print(json.dumps({'differential_cases': count, 'source': PIN, 'status': 'passed', 'lifecycle': ['SIGTERM', 'SIGINT', 'invalid config', 'port conflict']}, indent=2))

if __name__ == '__main__':
    main()
