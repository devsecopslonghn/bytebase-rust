#!/usr/bin/env python3
"""Run signed ExchangeToken requests against test builds with the same ephemeral JWKS."""
import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path
import shlex
import subprocess
import tempfile
import time

from verify_exchange import EMAIL, METHOD, ORIGIN, PIN, REST, call, jwt, observe, servers, sql
from verify_login import SECRET, decoded
from verify_wif_token import signed_cases

REPO = Path(__file__).resolve().parents[1]


def wrapped(root, name, command):
    wrapper = root / name
    wrapper.write_text('#!/bin/sh\nexport FIXTURE_KEYS=' + shlex.quote(str(root / 'keys.json')) +
                       '\nexec ' + shlex.join(command) + ' "$@"\n')
    wrapper.chmod(0o700)
    return wrapper


def binaries(root, source, go):
    if not go:
        go = root / 'server'
        overlay = root / 'overlay.json'
        overlay.write_text(json.dumps({'Replace': {
            str(source / 'backend/plugin/idp/wif/fixture.go'): str(REPO / 'benchmarks/oracles/wif_cache.go')}}))
        subprocess.run(['go', 'build', '-p=4', '-overlay', overlay, '-ldflags=-w -s',
                        '-o', go, './backend/bin/server/main.go'], cwd=source, check=True)
    output = subprocess.check_output(['cargo', 'test', '--locked', '--lib', '--no-run', '--message-format=json'],
                                     cwd=REPO, text=True)
    rust, = [entry['executable'] for entry in map(json.loads, output.splitlines()) if entry.get('executable')]
    return (wrapped(root, 'go-app', [str(go)]),
            wrapped(root, 'rust-app', [rust, '--ignored', '--exact', 'auth::wif_keys::cached_exchange_server']))


def verify(urls, go_port, rust_port, cases):
    for url in urls:
        sql(url, """INSERT INTO workload_identity(name,email,workspace,config) VALUES
        ('Job','job@workload.bytebase.com','ws-a','{"issuerUrl":"https://issuer.example.invalid",
        "subjectPattern":"repo:org/*","allowedAudiences":["api"]}')""")
    records = []
    for name, case in cases.items():
        for rest in [False, True]:
            headers = {'Authorization': 'Bearer ' + jwt()} if rest else {}
            req = dict(email=EMAIL, token=case['token'])
            values = []
            for side, port, url in zip(['go', 'rust'], [go_port, rust_port], urls):
                sql(url, 'DELETE FROM audit_log')
                start = time.time()
                result = call(port, req, ORIGIN, REST if rest else METHOD, headers)
                end = time.time()
                assert result['status'] == (200 if case['expected'] else 401), (name, side, result['status'])
                assert not result['cookies']
                access = result['body'].pop('accessToken', None)
                assert bool(access) == bool(case['expected'])
                _, value = observe(url, result, req, ORIGIN, start, end, audit_path=METHOD)
                row, = value['state']['audit']
                audit = row['payload']
                assert row['workspace'] == 'ws-a' and req['token'] not in json.dumps(audit)
                if rest:
                    agent = audit['requestMetadata'].pop('callerSuppliedUserAgent')
                    assert agent == ('grpc-go/1.85.1' if side == 'go' else 'migration-fixture')
                if access:
                    assert access not in json.dumps(audit)
                    head, body, sig = access.split('.')
                    assert decoded(head) == dict(alg='HS256', kid='v1', typ='JWT')
                    signature = hmac.new(SECRET.encode(), f'{head}.{body}'.encode(), hashlib.sha256).digest()
                    assert hmac.compare_digest(signature, base64.urlsafe_b64decode(sig + '='))
                    claims = decoded(body)
                    issued = claims.pop('iat')
                    assert int(start) <= issued <= int(end) and claims.pop('exp') == issued + 3600
                    assert claims['sub'] == EMAIL and claims['workspace_id'] == 'ws-a'
                    assert claims['act'] == dict(iss=case['issuer'], sub=case['expected'][1])
                    assert audit['user'] == 'workloadIdentities/' + EMAIL
                    result['verified'] = claims
                values.append(dict(result=result, audit=audit))
            assert values[0] == values[1], (name, values)
            records.append(dict(name=name, rest=rest, matched=values[0]))
    return records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--go-binary', type=Path)
    args = parser.parse_args()
    source = args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'], cwd=source, text=True).strip() == PIN
    subprocess.run(['git','diff','--exit-code',PIN], cwd=source, check=True)
    with tempfile.TemporaryDirectory(prefix='bb-keys-') as tmp:
        root = Path(tmp)
        go, rust = binaries(root, source, args.go_binary)
        fixtures = signed_cases(source)
        records = []
        for alg in ['RS256', 'ES256']:
            cases = {c['name']: c for c in fixtures if c['name'].split('/')[0] == alg and
                     c['name'].split('/')[1] in ['ok','array','expired','wrong-issuer','wrong-sub','empty','long']}
            assert len(cases) == 7
            (root / 'keys.json').write_text(json.dumps(dict(keys=cases[alg+'/ok']['keys'])))
            data = root / alg
            data.mkdir()
            with servers(data, go, rust, prefix='exchange-cached-'+alg) as params:
                records.extend(verify(*params, cases))
    Path('benchmarks/results/exchange-cached.json').write_text(json.dumps(records, indent=2)+'\n')
    print(json.dumps(dict(source=PIN, cases=len(records), status='passed')))


if __name__ == '__main__':
    main()
