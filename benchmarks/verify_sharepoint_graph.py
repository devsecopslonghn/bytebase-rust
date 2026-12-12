#!/usr/bin/env python3
"""Exercise Go and Rust folder resolution through a shared loopback Graph fixture."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from urllib.parse import parse_qs

from verify_http import PIN

REPO = Path(__file__).resolve().parents[1]
URL = 'https://demo.example.invalid/sites/data/Shared%20Documents/資料'
ITEM = dict(id='a', webUrl=URL, parentReference=dict(driveId='d'), folder={})
OK = (200, ITEM)
ERROR = dict(error=dict(code='fixture', message='synthetic error'))


def step(seconds=0, recent=False, url=URL):
    return dict(seconds=seconds, recent=recent, url=url)


def case(name, responses, steps=None):
    return dict(name=name, responses=responses, steps=steps or [step()])


def cases():
    fixtures = [
        case('folder', [OK]),
        case('root', [(200, dict(id='root', root={}, parentReference=dict(driveId='drive')))]),
        case('file', [(200, dict(id='file', parentReference=dict(driveId='drive')))]),
        case('missing-drive', [(200, dict(id='item', folder={}))]),
        case('missing-item', [(200, dict(ITEM, id=''))]),
        case('invalid-input', [], [step(url='https://demo.example.invalid/sites/core')]),
        case('cache-expiry', [OK, (200, dict(ITEM, id='b'))],
             [step(), step(59, True, URL+'/?web=1'), step(60, True), step(61, True)]),
        case('force-refresh', [OK, (200, dict(ITEM, id='new'))], [step(), step(5), step(6, True)]),
        case('evict-failed', [OK, (404, ERROR), OK], [step(), step(1), step(2, True)]),
        case('retry-seconds', [(429, ERROR, '7'), (503, ERROR, '240'), OK]),
        case('retry-default', [(500, ERROR), (502, ERROR, '-1'), (504, ERROR, 'date'), (503, ERROR, '0'), OK]),
        case('retry-exhausted', [(500, ERROR)]*5),
        case('throttled', [(429, ERROR)]*5),
        case('mixed-exhausted', [(503, ERROR)]+[(429, ERROR)]*4),
        case('recover-then-denied', [(503, ERROR), (403, ERROR)]),
        case('bad-json', [(200, b'{')]),
        case('empty', [(204, b'')]),
        case('body-limit', [(200, b' '*(4<<20)+b'{}')]),
        case('malformed-error', [(400, b'not json')]),
    ]
    fixtures.extend(case('status-'+str(status), [(status, ERROR)])
                    for status in [400, 401, 403, 404, 409, 412, 501, 507])
    return fixtures


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, value, retry=None):
        body = value if isinstance(value, bytes) else json.dumps(value).encode()
        self.send_response(status)
        if retry is not None:
            self.send_header('Retry-After', retry)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (ConnectionResetError, BrokenPipeError):
            pass

    def do_POST(self):
        index = int(self.path.split('/')[1])
        assert self.path == f'/{index}/fixture/oauth2/v2.0/token'
        data = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
        assert data == dict(grant_type=['client_credentials'], client_id=['example'],
                            client_secret=['synthetic'], scope=['https://graph.microsoft.com/.default'])
        self.server.tokens[index] += 1
        if index == len(self.server.traces)-1:
            return self.reply(400, dict(error_description='AADSTS7000215: synthetic secret detail'))
        self.reply(200, dict(access_token='fixture-access', expires_in=3600))

    def do_GET(self):
        _, index, path = self.path.split('/', 2)
        index = int(index)
        assert self.headers.get('Authorization') == 'Bearer fixture-access'
        assert self.headers.get('Accept') == 'application/json'
        trace = self.server.traces[index]
        responses = self.server.cases[index]['responses']
        trace.append(path)
        if len(trace) > len(responses):
            return self.reply(400, ERROR)
        self.reply(*responses[len(trace)-1])


def compare(source, root):
    fixtures = cases()
    overlay = root/'overlay.json'
    overlay.write_text(json.dumps({'Replace': {
        str(source/'backend/plugin/sharepoint/fixture_test.go'): str(REPO/'benchmarks/oracles/sharepoint_graph_test.go')}}))
    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        env = dict(os.environ, GRAPH_PORT=str(server.server_port), GRAPH_FIXTURE=str(root), NO_PROXY='127.0.0.1')
        server.cases = fixtures + [case('entra-denial', [])]
        for name, cmd, cwd in [
            ('go', ['go', 'test', '-p=4', '-count=1', '-overlay', overlay, '-run', '^TestGraphDifferential$',
                    './backend/plugin/sharepoint'], source),
            ('rust', ['cargo', 'test', '--locked', '--lib', 'sharepoint::graph::fixture::compare', '--',
                      '--ignored', '--exact'], REPO),
        ]:
            inputs = fixtures if name == 'go' else server.cases
            (root/'cases.json').write_text(json.dumps([dict(steps=c['steps']) for c in inputs]))
            server.traces = [[] for _ in server.cases]
            server.tokens = [0]*len(server.cases)
            subprocess.run(cmd, env=env, cwd=cwd, check=True, timeout=240)
            if name == 'go':
                paths = server.traces
            else:
                assert paths == server.traces
                assert server.tokens == [int(bool(c['responses'])) for c in fixtures]+[1], server.tokens
        server.shutdown()
        thread.join()
    left, right = [json.loads((root/f'{name}.json').read_text()) for name in ['go', 'rust']]
    denied = right.pop()['results'][0]
    assert denied['kind'] == 'Credential' and denied['message'].endswith('AADSTS7000215: Microsoft Entra rejected the SharePoint application credentials')
    assert 'synthetic secret' not in denied['message']
    records = []
    for c, a, b, trace in zip(fixtures, left, right, paths[:-1], strict=True):
        assert len(trace) == len(c['responses']), c['name']
        if c['name'] in ['bad-json', 'empty', 'body-limit']:
            for result in [a, b]:
                item = result['results'][0]
                assert 'failed to parse Microsoft Graph response' in item['message']
                item['message'] = item['message'].split('Graph response')[0]+'Graph response'
        assert a == b, (c['name'], a, b)
        records.append(dict(name=c['name'], matched=a, paths=trace))
    return records, denied


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True, type=Path)
    source = parser.parse_args().source.resolve()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=source, check=True)
    with tempfile.TemporaryDirectory() as tmp:
        records, denied = compare(source, Path(tmp))
    summary = dict(source=PIN, cases=len(records), lookups=sum(len(c['matched']['results']) for c in records),
                   requests=sum(len(c['paths']) for c in records), normalized_decoder_errors=3, status='passed')
    Path('benchmarks/results/sharepoint-graph.json').write_text(
        json.dumps(dict(summary=summary, rust_entra_denial=denied, cases=records), indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
