#!/usr/bin/env python3
"""Compare SharePoint folder normalization offline against the pinned Go package."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

from verify_http import PIN

PROGRAM = r'''package main
import (
    "encoding/json"
    "io"
    "os"
    "github.com/bytebase/bytebase/backend/plugin/sharepoint"
)
func main() {
    in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
    for {
        var raw string
        if err := in.Decode(&raw); err == io.EOF {return} else if err != nil {panic(err)}
        url, err := sharepoint.NormalizeURL(raw)
        result := map[string]string{"url":url}
        if err != nil {result = map[string]string{"error":err.Error()}}
        if err := out.Encode(result); err != nil {panic(err)}
    }
}
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--go', default='go')
    parser.add_argument('--binary', type=Path, default=Path('target/release/examples/sharepoint_url_probe'))
    args = parser.parse_args()
    source = args.source.resolve()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=source, check=True)
    tests = (source / 'backend/plugin/sharepoint/url_test.go').read_text()
    cases = [json.loads(s) for s in re.findall(r'\braw:\s*(".*?")', tests)]
    original = len(cases)
    assert original == 27, original
    host = 'https://demo.example.invalid'
    cases += [host + suffix for suffix in [
        '/Library/%2e%2E/folder', '/a/./b', '/a/%2fb', '/a/%2B+b', '/bad/%GG',
        '/:f:/R/library/Folder', '/:f:/r', '/:f:/R/teams', '/:f:/s', '/:z:/x/y',
        '/lib/Forms/View.aspx?RootFolder=%2Flib%2FTeam+Folder',
        '/lib/FORMS/list.ASPX?id=&RootFolder=%2Froot',
        '/lib/forms/list.aspx?id=%2Fa&id=%2Fb', '/lib/Forms/list.aspx?id=bad%XX',
        '/lib/_LAYOUTS/file', '/lib/folder.aspx/child', '/sites/team/lib/folder/',
        '/Documents/A%23B%3Fv', '/Documents/日本語', '/a/!$&\'()*+,;=:@~[]',
        '/a/#bad%zz', ':443/library', ':abc/lib', '/library?access=unused',
    ]]
    cases += ['HTTPS://DEMO.EXAMPLE.INVALID/library', 'https://user@demo.example.invalid/lib',
              '//demo.example.invalid/lib', 'https:///lib', 'https://É.example.invalid/test','https://%C3%89.example.invalid/test',
              'https://bad%2Fhost.invalid/lib', 'https://bad|host.invalid/lib', 'https://demo.example.invalid/Lib\nFolder']
    data = ''.join(json.dumps(raw)+'\n' for raw in cases)
    with tempfile.TemporaryDirectory() as tmp:
        main_file = Path(tmp) / 'main.go'
        main_file.write_text(PROGRAM)
        go = subprocess.check_output([args.go, 'run', '-p=4', main_file], input=data, cwd=source, text=True)
    rust = subprocess.check_output([args.binary], input=data, text=True)
    records = []
    for raw, left, right in zip(cases, go.splitlines(), rust.splitlines(), strict=True):
        assert json.loads(left) == json.loads(right), (raw, left, right)
        records.append(dict(raw=raw, matched=json.loads(left)))
    canonical = [r['matched']['url'] for r in records if 'url' in r['matched']]
    replay = subprocess.check_output([args.binary], input=''.join(json.dumps(s)+'\n' for s in canonical), text=True)
    assert [json.loads(s) for s in replay.splitlines()] == [dict(url=url) for url in canonical]
    summary = dict(source=PIN, upstream=original, cases=len(records), stable=len(canonical), status='passed')
    Path('benchmarks/results/sharepoint-url.json').write_text(json.dumps(dict(summary=summary, cases=records), indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
