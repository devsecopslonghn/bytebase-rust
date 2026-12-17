#!/usr/bin/env python3
"""Compare Rust with package-private Go policy functions via a temporary test overlay."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from verify_http import PIN

ORACLE = '''package wif
import ("encoding/json"; "os"; "testing")
func TestPolicyOverlay(t *testing.T) {
    var cases []struct{
        Subject, Pattern string
        Payload map[string]any
        Audience, Allowed []string
    }
    data, err := os.ReadFile(os.Getenv("POLICY_INPUT"))
    if err != nil { t.Fatal(err) }
    if err := json.Unmarshal(data, &cases); err != nil { t.Fatal(err) }
    out, err := os.Create(os.Getenv("POLICY_OUTPUT"))
    if err != nil { t.Fatal(err) }
    defer out.Close()
    enc := json.NewEncoder(out)
    for _, c := range cases {
        message := ""
        if err := ValidateSubjectPattern(c.Pattern); err != nil { message = err.Error() }
        if err := enc.Encode([]any{message, matchSubject(c.Subject,c.Pattern,c.Payload),
            validateAudience(c.Audience,c.Allowed)}); err != nil { t.Fatal(err) }
    }
}
'''


def fixtures():
    claims = dict(repository_owner='org', repository_owner_id=10,
                  repository='org/api', repository_id='20')
    payloads = [{}, claims, dict(claims, repository_owner_id='010'),
                dict(claims, repository_id=21), dict(claims, repository_id=True),
                dict(claims, repository='org/new'), dict(claims, repository_owner='other')]
    subjects = ['repo:org/api:ref:main', 'repo:org@10/api@20:ref:main',
                'repo:org/api:ref:dev', 'repo:org/api:environment:prod', 'repo:org/api',
                'project_path:g/sub/p:ref:main', 'system:serviceaccount:ns:s', '', 'custom']
    patterns = ['', ' ', '*', 'r*', 'repo*', 'repo:*', 'repo:org*', 'repo:org/*',
                'repo:org@10/*', 'repo:org/api:*', 'repo:org@10/api@20:*',
                'repo:org@10/api@20:ref:main', 'repo:org/api:ref:m*',
                'repo:org@/api:*', 'repo:org/api@x:*', 'repo:org/api@20:environment:prod',
                'repo:org/api', 'project*', 'project_path:*', 'project_path:g/*',
                'system:serviceaccount:ns:*', 'custom']
    audiences = [([], []), ([''], ['']), ([' '], [' ']), (['api'], [' api ']),
                 (['x', 'api'], ['', 'other', 'api']), (['API'], ['api']), (['api'], [])]
    for subject in subjects:
        for pattern in patterns:
            for index, payload in enumerate(payloads):
                audience, allowed = audiences[index]
                yield dict(subject=subject, pattern=pattern, payload=payload,
                           audience=audience, allowed=allowed)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--binary', type=Path, required=True)
    args = parser.parse_args()
    source = args.source.resolve()
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip()
    if revision != PIN:
        raise RuntimeError(revision)
    cases = list(fixtures())
    data = json.dumps(cases)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        test = root / 'overlay_test.go'
        test.write_text(ORACLE)
        package = 'backend/plugin/idp/wif'
        overlay = root / 'overlay.json'
        overlay.write_text(json.dumps({'Replace': {str(source / package / test.name): str(test)}}))
        inputs, outputs = root / 'inputs', root / 'outputs'
        inputs.write_text(data)
        subprocess.run(['go', 'test', '-overlay', overlay, '-count=1', '-run', '^TestPolicyOverlay$',
                        './' + package], cwd=source, check=True,
                       env=dict(os.environ, POLICY_INPUT=str(inputs), POLICY_OUTPUT=str(outputs)))
        expected = outputs.read_text().splitlines()
    actual = subprocess.check_output([args.binary], text=True, input=data).splitlines()
    accepted = 0
    for case, left, right in zip(cases, expected, actual, strict=True):
        if json.loads(left) != json.loads(right):
            raise AssertionError((case, left, right))
        accepted += json.loads(right)[1]
    print(json.dumps(dict(source=PIN, cases=len(cases), subject_matches=accepted, status='passed')))


if __name__ == '__main__':
    main()
