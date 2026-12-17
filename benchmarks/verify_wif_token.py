#!/usr/bin/env python3
"""Compare verified actors and refusals with pinned Go ValidateToken using transient keys."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from verify_http import PIN


def signed_cases(source):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        oracle = Path(__file__).resolve().parent / 'oracles/wif_token.go'
        package = 'backend/plugin/idp/wif'
        overlay = root / 'overlay.json'
        overlay.write_text(json.dumps({'Replace': {str(source / package / 'signed_overlay_test.go'): str(oracle)}}))
        outputs = root / 'outputs'
        subprocess.run(['go', 'test', '-overlay', overlay, '-count=1', '-run', '^TestSignedOverlay$',
                        './' + package], cwd=source, check=True,
                       env=dict(os.environ, TOKEN_OUTPUT=str(outputs)))
        cases = [json.loads(line) for line in outputs.read_text().splitlines()]
    return cases


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--binary', type=Path, required=True)
    args = parser.parse_args()
    source = args.source.resolve()
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip()
    if revision != PIN:
        raise RuntimeError(revision)
    cases = signed_cases(source)
    expected = [case.pop('expected') for case in cases]
    actual = subprocess.check_output([args.binary], text=True, input=json.dumps(cases)).splitlines()
    accepted = []
    for case, left, right in zip(cases, expected, actual, strict=True):
        if left != json.loads(right):
            raise AssertionError((case['name'], left, right))
        if left:
            accepted.append(case['name'])
    if len(cases) != 63 or not accepted:
        raise AssertionError('incomplete coverage')
    print(json.dumps(dict(source=PIN, cases=len(cases), accepted=accepted, status='passed')))


if __name__ == '__main__':
    main()
