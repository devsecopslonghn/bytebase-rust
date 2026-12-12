#!/usr/bin/env python3
"""Produce a reviewable fork patch after verifying pinned upstream source hashes."""
import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path

def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');args=p.parse_args()
    fork=Path('crates/bytebase-cel');manifest=json.loads((fork/'upstream-files.json').read_text())
    cargo_root=Path(os.environ.get('CARGO_HOME',str(Path.home()/'.cargo')))
    candidates=list((cargo_root/'registry/src').glob('*/cel-core-0.5.1'))
    assert len(candidates)==1,('expected fetched pinned cel-core source',candidates)
    upstream=candidates[0];patch=[]
    for name,digest in manifest['files'].items():
        original=(upstream/name).read_bytes();assert hashlib.sha256(original).hexdigest()==digest,('upstream source drift',name)
        patch.extend(difflib.unified_diff(original.decode().splitlines(True),(fork/name).read_text().splitlines(True),fromfile='a/'+name,tofile='b/'+name))
    actual={str(p.relative_to(fork)) for p in (fork/'src').rglob('*') if p.is_file()}
    assert actual==set(manifest['files']),'source files added/deleted outside fork manifest'
    result=''.join(patch);target=fork/'upstream.patch'
    if args.check:assert target.read_text()==result,'local fork patch drift'
    else:target.write_text(result)
    print('Verified pinned upstream hashes and local fork patch')
if __name__=='__main__':main()
