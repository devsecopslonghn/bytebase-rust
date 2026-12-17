#!/usr/bin/env python3
"""Run bounded parser/resource shapes in separate Go/Rust processes; crashes are failures."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from verify_cel import PROGRAM,outcome
from verify_http import PIN

def cases():
    for n in [100,249,250,251,300]:
        yield f'parentheses-{n}','('*n+'true'+')'*n
    for n in [10,249,250,251,300]:
        yield f'addition-{n}','+'.join(['1']*(n+1))+' > 0'
        yield f'member-call-{n}','"x"'+'.trim()'*n+' == "x"'
        yield f'global-call-{n}','string('*n+'1'+')'*n+' == "1"'
    for n in [100,1000,9999,10000]:
        yield f'not-{n}','!'*n+'true'
        yield f'and-{n}',' && '.join(['true']*n)
    for n in [1_048_576,1_048_577]:
        yield f'codepoints-{n}','"'+'x'*(n-2)+'"'
        yield f'unicode-codepoints-{n}','"'+'é'*(n-2)+'"'

def main():
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--go',default='go');p.add_argument('--binary',type=Path,default=Path('target/debug/examples/iam_condition_probe'));p.add_argument('--observe',action='store_true');a=p.parse_args();source=a.source.resolve();records=[]
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/common','go.mod'],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bytebase-cel-limits-') as folder:
        root=Path(folder);(root/'main.go').write_text(PROGRAM.replace('2*1024*1024','8*1024*1024'));(root/'go.mod').write_text(f'module cel-limits-reference\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
        subprocess.run([a.go,'build','-mod=mod','-p=4','-o',str(root/'reference'),'.'],cwd=root,check=True)
        for name,expr in cases():
            values=[]
            for binary in [root/'reference',a.binary.resolve()]:
                run=subprocess.run([str(binary)],input=json.dumps(dict(expression=expr,seconds=1700000000,nanos=0),ensure_ascii=False)+'\n',text=True,capture_output=True,timeout=20,env=dict(os.environ,TZ='UTC'))
                if run.returncode:values.append(dict(kind='process-error',exit=run.returncode,diagnostic=run.stderr[:2000]))
                else:
                    v=json.loads(run.stdout);v['error']=v.get('error','')[:2000] if 'error' in v else ''
                    if not v['error']:v.pop('error')
                    values.append(v)
            equal=outcome(values[0])==outcome(values[1]) and values[0]['kind']!='process-error'
            records.append(dict(name=name,expression_sha256=hashlib.sha256(expr.encode()).hexdigest(),codepoints=len(expr),go=values[0],rust=values[1],equal=equal))
    Path('benchmarks/results/cel-limits-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    summary=dict(source=PIN,cases=len(records),equal=sum(r['equal'] for r in records),differences=[r['name'] for r in records if not r['equal']],status='passed' if all(r['equal'] for r in records) else 'differences',services_cleaned=True)
    print(json.dumps(summary,indent=2))
    if not a.observe:assert all(r['equal'] for r in records),summary
if __name__=='__main__':main()
