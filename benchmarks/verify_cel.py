#!/usr/bin/env python3
"""Record actual CEL candidate differences; never treats evaluation as product parity."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from verify_http import PIN

PROGRAM=r'''package main
import("bufio";"encoding/json";"fmt";"os";"time";"github.com/bytebase/bytebase/backend/common")
func main(){scanner:=bufio.NewScanner(os.Stdin);scanner.Buffer(make([]byte,4096),2*1024*1024);for scanner.Scan(){var v struct{Expression string `json:"expression"`;Seconds int64 `json:"seconds"`;Nanos int64 `json:"nanos"`};if err:=json.Unmarshal(scanner.Bytes(),&v);err!=nil{panic(err)};allowed,err:=common.EvalBindingCondition(v.Expression,time.Unix(v.Seconds,v.Nanos));var result map[string]any;if err!=nil{result=map[string]any{"kind":"error","error":err.Error()}}else{result=map[string]any{"kind":"value","allowed":allowed}};b,err:=json.Marshal(result);if err!=nil{panic(err)};fmt.Println(string(b))};if err:=scanner.Err();err!=nil{panic(err)}}
'''

def outcome(value):
    return {k:v for k,v in value.items() if k!='error'}

def main():
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--go',default='go');p.add_argument('--binary',type=Path,default=Path('target/debug/examples/cel_probe'));p.add_argument('--observe',action='store_true');p.add_argument('--variant',choices=['upstream','partial'],default='upstream');p.add_argument('--fixtures',type=Path);args=p.parse_args()
    source=args.source.resolve();assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/common','go.mod'],cwd=source,check=True)
    fixtures=args.fixtures or Path('benchmarks/fixtures/cel-expressions.json');cases=json.loads(fixtures.read_text());requests=[dict(expression=c['expression'],seconds=c.get('seconds',1700000000),nanos=c.get('nanos',123456789)) for c in cases]
    encoded=''.join(json.dumps(v)+'\n' for v in requests)
    with tempfile.TemporaryDirectory(prefix='bytebase-cel-') as folder:
        root=Path(folder);(root/'main.go').write_text(PROGRAM);(root/'go.mod').write_text(f'module cel-reference\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
        subprocess.run([args.go,'build','-mod=mod','-p=4','-o',str(root/'reference'),'.'],cwd=root,check=True)
        records=[];differences={}
        for zone in (['UTC','Asia/Ho_Chi_Minh'] if args.variant=='upstream' else ['UTC','Asia/Ho_Chi_Minh','America/New_York','Europe/London']):
            outputs=[]
            for binary in [root/'reference',args.binary.resolve()]:
                run=subprocess.run([str(binary)],input=encoded,capture_output=True,text=True,timeout=120,env=dict(os.environ,TZ=zone))
                assert run.returncode==0,(binary,run.returncode,run.stderr)
                outputs.append([json.loads(line) for line in run.stdout.splitlines()])
            assert len(outputs[0])==len(outputs[1])==len(cases)
            for case,request,go,rust in zip(cases,requests,*outputs,strict=True):
                name=zone+'/'+case['id']
                record=dict(id=name,timezone=zone,request=request,go=go,rust=rust,equal=outcome(go)==outcome(rust));records.append(record)
                if not record['equal']:differences[name]=dict(go=outcome(go),rust=outcome(rust))
    fixture_hash=hashlib.sha256(fixtures.read_bytes()).hexdigest()
    evidence=dict(source=PIN,candidate='cel-core 0.5.1' if args.variant=='upstream' else 'bytebase-cel 0.5.1-bb.1',fixture_sha256=fixture_hash,cases=len(records),equal=len(records)-len(differences),differences=differences,status='candidate evaluation; parity not established' if args.variant=='upstream' or differences else 'passed',services_cleaned=True)
    stem='cel' if args.variant=='upstream' else 'cel-partial'
    Path('benchmarks/results/'+stem+'-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    Path('benchmarks/results/'+stem+'-summary.json').write_text(json.dumps(evidence,indent=2)+'\n')
    if not args.observe and args.variant=='partial':
        assert not differences,('partial CEL parity differences',differences)
    elif not args.observe:
        expected=json.loads(Path('benchmarks/fixtures/cel-runtime-differences.json').read_text())
        assert expected['fixture_sha256']==fixture_hash,'fixture set changed without review'
        assert expected['differences']==differences,('unreviewed CEL outcome drift',differences)
    print(json.dumps(evidence,indent=2))
if __name__=='__main__':main()
