#!/usr/bin/env python3
"""Export the actual plan config through source YAML + protobuf JSON parsing."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_http import PIN
PROGRAM=r'''package main
import("os";"encoding/json";"gopkg.in/yaml.v3";"google.golang.org/protobuf/encoding/protojson";v1 "github.com/bytebase/bytebase/backend/generated-go/v1")
func main(){raw,err:=os.ReadFile(os.Args[1]);if err!=nil{panic(err)};var generic map[string]any;if err:=yaml.Unmarshal(raw,&generic);err!=nil{panic(err)};b,err:=json.Marshal(generic);if err!=nil{panic(err)};conf:=&v1.PlanConfig{};if err:=protojson.Unmarshal(b,conf);err!=nil{panic(err)};b,err=protojson.Marshal(conf);if err!=nil{panic(err)};os.Stdout.Write(b)}
'''
def export(source,go):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/enterprise','go.mod'],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bytebase-plan-config-') as folder:
        root=Path(folder);(root/'main.go').write_text(PROGRAM)
        (root/'go.mod').write_text(f'module plan-export\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
        data=subprocess.check_output([go,'run','-mod=mod','.',str(source/'backend/enterprise/plan.yaml')],cwd=root,text=True)
    return json.dumps(json.loads(data),indent=2,sort_keys=True)+'\n'
def main():
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--go',default='go');p.add_argument('--check',action='store_true');args=p.parse_args()
    result=export(args.source.resolve(),args.go);target=Path('resources/license/plan.json')
    if args.check:assert target.read_text()==result,'plan config drift'
    else:target.write_text(result)
    for name in ['dev.pub.pem','prod.pub.pem']:assert (Path('resources/license')/name).read_bytes()==(args.source/'backend/enterprise/keys'/name).read_bytes()
    print('Pinned plan configuration and public keys match')
if __name__=='__main__':main()
