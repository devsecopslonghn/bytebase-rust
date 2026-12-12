#!/usr/bin/env python3
"""Reproduce workspace defaults by invoking actual pinned Go Store.CreateWorkspace."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
from verify_sessions import database_pair
from verify_http import PIN

PROGRAM=r'''package main
import("context";"encoding/json";"os";"github.com/bytebase/bytebase/backend/store";"github.com/bytebase/bytebase/backend/common")
func main(){ctx:=context.Background();s,err:=store.New(ctx,os.Getenv("TEST_METADATA_URL"),false);if err!=nil{panic(err)};defer s.Close();const id="defaults-export";_,err=s.CreateWorkspace(ctx,&store.WorkspaceMessage{ResourceID:id},"defaults@example.com");if err!=nil{panic(err)};settings:=[]any{};rows,err:=s.GetDB().QueryContext(ctx,"SELECT name,value FROM setting WHERE workspace=$1 ORDER BY name",id);if err!=nil{panic(err)};for rows.Next(){var name,value string;if err:=rows.Scan(&name,&value);err!=nil{panic(err)};settings=append(settings,map[string]any{"name":name,"value":json.RawMessage(value)})};if err:=rows.Err();err!=nil{panic(err)};rows.Close();policies:=[]any{};rows,err=s.GetDB().QueryContext(ctx,"SELECT type,payload FROM policy WHERE workspace=$1 AND type<>'IAM' ORDER BY type",id);if err!=nil{panic(err)};for rows.Next(){var kind,payload string;if err:=rows.Scan(&kind,&payload);err!=nil{panic(err)};policies=append(policies,map[string]any{"kind":kind,"payload":json.RawMessage(payload)})};if err:=rows.Err();err!=nil{panic(err)};rows.Close();b,err:=json.Marshal(map[string]any{"settings":settings,"policies":policies,"default_project_id":common.DefaultProjectID(id)});if err!=nil{panic(err)};os.Stdout.Write(b)}
'''


def export(source, go):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/store','backend/component/masker','backend/common','backend/migrator/migration/LATEST.sql','go.mod'],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bytebase-workspace-defaults-') as folder:
        root=Path(folder);(root/'main.go').write_text(PROGRAM);(root/'go.mod').write_text(f'module workspace-defaults\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
        subprocess.run([go,'build','-mod=mod','-p=4','-o',str(root/'export'),'.'],cwd=root,check=True)
        with database_pair(source) as urls:
            result=json.loads(subprocess.check_output([str(root/'export')],env=dict(os.environ,TEST_METADATA_URL=urls[0]),text=True))
    workspace_source=(source/'backend/store/workspace.go').read_text()
    setting_block=workspace_source.split('settings := []defaultSetting{',1)[1].split('// Append additional settings',1)[0]
    setting_order=re.findall(r'\{storepb.SettingName_(\w+),',setting_block)
    policy_block=workspace_source.split('for _, p := range []struct {',1)[1].split('// Create default project',1)[0]
    policy_order=[name for name in re.findall(r'\{storepb.Policy_(\w+),',policy_block) if name!='IAM']
    assert set(setting_order)=={s['name'] for s in result['settings']} and len(setting_order)==7
    assert set(policy_order)=={s['kind'] for s in result['policies']} and len(policy_order)==2
    result['settings'].sort(key=lambda s:setting_order.index(s['name']))
    result['policies'].sort(key=lambda s:policy_order.index(s['kind']))
    result['source']=PIN
    assert len(result['settings'])==7 and len(result['policies'])==2
    return (json.dumps(result,indent=2,sort_keys=True)+'\n').encode()


def main():
    p=argparse.ArgumentParser();p.add_argument('--source',required=True,type=Path);p.add_argument('--go',default='go');p.add_argument('--check',action='store_true');a=p.parse_args()
    data=export(a.source.resolve(),a.go);path=Path('resources/workspace/defaults.json')
    if a.check:assert path.read_bytes()==data,'workspace defaults drift'
    else:path.write_bytes(data)
    print('sha256',hashlib.sha256(data).hexdigest())

if __name__=='__main__':main()
