#!/usr/bin/env python3
"""Compare Rust project query and projection with the authorized Go ListProjects RPC."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN, call, jwt, servers, sql

METHOD='/bytebase.v1.ProjectService/ListProjects'


def verify(urls,port,probe):
    for url in urls:
        sql(url, """INSERT INTO workspace(resource_id) VALUES ('ws-b');
           INSERT INTO project(workspace,resource_id,name,deleted,setting) VALUES
           ('ws-a','default','Legacy',false,'{}'),
           ('ws-a','default-ws-a','Default',false,'{}'),
           ('ws-a','alpha','Alpha mixed_%',false,'{"labels":{"env":"prod","cost-center":"finance"},"enforceSqlReview":true,
           "executionRetryPolicy":{"maximumRetries":2},"forceIssueLabels":true,"issueLabels":[{"value":"a","group":"Team"}],
           "allowRequestRole":true,"exportSetting":{"sharepoint":{"url":"https://sharepoint.example.invalid"}}}'),
           ('ws-a','beta','Shared',false,'{"labels":{"env":"test"}}'),
           ('ws-a','gamma','Shared',false,'{}'),
           ('ws-a','archive','Hidden',true,'{}'),
           ('ws-b','outside','Outside',false,'{}');
           INSERT INTO project_webhook(resource_id,project,payload) VALUES
           ('hook-a','alpha','{"type":"TEAMS","title":"workflow","url":"https://portal.powerplatform.com/hidden-fixture","activities":["ISSUE_APPROVED"]}'),
           ('hook-b','beta','{"type":"SLACK","title":"room","url":"https://hooks.example.invalid/hidden-fixture","directMessage":true}');
           INSERT INTO project(workspace,resource_id,name)
           SELECT 'ws-a','p-'||lpad(i::text,4,'0'),'Repeated' FROM generate_series(1,1001) AS i;""")
    records=[]
    def compare(name,**req):
        left=call(port,req,'',METHOD,{'Authorization':'Bearer '+jwt()})['body']
        probe.stdin.write(json.dumps(req)+'\n')
        probe.stdin.flush()
        right=json.loads(probe.stdout.readline())
        assert 'hidden-fixture' not in json.dumps([left,right])
        assert 'projects/outside' not in json.dumps([left,right])
        diagnostics = {}
        if name in ('bad-base64','bad-wire','negative-offset'):
            diagnostics=dict(go=left['message'],rust=right['message'])
        if name in ('bad-base64','bad-wire'):
            for body in (left,right):
                assert body['code']=='invalid_argument' and body['message'].startswith('invalid page token: ')
                body['message']=': '.join(body['message'].split(': ',2)[:2])
        assert left==right,(name,str(left)[:680],str(right)[:680])
        encoded=json.dumps(left,sort_keys=True).encode()
        item=dict(name=name,rows=len(left.get('projects',[])),sha256=hashlib.sha256(encoded).hexdigest())
        if len(encoded)<2500:item['matched']=left
        if diagnostics:item['diagnostics']=diagnostics
        records.append(item)
        return left
    first=compare('default')
    assert len(first['projects'])==10
    compare('changed-size',pageToken=first['nextPageToken'],pageSize=3)
    compare('negative-size',pageSize=-1)
    cap=compare('cap',pageSize=3000)
    assert len(cap['projects'])==1000
    last=compare('last',pageToken=cap['nextPageToken'])
    assert 'nextPageToken' not in last
    compare('archived',showDeleted=True)
    compare('upper-bound',pageToken='CAIQBBoCCAE=',pageSize=3)
    compare('bad-base64',pageToken='?')
    compare('bad-wire',pageToken='/w==')
    compare('negative-limit',pageToken=base64.b64encode(b'\x08'+b'\xff'*9+b'\x01').decode())
    compare('repeated-offset',pageToken='EAEQAg==')
    compare('unknown-field',pageToken='EAJgAQ==')
    compare('negative-offset',pageToken=base64.b64encode(b'\x10'+b'\xff'*9+b'\x01').decode())
    for order in ['title','title asc','title desc',' title  desc ','title DESC','title, name','id',' , ']:
        compare('order-'+order,orderBy=order)
    for expr in ['name == "Shared"','"Shared" == name','resource_id == "alpha"','exclude_default == true',
                 'exclude_default == false','state == "ACTIVE"','state == "STATE_DELETED"',
                 'state == "DELETED"','state == "UNKNOWN"','state == 1','name.contains("MiXed")',
                 'name.contains("_%")','resource_id.contains("ALP")','labels.env == "prod"',
                 'labels["cost-center"] == "finance"','labels.env in ["prod","test"]',
                 'labels.env in []','labels.env in [1]','name in ["Shared"]','name != "a"',
                 '(name == "Shared" || resource_id == "alpha") && exclude_default == true',
                 'invalid syntax {{','unsupported == "foo"','name.matches("abc")','name.contains("a%")','labels.env == "test"',
                 'name == "O\'Connor"']:
        compare('filter-'+expr,filter=expr,showDeleted=True)
    return records

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go',default='go')
    parser.add_argument('--go-binary',type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/bytebase-rust'))
    parser.add_argument('--probe',type=Path,default=Path('target/release/examples/project_probe'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    records=[]
    with tempfile.TemporaryDirectory(prefix='bb-project-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='project-list') as (urls,port,_):
            with subprocess.Popen([args.probe],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
                                  env=dict(os.environ,TEST_METADATA_URL=urls[1])) as probe:
                try:records=verify(urls,port,probe)
                finally:probe.stdin.close()
                assert probe.wait(timeout=10)==0
    Path('benchmarks/results/project-list-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    summary=json.dumps(dict(source=PIN,cases=len(records),oracle='Go HA ListProjects',
        rust='project query probe',services_cleaned=True,status='passed'),indent=2)
    Path('benchmarks/results/project-list-summary.json').write_text(summary+'\n')
    print(summary)


if __name__=='__main__':
    main()
