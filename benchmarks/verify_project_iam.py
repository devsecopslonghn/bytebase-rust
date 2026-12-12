#!/usr/bin/env python3
"""Exercise project IAM reads on isolated Go and Rust metadata, including audit records."""
import argparse
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
from verify_project_create import snapshot
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor

ROBOT = 'robot@service.bytebase.com'


def verify(urls, ports):
    records=[]
    expressions=[
        'resource.database == "instances/test/databases/one" && resource.table_name in ["one","two"]',
        'request.time < timestamp("2026-01-01T00:00:00Z")',
        'resource.schema_name == "bb" || request.time < timestamp("2026-01-01T00:00:00Z")',
        'resource.environment_id in ["prod"]',
        'resource.database.startsWith("instances/")',
        'resource.database == "a" && resource.schema_name == "s" && resource.table_name in ["t"]',
        'true',
    ]
    bindings=[
        dict(role='roles/projectOwner', members=['users/a@example.com','groups/g@example.com',
             'serviceAccounts/'+ROBOT,'workloadIdentities/w@example.com','allUsers','','legacy']),
        dict(role='roles/empty',members=['']),
        *[dict(role='roles/sqlEditorUser',members=['users/a@example.com'],
               condition=dict(expression=e,title='scope')) for e in expressions],
    ]
    for url in urls:
        sql(url, f"""INSERT INTO workspace(resource_id) VALUES ('ws-b');
        INSERT INTO project(resource_id,name,workspace,deleted) VALUES
            ('alpha','Title','ws-a',false),('beta','Other','ws-a',false),
            ('archive','Archived','ws-a',true),('outside','Other','ws-b',false);
        INSERT INTO policy(workspace,resource_type,resource,type,payload,updated_at) VALUES
            ('ws-a','PROJECT','projects/alpha','IAM','{json.dumps(dict(bindings=bindings))}',to_timestamp(1700000000.1239)),
            ('ws-a','PROJECT','projects/archive','IAM','{{}}',to_timestamp(1700000000.9999));
        DELETE FROM audit_log""")
    before=list(map(snapshot,urls))
    def compare(label, resource, status=200, subject='a@example.com', rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        results=[]
        for port in ports:
            if not rest:
                result=call(port,dict(resource=resource),'','/bytebase.v1.ProjectService/GetIamPolicy',headers)
            else:
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
                try:
                    conn.request('GET','/v1/'+resource+':getIamPolicy',headers=headers)
                    res=conn.getresponse()
                    result=dict(status=res.status,body=json.loads(res.read()),cookies=res.headers.get_all('Set-Cookie',[]))
                finally:
                    conn.close()
            results.append(result)
        if results[0]!=results[1]:
            for a,b in zip(*[r['body'].get('bindings',[]) for r in results]):
                assert a==b,(label,a,b)
        assert results[0]==results[1] and results[0]['status']==status,(label,results)
        records.append(dict(name=label,status=status,response=results[0]['body']))
    compare('anonymous','projects/alpha',401,'')
    compare('denied','projects/beta',403,ROBOT)
    compare('missing','projects/missing',404)
    compare('other workspace','projects/outside',404)
    compare('malformed','bad',400)
    compare('prefix','workspaces/ws-a',400)
    compare('no policy','projects/beta')
    compare('empty archived','projects/archive')
    compare('conditions','projects/alpha')
    compare('project grant','projects/alpha',200,ROBOT)
    compare('rest','projects/alpha',rest=True)
    compare('rest denied','projects/beta',403,ROBOT,True)
    assert before==list(map(snapshot,urls))
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go',default='go')
    parser.add_argument('--go-binary',type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/bytebase-rust'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-iam-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='project-iam') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/project-iam.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(), text=True))
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/project-iam-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
