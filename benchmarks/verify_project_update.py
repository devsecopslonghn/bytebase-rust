#!/usr/bin/env python3
"""Exercise UpdateProject on isolated Go and Rust metadata, including audit records."""
import argparse
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
from verify_project_create import snapshot
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor

METHOD = '/bytebase.v1.ProjectService/UpdateProject'
ROBOT = 'robot@service.bytebase.com'


def verify(urls, ports):
    for url in urls:
        sql(url, """INSERT INTO workspace(resource_id) VALUES ('ws-b');
          INSERT INTO project(resource_id,workspace,name,deleted,setting) VALUES
          ('alpha','ws-a','Initial',false,'{"labels":{"team":"blue"},"exportSetting":{"sharepoint":{"url":"https://demo.example.invalid/lib"}}}'),
          ('beta','ws-a','Other',false,'{}'),
          ('archive','ws-a','Hidden',true,'{}'),
          ('default','ws-a','Default',false,'{}'),
          ('default-ws-a','ws-a','Default',false,'{}'),
          ('outside','ws-b','Other',false,'{}');
          INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
          ('ws-a','PROJECT','projects/alpha','IAM','{"bindings":[{"role":"roles/projectOwner","members":["serviceAccounts/robot@service.bytebase.com"]}]}');
          INSERT INTO setting(workspace,name,value) VALUES
          ('ws-a','DATA_CLASSIFICATION','{"configs":[{"id":"first"},{"id":"second"}]}');
          CREATE FUNCTION fail_title() RETURNS trigger LANGUAGE plpgsql AS $$
          BEGIN IF NEW.name='failure' THEN RAISE EXCEPTION 'fixture update failure'; END IF; RETURN NEW; END $$;
          CREATE TRIGGER fail_title BEFORE UPDATE ON project FOR EACH ROW EXECUTE FUNCTION fail_title()""")
    records = []

    def compare(name, mask='title', fields=None, *, status=200, subject='a@example.com',
                project='alpha', rest=None, missing=False, absent=False):
        headers = {'Authorization': 'Bearer '+jwt(subject)} if subject else {}
        req = {}
        if not absent:
            req['project'] = dict(name='projects/'+project, **(fields or {}))
        if mask is not None:
            req['updateMask'] = mask
        if missing:
            req['allowMissing'] = True
        for url in urls:
            sql(url, 'DELETE FROM audit_log')
        before = snapshot(urls[0])
        results = []
        for port in ports:
            if rest is None:
                response = call(port, req, '', METHOD, headers)
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
                try:
                    conn.request('PATCH', '/v1/projects/'+project+rest, body=json.dumps(fields or {}),
                                 headers={**headers,'Content-Type':'application/json'})
                    res = conn.getresponse()
                    response = dict(status=res.status, body=json.loads(res.read()), cookies=res.headers.get_all('Set-Cookie', []))
                finally:
                    conn.close()
            results.append(response)
        assert results[0] == results[1] and results[0]['status'] == status, (name, *(str(r)[:650] for r in results))
        left, right = map(snapshot, urls)
        for key in left:
            assert left[key] == right[key], (name, key, str(left[key])[:840], str(right[key])[:840])
        assert left['policies'] == before['policies']
        if status != 200:
            assert before['projects'] == left['projects'], name
        records.append(dict(name=name, status=status, response=results[0]['body'], audit=left['audit']))
        return results[0]['body']

    compare('anonymous', subject='', status=401)
    compare('outside', project='outside', status=404)
    compare('missing', project='missing', missing=True, status=404)
    compare('archived', project='archive', status=404)
    compare('legacy-default', project='default', status=400)
    compare('default', project='default-ws-a', status=400)
    compare('project-required', absent=True, status=400)
    compare('mask-required', mask=None, status=400)
    compare('permission', subject=ROBOT, project='beta', status=403)
    compare('create-required', subject=ROBOT, missing=True, status=403)
    compare('owner', fields={'title':'Updated'}, subject=ROBOT)
    compare('workspace-both', fields={'title':'Both'}, missing=True)
    compare('unknown', mask='title,unknown', fields={'title':'ignored'}, status=400)
    compare('long-title', fields={'title':'x'*201}, status=400)
    compare('bad-label', mask='labels', fields={'labels':{'bad key':'value'}}, status=400)
    compare('bad-color', mask='issueLabels', fields={'issueLabels':[{'color':{'red':1.5}}]}, status=400)
    compare('classification-missing', mask='dataClassificationConfigId', fields={'dataClassificationConfigId':'bad'}, status=400)
    compare('classification', mask='dataClassificationConfigId', fields={'dataClassificationConfigId':'second'})
    compare('license', mask='exportSetting', fields={'exportSetting':{'sharepoint':{'url':'https://demo.example.invalid/lib'}}}, status=403)
    compare('clear-export', mask='exportSetting')
    compare('retry-default', mask='executionRetryPolicy')
    patch = dict(issueLabels=[{'value':'one','group':'team','color':{'blue':1,'alpha':1}}],
                 forceIssueLabels=True, enforceIssueTitle=True, enforceSqlReview=True, postgresDatabaseTenantMode=True,
                 allowSelfApproval=True, executionRetryPolicy={'maximumRetries':3}, ciSamplingSize=5,
                 parallelTasksPerRollout=2, requireIssueApproval=True, requirePlanCheckNoError=True,
                 allowRequestRole=True, allowJustInTimeAccess=True, allowLastPlanEditorApproval=True,
                 labels={'tier':'test'})
    compare('settings', mask=','.join(patch), fields=patch)
    compare('defaults', mask=','.join(patch))
    compare('redacted', fields={'title':'Clean','webhooks':[{'url':'https://demo.invalid/hidden-fixture'}]})
    compare('failed-write', fields={'title':'failure'}, status=500)
    compare('rest-inferred', fields={'allowSelfApproval':True,'title':'REST','labels':{'tier':'prod'}}, rest='')
    compare('rest-clear', fields={'allowSelfApproval':False,'ciSamplingSize':0,'labels':{}}, rest='')
    compare('rest-explicit', fields={'title':'Explicit','allowSelfApproval':True}, rest='?updateMask=title')
    compare('rest-snake', fields={'allowSelfApproval':True}, rest='?update_mask=allow_self_approval')
    compare('rest-camel-mask', fields={'allowSelfApproval':True}, rest='?updateMask=allowSelfApproval', status=400)
    compare('rest-nested', fields={'executionRetryPolicy':{'maximumRetries':4}}, rest='', status=400)
    compare('rest-allow-missing', fields={'title':'ignored'}, rest='?allowMissing=true', subject=ROBOT, status=403)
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
    with tempfile.TemporaryDirectory(prefix='bb-update-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='project-update') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/project-update.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(), text=True))
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/project-update-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
