#!/usr/bin/env python3
"""Compare organization policy deletion, missing defaults, permissions and audit records."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_org_read import seed,policy_state,OWNER,USER


def verify(urls,ports):
    seed(urls)
    records=[]
    def check(label,status=200,*,parent='projects/alpha',key='tag',subject=OWNER,rest=False,name=None):
        name=name or parent+'/policies/'+key
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=policy_state(url)
            if rest:
                reply=rest_call(port,'DELETE','/v1/'+name,None,headers)
            else:
                reply=call(port,dict(name=name),'','/bytebase.v1.OrgPolicyService/DeletePolicy',headers)
            after=policy_state(url)
            if reply['status']!=200:
                assert after==before,label
            else:
                assert len(after)==len(before)-1,label
            answers.append((reply,snapshot(url)['audit'],after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert one==two,label
        records.append(dict(name=label,status=status,body=a['body'],audit=left))
    ws='workspaces/ws-a'
    prod='environments/prod'
    check('anonymous',401,subject='')
    check('malformed',400,name='bad')
    check('bad type',400,key='bad')
    check('wildcard',404,parent='projects/-')
    check('invalid scope',400,parent='environments/-')
    check('missing project',404,parent='projects/unknown')
    check('outside',404,parent='projects/outside')
    check('foreign ws',403,parent='workspaces/old')
    check('no review default',404,parent=ws,key='review_rule')
    check('no rollout default',404,parent='environments/dev',key='rollout_policy')
    check('member',403,parent=prod,subject=USER)
    check('masking denied',403,parent=ws,key='masking_rule',subject=USER)
    check('project owner',key='masking_exemption',subject=USER)
    check('disabled',key='review_ai')
    check('tag',rest=True)
    check('absent',404)
    check('archived',parent='projects/archived')
    check('rollout',parent=prod,key='rollout_policy',rest=True)
    check('masking',parent=ws,key='masking_rule')
    check('workspace',parent=ws,key='data_query',rest=True)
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
    with tempfile.TemporaryDirectory(prefix='bb-org-delete-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='org-delete') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/org-delete.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert policy_state(urls[0])==policy_state(urls[1])

    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/org-delete-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
