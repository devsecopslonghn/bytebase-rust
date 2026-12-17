#!/usr/bin/env python3
"""Compare organization policies across workspace, project and environment scopes."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor

from verify_roles import rest_call
from verify_review_read import seed as review_seed, OWNER, USER


def seed(urls):
    review_seed(urls)
    for url in urls:
        sql(url,"""INSERT INTO policy(workspace,resource_type,resource,type,enforce,payload) VALUES
        ('ws-a','PROJECT','projects/alpha','IAM',true,'{"bindings":[{"role":"roles/projectOwner","members":["users/b@example.com"]}]}'),
        ('ws-a','PROJECT','projects/alpha','QUERY_DATA',true,'{"maximumResultRows":123,"disableDownload":true,"disableCopyData":true}'),
        ('ws-a','PROJECT','projects/alpha','REVIEW_AI',false,'{"content":"review this"}'),
        ('ws-a','PROJECT','projects/alpha','MASKING_EXEMPTION',true,'{"exemptions":[{"members":["users/b@example.com","groups/team","serviceAccounts/demo","workloadIdentities/robot","allUsers"],"condition":{"expression":"true"}}]}'),
        ('ws-a','WORKSPACE','workspaces/ws-a','MASKING_RULE',true,'{"rules":[{"id":"one","condition":{"expression":"true"},"algorithm":{"fullMask":{"substitution":"x"}}}]}'),
        ('ws-a','WORKSPACE','workspaces/ws-a','QUERY_DATA',true,'{"maximumResultRows":42,"allowAdminDataSource":true}'),
        ('ws-a','ENVIRONMENT','environments/prod','ROLLOUT',true,'{"roles":["roles/projectOwner"],"automatic":true}')""")

def policy_state(url):
    return json.loads(sql(url,"""SELECT json_agg(json_build_array(workspace,resource_type,resource,type,payload,enforce,inherit_from_parent)
        ORDER BY workspace,resource_type,resource,type) FROM policy"""))

def verify(urls,ports):
    seed(urls)
    initial=list(map(policy_state,urls))
    assert initial[0]==initial[1]
    records=[]
    def check(label,status=200,*,parent='projects/alpha',key=None,subject=OWNER,rest=False,**opts):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        method='GetPolicy' if key else 'ListPolicies'
        name=parent+'/policies'+('/'+key if key else '')
        def request(port):
            if rest:
                from urllib.parse import urlencode
                return rest_call(port,'GET','/v1/'+name+'?'+urlencode(opts),None,headers)
            return call(port,dict(name=name) if key else dict(parent=parent,**opts),'','/bytebase.v1.OrgPolicyService/'+method,headers)
        a,b=map(request,ports)
        assert a==b and a['status']==status,(label,str(a)[:1100],str(b)[:1100])
        records.append(dict(name=label,status=status,body=a['body']))
        return a['body']
    ws='workspaces/ws-a'
    prod='environments/prod'
    for key in [None,'tag']:
        suffix=' get' if key else ' list'
        check('anonymous'+suffix,401,subject='',key=key)
        check('project'+suffix,key=key)
        check('owner'+suffix,key=key,subject=USER)
        check('REST'+suffix,key=key,rest=True)
        check('archived'+suffix,key=key,parent='projects/archived')
        check('outside'+suffix,404,key=key,parent='projects/outside')
        check('unknown'+suffix,404,key=key,parent='projects/unknown')
    check('workspace',parent=ws)
    check('environment',parent=prod)
    check('member list',403,parent=ws,subject=USER)
    check('project wild',parent='projects/-')
    check('env wild',parent='environments/-')
    check('member wild',403,parent='projects/-',subject=USER)
    check('filter',policyType='TAG')
    check('disabled filter',policyType='REVIEW_AI')
    check('include disabled',showDeleted=True)
    check('REST filter',policyType='DATA_QUERY',rest=True)
    check('REST show',policy_type='REVIEW_AI',show_deleted='true',rest=True)
    check('unspecified',400,policyType='POLICY_TYPE_UNSPECIFIED')
    check('invalid',400,policyType=100)
    check('workspace mismatch',403,parent='workspaces/old')
    check('rollout',key='rollout_policy',parent=prod)
    check('rollout default',key='rollout_policy',parent='environments/dev')
    check('review default',key='review_rule',parent=ws)
    check('missing project review',404,key='review_rule')
    check('query data',key='DATA_QUERY',parent=ws)
    check('masking',key='masking_rule',parent=ws)
    check('masking denied',403,key='masking_rule',parent=ws,subject=USER)
    check('exemption',key='masking_exemption',subject=USER)
    check('disabled get',key='review_ai')
    check('missing tag',404,key='tag',parent=ws)
    check('invalid key',400,key='invalid')
    check('invalid scope',400,key='rollout_policy')
    check('wild get',404,key='tag',parent='projects/-')
    check('foreign workspace get',403,key='review_rule',parent='workspaces/old')
    check('unknown parent',400,parent='other/key')
    check('empty parent',400,parent='')
    check('env wildcard get',400,key='tag',parent='environments/-')
    check('member query data',parent=ws,key='data_query',subject=USER)
    check('review rule on env',404,key='review_rule',parent=prod)
    check('missing member exemption',404,key='masking_exemption',parent='projects/archived',subject=USER)
    check('REST invalid enum',400,policyType='nope',rest=True)
    check('REST numeric filter',policyType=4,rest=True)
    check('REST invalid bool',400,showDeleted='maybe',rest=True)
    check('unset key',400,key='policy_type_unspecified')
    assert initial==list(map(policy_state,urls))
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
    with tempfile.TemporaryDirectory(prefix='bb-org-read-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='org-read') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/org-read.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert policy_state(urls[0])==policy_state(urls[1])

    summary=dict(web_calls=len(web)*2,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/org-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
