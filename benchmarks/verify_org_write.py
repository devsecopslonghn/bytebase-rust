#!/usr/bin/env python3
"""Compare organization policy creation, field masks, permissions and audit records."""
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


def verify(urls,ports,plan="FREE",license=None):
    seed(urls)
    if license:
        for url in urls:
            sql(url,f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
    records=[]
    ws='workspaces/ws-a'
    project='projects/alpha'
    prod='environments/prod'
    tag=dict(type='TAG',tagPolicy=dict(tags={'team':'abc'}))
    rollout=dict(type='ROLLOUT_POLICY',rolloutPolicy=dict(automatic=True,roles=['roles/projectOwner']))
    review=dict(type='REVIEW_RULE',reviewRulePolicy=dict(rules=['SYNTAX','WALK_THROUGH']))
    def check(label,status=200,*,parent=project,policy=None,key=None,rest=False,subject=OWNER,**opts):
        method='UpdatePolicy' if key else 'CreatePolicy'
        name=parent+'/policies'+('/'+key if key else '')
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=policy_state(url)
            if rest:
                from urllib.parse import urlencode
                reply=rest_call(port,'PATCH' if key else 'POST','/v1/'+name+'?'+urlencode(opts),policy,headers)
            else:
                req=dict(policy=policy,**opts)
                if key:
                    req['policy']=dict(policy or {},name=name)
                else:
                    req['parent']=parent
                reply=call(port,req,'','/bytebase.v1.OrgPolicyService/'+method,headers)
            after=policy_state(url)
            if status!=200:
                assert before==after,label
            answers.append((reply,snapshot(url)['audit'],after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert one==two,(label,[r for r in one if r not in two],[r for r in two if r not in one])
        records.append(dict(plan=plan,name=label,status=status,body=a['body'],audit=left))
    if plan!='FREE':
        query=dict(type='DATA_QUERY',queryDataPolicy=dict(maximumResultRows=213,disableDownload=True))
        check('query',policy=query)
        check('query patch',policy=query,key='data_query',updateMask='queryDataPolicy')
        check('removed export',400,policy=dict(query,queryDataPolicy=dict(disableExport=True)))
        check('copy control',403 if plan=='TEAM' else 200,parent=ws,policy=dict(query,queryDataPolicy=dict(disableCopyData=True)))
        ai=dict(type='REVIEW_AI',reviewAiPolicy=dict(content='check keys'))
        check('AI',403 if plan=='TEAM' else 200,policy=ai)
        if plan=='TEAM':
            return records
        check('blank',400,policy=dict(ai,reviewAiPolicy=dict(content='  ')))
        check('AI patch',key='review_ai',policy=ai,updateMask='reviewAiPolicy')
        rule=dict(id='one',condition=dict(expression='resource.column_name == "example"'),algorithm=dict(fullMask=dict(substitution='x')))
        def rules(*items):
            return dict(type='MASKING_RULE',maskingRulePolicy=dict(rules=items))
        check('mask rule',parent=ws,policy=rules(rule))
        check('mask denied',403,parent=ws,policy=rules(rule),subject=USER)
        check('duplicate IDs',400,parent=ws,policy=rules(rule,rule))
        check('no ID',400,parent=ws,policy=rules(dict(rule,id='')))
        check('no condition',400,parent=ws,policy=rules(dict(id='one')))
        check('non boolean',400,parent=ws,policy=rules(dict(rule,condition=dict(expression='1'))))
        check('both',400,parent=ws,policy=rules(dict(rule,semanticType='legacy')))
        check('no algorithm variant',400,parent=ws,policy=rules(dict(rule,algorithm={})))
        check('long substitution',400,parent=ws,policy=rules(dict(rule,algorithm=dict(fullMask=dict(substitution='x'*17)))))
        check('invalid slice',400,parent=ws,policy=rules(dict(rule,algorithm=dict(rangeMask=dict(slices=[dict(start=1,end=1)])))))
        check('mask update',parent=ws,key='masking_rule',updateMask='maskingRulePolicy',
              policy=rules(dict(rule,algorithm=dict(md5Mask=dict(salt='fixture')))))
        def exemption(member):
            return dict(type='MASKING_EXEMPTION',maskingExemptionPolicy=dict(exemptions=[dict(members=[member],condition=dict(expression='true'))]))
        check('exemption',policy=exemption('user:b@example.com'))
        check('bad member',400,policy=exemption('oops'))
        check('exemption patch',subject=USER,key='masking_exemption',updateMask='maskingExemptionPolicy',policy=exemption('group:team'))
        return records
    check('anonymous',401,policy=tag,subject='')
    check('missing',400)
    check('unspecified',400,policy={})
    check('tag missing payload',500,policy=dict(type='TAG'))
    check('missing project',404,policy=tag,parent='projects/unknown')
    check('elsewhere',403,policy=review,parent='workspaces/old')
    check('wrong scope',400,parent=ws,policy=tag)
    check('denied',403,parent=prod,policy=tag,subject=USER)
    check('upsert',policy=tag)
    check('overwrite',policy=dict(tag,inheritFromParent=True,enforce=False),subject=USER,rest=True)
    check('rollout',parent=prod,policy=rollout,rest=True)
    check('review',parent=ws,policy=review)
    check('review duplicate',400,parent=ws,policy=dict(review,reviewRulePolicy=dict(rules=['SYNTAX']*2)))
    check('review unspecified',400,parent=ws,policy=dict(review,reviewRulePolicy=dict(rules=[0])))
    check('review unknown',400,parent=ws,policy=dict(review,reviewRulePolicy=dict(rules=[999])))
    check('no review rules',400,parent=ws,policy=dict(type='REVIEW_RULE'))
    check('data query',403,policy=dict(type='DATA_QUERY',queryDataPolicy={}))
    check('review AI',403,policy=dict(type='REVIEW_AI',reviewAiPolicy=dict(content='fixture')))
    check('masking rules',403,parent=ws,policy=dict(type='MASKING_RULE',maskingRulePolicy=dict(rules=[dict(id='one',condition=dict(expression='true'),algorithm=dict(md5Mask=dict(salt='fixture')))])))
    check('masking exemptions',403,policy=dict(type='MASKING_EXEMPTION',maskingExemptionPolicy={}))
    check('missing mask',400,key='tag',policy=tag)
    check('bad path',400,key='tag',policy=tag,updateMask='fooBar')
    check('wrong payload',400,key='tag',policy=review,updateMask='reviewRulePolicy')
    check('wrong declared type',400,key='tag',policy=review,updateMask='tagPolicy')
    check('missing row',404,key='review_rule',policy=review,updateMask='reviewRulePolicy')
    check('allow missing',key='review_rule',policy=review,allowMissing=True)
    check('update denied',403,parent=prod,key='tag',policy=tag,updateMask='tagPolicy',subject=USER)
    check('disable',key='tag',policy={},updateMask='enforce')
    check('patch tag',key='tag',policy=dict(tag,tagPolicy={}),updateMask='tagPolicy,inheritFromParent',subject=USER)
    check('enable',key='tag',policy=dict(enforce=True),updateMask='enforce',rest=True)
    check('rollout camel mask',400,parent=prod,key='rollout_policy',policy=dict(rollout,rolloutPolicy={}),updateMask='rolloutPolicy',rest=True)
    check('review camel mask',400,parent=ws,key='review_rule',policy=dict(review,reviewRulePolicy={}),updateMask='reviewRulePolicy',rest=True)
    check('rollout patch',parent=prod,key='rollout_policy',policy=dict(rollout,rolloutPolicy={}),updateMask='rollout_policy',rest=True)
    check('review patch',parent=ws,key='review_rule',policy=dict(review,reviewRulePolicy={}),updateMask='review_rule_policy',rest=True)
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
    with tempfile.TemporaryDirectory(prefix='bb-org-write-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='org-write') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/org-write.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert policy_state(urls[0])==policy_state(urls[1])

        from verify_workspace_rotate import licensed_pair
        licensed=root/'licensed'
        licensed.mkdir()
        paid_go,paid_rust,key,plans=licensed_pair(source,licensed,plans=True)
        for plan in ['TEAM','ENTERPRISE']:
            data=root/plan
            data.mkdir()
            with servers(data,paid_go,paid_rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='org-write-'+plan) as (urls,p,q):
                records.extend(verify(urls,[p,q],plan,plans[plan]))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/org-write-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
