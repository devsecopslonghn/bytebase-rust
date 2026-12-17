#!/usr/bin/env python3
"""Compare approval type updates, permissions, previews and redacted audits."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_workspace_rotate import licensed_pair
from verify_roles import rest_call
from verify_org_read import OWNER,USER,seed


def verify(urls,ports,plan='FREE',license=None):
    seed(urls)
    if license:
        for url in urls:
            sql(url,f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
    records=[]
    def check(label,key,value,mask,status=200,*,allow=False,preview=False,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        name='settings/'+key
        setting=dict(name=name,value=value)
        req=dict(setting=setting,allowMissing=allow,validateOnly=preview)
        if mask is not None:req['updateMask']=mask
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                from urllib.parse import urlencode
                reply=rest_call(port,'PATCH','/v1/'+name+'?'+urlencode({k:v for k,v in req.items() if k!='setting'}),setting,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.SettingService/UpdateSetting',headers)
            after=state(url)
            audit=snapshot(url)['audit']
            if preview or status!=200:assert before==after,label
            assert 'fixture-private' not in json.dumps(audit),label
            # Go prototext varies spaces between fields by build. Preserve quoted values.
            if label=='blank role':
                for error in [reply['body'],audit[0]['status']]:
                    error['message']=error['message'].replace('"  roles:', '" roles:').replace('}  title:', '} title:').replace('"  description:', '" description:')
            answers.append((reply,audit,after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert one==two,label
        records.append(dict(plan=plan,name=label,status=status,body=a['body'],audit=left))
    def save(label,rules,status=200,**opts):
        check(label,'WORKSPACE_APPROVAL',dict(workspaceApproval=dict(rules=rules)),None,status,allow=True,**opts)
    def rule(expr,source='CHANGE_DATABASE',roles=None):
        return dict(condition=dict(expression=expr),source=source,template=dict(title='Review',description='Test',flow=dict(roles=roles or [])))
    save('anonymous',[],401,subject='')
    save('member',[],403,subject=USER)
    if plan=='FREE':
        save('plan',[],403)
    else:
        save('removed',[rule('true',3)],400)
        save('no template',[dict(source='REQUEST_ROLE')],400)
        save('no flow',[dict(template={})],400)
        save('blank role',[rule('true',roles=['roles/test','  '])],400)
        save('fallback invalid',[rule('resource.environment_id == "prod"','SOURCE_UNSPECIFIED')],400)
        save('unknown',[rule('missing == 1')],400)
        save('wrong scope',[rule('"test" in issue.labels','REQUEST_ACCESS')],400)
        save('empty',[rule('')])
        save('literal',[rule('true','REQUEST_ROLE')])
        save('preview',[rule('resource.project_id == "alpha"','SOURCE_UNSPECIFIED')],preview=True)
        save('rules',[
            rule('"review" in issue.labels && statement.affected_rows > 3',roles=['roles/a','roles/b']),
            rule('request.unmask || request.data_export','REQUEST_ACCESS'),
            rule('request.expiration_days > 2 && request.role == "viewer"','REQUEST_ROLE'),
            rule('resource.environment_id == "prod"','CREATE_DATABASE'),
            rule('resource.project_id == "alpha"','SOURCE_UNSPECIFIED')])
        save('clear',[],rest=True)
    return records

def state(url):
    return sql(url,"SELECT json_agg(s ORDER BY workspace,name) FROM setting s WHERE name!='SYSTEM'")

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
    with tempfile.TemporaryDirectory(prefix='bb-approval-write-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='approval-write') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/approval-write.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert state(urls[0])==state(urls[1])


        licensed=root/'licensed'
        licensed.mkdir()
        paid_go,paid_rust,key,plans=licensed_pair(source,licensed,plans=True)
        for plan in ('ENTERPRISE',):
            data=root/plan
            data.mkdir()
            with servers(data,paid_go,paid_rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='approval-write-'+plan) as (urls,p,q):
                records.extend(verify(urls,[p,q],plan,plans[plan]))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/approval-write-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
