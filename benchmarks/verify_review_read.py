#!/usr/bin/env python3
"""Compare SQL review configuration reads and active tag references."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call

OWNER='a@example.com'
USER='b@example.com'

def seed(urls):
    rules=[]
    for kind,payload in [
        ('NAMING_TABLE',dict(namingPayload=dict(format='^[a-z]+$',maxLength=32))),
        ('STATEMENT_INSERT_ROW_LIMIT',dict(numberPayload=dict(number=100))),
        ('COLUMN_REQUIRED',dict(stringArrayPayload=dict(list=['id','created_at']))),
        ('COLUMN_COMMENT',dict(commentConventionPayload=dict(required=True,maxLength=80))),
        ('NAMING_IDENTIFIER_CASE',dict(namingCasePayload=dict(upper=True))),
        ('STATEMENT_SELECT_NO_SELECT_ALL',{}),
    ]:
        rules.append(dict(type=kind,level='WARNING',engine='POSTGRES',**payload))
    for url in urls:
        sql(url,"""UPDATE policy SET payload=jsonb_set(payload,'{bindings,1}','{"role":"roles/workspaceMember","members":["users/b@example.com"]}') WHERE type='IAM';
        INSERT INTO review_config(id,workspace,name,enabled,payload) VALUES
        ('sample','ws-a','Sample',true,'"""+json.dumps(dict(sqlReviewRules=rules))+"""'),
        ('empty','ws-a','Disabled',false,'{}'),('foreign','old','Other',true,'{}');
        INSERT INTO project(workspace,resource_id,name,deleted) VALUES
        ('ws-a','alpha','Alpha',false),('ws-a','archived','Archive',true),('old','outside','Other',false);
        INSERT INTO setting(workspace,name,value) VALUES ('ws-a','ENVIRONMENT','{"environments":[{"id":"prod"}]}');
        INSERT INTO policy(workspace,resource_type,resource,type,enforce,payload)
          SELECT ws,t,r,'TAG',active,'{"tags":{"bb.tag.review_config":"reviewConfigs/sample","keep":"value"}}'::jsonb
          FROM (VALUES ('ws-a','PROJECT','projects/alpha',true),('ws-a','PROJECT','projects/archived',true),
          ('ws-a','PROJECT','projects/missing',true),('ws-a','ENVIRONMENT','environments/prod',true),
          ('ws-a','ENVIRONMENT','environments/gone',true),('old','PROJECT','projects/outside',true),
          ('ws-a','PROJECT','projects/disabled',false)) v(ws,t,r,active)""")

def verify(urls,ports):
    seed(urls)
    records=[]
    def check(label,name=None,status=200,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        method='ListReviewConfigs' if name is None else 'GetReviewConfig'
        def request(port):
            if rest:
                return rest_call(port,'GET','/v1/'+(name or 'reviewConfigs'),None,headers)
            return call(port,{} if name is None else dict(name=name),'','/bytebase.v1.ReviewConfigService/'+method,headers)
        a,b=map(request,ports)
        assert a==b and a['status']==status,(label,str(a)[-330:],str(b)[-330:])
        records.append(dict(name=label,status=status,body=a['body']))
        return a['body']
    sample='reviewConfigs/sample'
    check('anonymous',status=401,subject='')
    check('anonymous get',sample,401,subject='')
    assert len(check('list')['reviewConfigs'])==2
    item=check('get',sample)
    assert len(item['rules'])==6 and sorted(item['resources'])==['environments/prod','projects/alpha','projects/archived']
    check('disabled','reviewConfigs/empty')
    check('workspace member',sample,subject=USER)
    check('member list',subject=USER)
    check('REST list',rest=True)
    check('REST get',sample,rest=True)
    check('absent','reviewConfigs/missing',404)
    check('outside','reviewConfigs/foreign',404,rest=True)
    check('empty name','',400)
    check('wrong prefix','roles/sample',400)
    check('nested','reviewConfigs/sample/extra',400)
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
    with tempfile.TemporaryDirectory(prefix='bb-review-read-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='review-read') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/review-read.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            for url in urls:
                sql(url,"DELETE FROM audit_log")
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=len(web)*2,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/review-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
