#!/usr/bin/env python3
"""Compare database group CEL matching, changes and audit records."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_org_read import seed as seed_project,OWNER,USER
from verify_workspace_rotate import licensed_pair


def seed(urls):
    seed_project(urls)
    for url in urls:
        sql(url,"""INSERT INTO instance(resource_id,workspace,project,environment) VALUES
            ('shared','ws-a',NULL,'prod'),('local','ws-a','alpha','test'),('foreign','old',NULL,'prod');
            INSERT INTO db(instance,name,project,environment,metadata,deleted) VALUES
            ('shared','demo','alpha',NULL,'{"labels":{"region":"west"}}',false),
            ('shared','sample','alpha','test','{}',false),
            ('shared','gone','alpha',NULL,'{}',true),
            ('local','demo','alpha','prod','{"labels":{"region":"east"}}',false),
            ('foreign','other','outside',NULL,'{}',false);
            INSERT INTO db_group(project,resource_id,name,expression) VALUES
            ('alpha','every','Every database','{"expression":"true","title":"everything"}'),
            ('alpha','prod','Production','{"expression":"resource.environment_id == ''prod''"}'),
            ('alpha','west','Western','{"expression":"''region'' in resource.database_labels && resource.database_labels[''region''] == ''west''"}'),
            ('alpha','names','Names','{"expression":"resource.database_name.startsWith(''de'') && resource.instance_id == ''local''"}'),
            ('archived','every','Old','{"expression":"true"}'),
            ('outside','every','Outside','{"expression":"true"}')""")

def state(url):
    return json.loads(sql(url,"SELECT json_agg(g ORDER BY project,resource_id) FROM db_group g"))

def verify(urls,ports,plan='FREE',license=None):
    seed(urls)
    if license:
        for url in urls:
            sql(url,f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
    records=[]
    def check(label,method,status=200,*,project='alpha',key='every',subject=OWNER,rest=False,group=None,**opts):
        parent='projects/'+project
        name=parent+'/databaseGroups/'+key
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        rpc=method+'DatabaseGroup'+('s' if method=='List' else '')
        req=dict(opts)
        if method in ('List','Create'):
            req.update(parent=parent)
        elif method!='Update':
            req.update(name=name)
        if method=='Create':
            req.update(databaseGroupId=key,databaseGroup=group)
        if method=='Update':
            req.update(databaseGroup=dict(group or {},name=name))
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                from urllib.parse import urlencode
                if method=='Create': opts.update(databaseGroupId=key)
                path=parent+'/databaseGroups' if method in ('Create','List') else name
                reply=rest_call(port,dict(Create='POST',Update='PATCH',Delete='DELETE').get(method,'GET'),'/v1/'+path+'?'+urlencode(opts),group,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.DatabaseGroupService/'+rpc,headers)
            after=state(url)
            if status!=200 or method in ('Get','List') or opts.get('validateOnly'):
                assert before==after,label
            answers.append((reply,snapshot(url)['audit'],after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert one==two,(label,one,two)
        records.append(dict(plan=plan,name=label,status=status,body=a['body'],audit=left))
    full='DATABASE_GROUP_VIEW_FULL'
    group=dict(title='New',databaseExpr=dict(expression='resource.environment_id == "prod"'))
    if plan=='FREE':
        check('anonymous','List',401,subject='')
        check('list','List')
        check('list full','List',view=full)
        check('list rest','List',rest=True,view=full)
        check('get','Get')
        check('member','Get',key='west',subject=USER,view=full)
        check('outside','Get',404,project='outside')
        check('missing project','List',404,project='missing')
        check('missing group','Get',404,key='unknown')
        check('archived','Get',project='archived')
        check('view numeric','Get',rest=True,key='prod',view=2)
        check('view enum','Get',rest=True,key='names',view=full)
        check('archived member','Get',403,project='archived',subject=USER)
        check('archived denied','Delete',403,project='archived',subject=USER)
        check('wildcard','List',404,project='-')
        check('bad view','Get',400,rest=True,view='BAD_VIEW')
        check('free create','Create',403,key='test',group=group)
        check('free update','Update',403,group=group,updateMask='title')
        check('absent delete','Delete',404,key='missing')
        check('archived delete','Delete',404,project='archived')
        check('delete','Delete',key='prod')
        check('delete rest','Delete',key='names',rest=True)
    else:
        check('bad id','Create',400,key='A',group=group)
        check('archived create','Create',404,key='newgroup',group=group,project='archived')
        check('blank title','Create',400,key='newgroup',group={})
        check('no expr','Create',400,key='newgroup',group=dict(title='empty'))
        check('preview','Create',key='newgroup',group=group,validateOnly=True)
        check('create','Create',key='newgroup',group=group,rest=True)
        check('missing mask','Update',500,key='newgroup',group=group)
        check('unsupported','Update',400,key='newgroup',group=group,updateMask='name')
        check('missing','Update',404,key='missing',group=group,updateMask='title')
        check('allow missing','Update',key='missing',group=group,updateMask='title',allowMissing=True)
        check('change title','Update',key='newgroup',group=dict(title='Changed'),updateMask='title',rest=True)
        check('change expression','Update',key='newgroup',group=dict(databaseExpr=dict(expression='true')),updateMask='databaseExpr')
        check('empty expr','Update',400,key='newgroup',group=dict(title='other'),updateMask='databaseExpr')
        check('bad title','Update',400,key='newgroup',group={},updateMask='title')
        check('duplicate','Create',500,key='newgroup',group=group)
        check('remove','Delete',key='newgroup')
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
    with tempfile.TemporaryDirectory(prefix='bb-database-groups-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='database-groups') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/database-groups.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert state(urls[0])==state(urls[1])

        licensed=root/'licensed'
        licensed.mkdir()
        paid_go,paid_rust,key,plans=licensed_pair(source,licensed,plans=True)
        data=root/'TEAM'
        data.mkdir()
        with servers(data,paid_go,paid_rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='database-groups-TEAM') as (urls,p,q):
            records.extend(verify(urls,[p,q],'TEAM',plans['TEAM']))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/database-groups-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
