#!/usr/bin/env python3
"""Compare environment settings and workspace-scoped assignment cleanup."""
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
from verify_org_read import OWNER,USER


def state(url):
    return json.loads(sql(url,"""SELECT json_build_object(
        'settings',(SELECT json_agg(s ORDER BY workspace,name) FROM setting s WHERE name IN ('ENVIRONMENT','DATA_CLASSIFICATION')),
        'projects',(SELECT json_object_agg(resource_id,setting) FROM project),
        'instances',(SELECT json_agg(json_build_array(resource_id,environment) ORDER BY resource_id) FROM instance),
        'databases',(SELECT json_agg(json_build_array(instance,name,environment) ORDER BY instance,name) FROM db))"""))

def verify(urls,ports,plan='FREE',license=None):
    from verify_database_catalog import seed
    seed(urls)
    for url in urls:
        sql(url,"""UPDATE instance SET environment='prod' WHERE resource_id IN ('shared','foreign');
            UPDATE db SET environment='prod' WHERE instance IN ('local','foreign')""")
        if license:
            sql(url,f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
    records=[]
    def check(label,envs,status=200,*,preview=False,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        name='settings/ENVIRONMENT'
        setting=dict(name=name,value=dict(environment=dict(environments=envs)))
        req=dict(setting=setting,validateOnly=preview)
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                reply=rest_call(port,'PATCH','/v1/'+name,setting,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.SettingService/UpdateSetting',headers)
            after=state(url)
            audit=snapshot(url)['audit']
            if status!=200:assert before==after,label
            answers.append((reply,audit,after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        if preview:
            assert two==before and one['settings']==two['settings']
            assert dict(one['instances'])['shared'] is None and dict(two['instances'])['shared']=='prod'
            assert ['local','demo',None] in one['databases'] and ['local','demo','prod'] in two['databases']
            assert ['foreign','other','prod'] in one['databases'] and dict(one['instances'])['foreign']=='prod'
        else:
            assert one==two,(label,one,two)
        records.append(dict(plan=plan,name=label,status=status,body=a['body'],audit=left))
        if preview:
            records[-1]['difference']='Go clears local assignments during validation. Rust preserves them.'
        return one
    prod=dict(id='prod',title='Production')
    dev=dict(id='dev',title='Development',name='environments/ignored',color=dict(red=0.5,alpha=1))
    check('unauthenticated',[],401,subject='')
    check('denied',[],403,subject=USER)
    check('missing title',[dict(id='dev')],400)
    check('invalid id',[dict(dev,id='BAD')],400)
    check('duplicate',[dev,dev],400)
    check('bad color',[dict(dev,color=dict(red=1.1))],400)
    check('alpha',[dict(dev,color=dict(alpha=0.5))],400)
    check('protected',[dict(prod,tags=dict(protected='protected'))],403 if plan=='FREE' else 200)
    check('create',[prod,dev])
    # Force a late failure after detaching assignments in Rust.
    url=urls[1]
    before=state(url)
    sql(url,"""CREATE FUNCTION reject_setting() RETURNS trigger LANGUAGE plpgsql AS
        $$ BEGIN RAISE EXCEPTION 'forced persistence failure'; END $$;
        CREATE TRIGGER reject_setting BEFORE UPDATE ON setting FOR EACH ROW
        WHEN (NEW.name='ENVIRONMENT') EXECUTE FUNCTION reject_setting()""")
    try:
        req=dict(setting=dict(name='settings/ENVIRONMENT',value=dict(environment=dict(environments=[dev]))))
        reply=call(ports[1],req,'','/bytebase.v1.SettingService/UpdateSetting',{'Authorization':'Bearer '+jwt(OWNER)})
        assert reply['status']==500 and state(url)==before,reply
    finally:
        sql(url,"DROP TRIGGER reject_setting ON setting; DROP FUNCTION reject_setting()")
    check('preview removal',[dev],preview=True)
    for url in urls:
        sql(url,"""UPDATE instance SET environment='prod' WHERE resource_id='shared';
            UPDATE db SET environment='prod' WHERE instance='local'""")
    removed=check('remove',[dev])
    assert dict(removed['instances'])['shared'] is None and dict(removed['instances'])['foreign']=='prod'
    assert ['local','demo',None] in removed['databases'] and ['foreign','other','prod'] in removed['databases']
    check('clear',[],rest=True)
    def classify(label,configs,status=200,preview=False):
        req=dict(setting=dict(name='settings/DATA_CLASSIFICATION',value=dict(dataClassification=dict(configs=configs))),allowMissing=True,validateOnly=preview)
        results=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            reply=call(port,req,'','/bytebase.v1.SettingService/UpdateSetting',{'Authorization':'Bearer '+jwt(OWNER)})
            after=state(url)
            if status!=200 or preview:assert before==after,label
            results.append((reply,after,snapshot(url)['audit']))
        a,s,l=results[0]
        b,t,r=results[1]
        assert a==b and a['status']==status,(label,a,b)
        assert s==t,(label,s,t)
        assert l==r,(label,l,r)
        records.append(dict(plan=plan,name=label,status=status,body=a['body'],audit=l))
        return s
    config=dict(id='security',title='Levels',levels=[dict(level=1,title='Private')],classification={'1-1-1':dict(level=1,title='Confidential')})
    if plan=='FREE':
        classify('classification license',[config],403)
    else:
        classify('too many',[config,config],400)
        classify('no classes',[dict(config,classification={})],400)
        classify('no levels',[dict(config,levels=[])],400)
        classify('duplicate levels',[dict(config,levels=[dict(level=1),dict(level=1)])],400)
        classify('gap',[dict(config,levels=[dict(level=2)])],400)
        classify('unknown level',[dict(config,classification={'1':dict(level=2)})],400)
        classify('preview classification',[config],preview=True)
        assigned=classify('assign',[config])
        assert assigned['projects']['alpha']['dataClassificationConfigId']=='security'
        for key in ['outside','archived']:
            assert 'dataClassificationConfigId' not in assigned['projects'][key]
        cleared=classify('clear classification',[])
        assert 'dataClassificationConfigId' not in cleared['projects']['alpha']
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
    with tempfile.TemporaryDirectory(prefix='bb-environment-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='environment') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/environment.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert state(urls[0])==state(urls[1])


        licensed=root/'licensed'
        licensed.mkdir()
        paid_go,paid_rust,key,plans=licensed_pair(source,licensed,plans=True)
        for plan in ('ENTERPRISE',):
            data=root/plan
            data.mkdir()
            with servers(data,paid_go,paid_rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='environment-'+plan) as (urls,p,q):
                records.extend(verify(urls,[p,q],plan,plans[plan]))
    summary=dict(rust_rollback_checks=2,preview_differences=2,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/environment-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
