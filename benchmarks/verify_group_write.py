#!/usr/bin/env python3
"""Licensed and free group mutations on isolated metadata databases."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_workspace_rotate import licensed_pair
from verify_roles import rest_call
from urllib.parse import urlencode


def state(url):
    return json.loads(sql(url,"""SELECT json_build_object(
        'groups',(SELECT json_agg(json_build_array(workspace,email,name,description,payload) ORDER BY workspace,email,name) FROM user_group),
        'bindings',(SELECT json_agg(bindings ORDER BY resource_id) FROM saved_query))"""))


def verify(urls,ports,license=None):
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    if license:
        mutate(f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
    mutate("""INSERT INTO user_group(id,workspace,name,email,payload) VALUES
        ('team','ws-a','Team','team@example.com','{"members":[{"member":"users/b@example.com","role":"OWNER"}]}'),
        ('outside','old','Outside','team@example.com','{}'),
        ('ext','ws-a','External',NULL,'{"source":"SCIM"}'),
        ('plain','ws-a','Plain','plain@example.com','{}');
        UPDATE policy SET payload=jsonb_set(payload,'{bindings,1}','{"role":"roles/workspaceMember","members":["users/b@example.com"]}') WHERE type='IAM';
        INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','p','Project'),('old','foreign','Other');
        INSERT INTO saved_query(resource_id,project,name,statement,creator,bindings) VALUES
        ('saved','p','S','select 1','b@example.com','[{"members":["groups/team@example.com","groups/xteam@example.com"]}]'),
        ('other','foreign','S','select 1','b@example.com','[{"members":["groups/team@example.com"]}]')""")
    def compare(label,op,status=200,*,auth='a@example.com',rest=False,**req):
        mutate('DELETE FROM audit_log')
        results=[]
        headers={'Authorization':'Bearer '+jwt(auth)} if auth else {}
        for url,port in zip(urls,ports):
            before=state(url)
            if rest:
                body=req.get('group')
                path={'Create':'groups','Update':(body or {}).get('name'),'Delete':req.get('name')}[op]
                query=urlencode({k:v for k,v in req.items() if k not in ('name','group')})
                reply=rest_call(port,{'Create':'POST','Update':'PATCH','Delete':'DELETE'}[op],'/v1/'+path+'?'+query,body,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.GroupService/'+op+'Group',headers)
            after=state(url)
            if status!=200:assert before==after,label
            results.append((reply,snapshot(url)['audit'],after))
        left,right=results
        assert left[0]==right[0] and left[0]['status']==status,(label,left[0],right[0])
        assert left[1]==right[1],(label,left[1],right[1])
        assert left[2]==right[2],(label,left[2],right[2])
        records.append(dict(label=label,method=op,licensed=bool(license),status=status,rest=rest))
        return left[0]['body']
    team='groups/team@example.com'
    name='groups/job@example.com'
    member='b@example.com'
    sample=dict(title='Job',description='Team',members=[dict(member='users/a@example.com',role='OWNER'),dict(member='users/b@example.com',role='MEMBER')])
    create=dict(groupEmail='job@example.com',group=sample)
    compare('anonymous','Create',401,auth=None,**create)
    compare('no create permission','Create',403,auth='robot@service.bytebase.com',**create)
    compare('title length','Create',400,groupEmail='over@example.com',group={'title':'x'*201})
    compare('delete denied','Delete',403,name='groups/plain',auth=member)
    compare('delete missing','Delete',404,name='groups/missing')
    if not license:
        compare('license create','Create',403,**create)
        compare('license update','Update',403,group={'name':team},updateMask='title')
        compare('owner delete','Delete',name=team,auth=member)
        return records
    compare('member create','Create',auth=member,groupEmail='member@example.com',group=sample)
    compare('missing email','Create',400,group=sample)
    compare('bad email','Create',400,groupEmail='bad',group=sample)
    compare('bad role','Create',400,groupEmail='bad@example.com',group=dict(members=[dict(member='users/a@example.com')]))
    mutate("""UPDATE setting SET value='{"domains":["example.com"]}' WHERE name='WORKSPACE_PROFILE' AND workspace='ws-a'""")
    compare('restricted domain','Create',400,groupEmail='job@example.org',group=sample)
    compare('create','Create',rest=True,**create)
    compare('duplicate','Create',500,**create)
    compare('unknown','Update',404,group={'name':'groups/unknown'},updateMask='title')
    compare('external','Update',400,group={'name':'groups/ext'},updateMask='title')
    compare('ordinary member','Update',403,auth=member,group={'name':name},updateMask='title')
    compare('allow missing denied','Update',403,auth='robot@service.bytebase.com',group={'name':'groups/new@example.com'},updateMask='title',allowMissing=True)
    compare('allow missing','Update',group=dict(sample,name='groups/new@example.com'),updateMask='title',allowMissing=True)
    compare('invalid mask','Update',400,group={'name':name},updateMask='source')
    compare('owner rename title','Update',rest=True,auth=member,group=dict(name=team,title='Owners'),updateMask='title')
    compare('invalid member role','Update',400,group=dict(name=name,members=[dict(member='users/a@example.com')]),updateMask='members')
    compare('members','Update',group=dict(name=name,members=[]),updateMask='members')
    mutate("""CREATE FUNCTION reject_group_rename() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'fixture rejected rename'; END; $$;
        CREATE TRIGGER fail_rename BEFORE UPDATE ON saved_query FOR EACH ROW EXECUTE FUNCTION reject_group_rename()""")
    rename=dict(group=dict(name=team,email='renamed@example.com'),updateMask='email')
    compare('rollback','Update',500,**rename)
    mutate('DROP TRIGGER fail_rename ON saved_query')
    compare('rename','Update',**rename)
    assert state(urls[0])['bindings']==[[{'members':['groups/team@example.com']}],[{'members':['groups/renamed@example.com','groups/xteam@example.com']}]]
    compare('owner delete','Delete',auth=member,name='groups/renamed@example.com',rest=True)
    compare('external delete','Delete',name='groups/ext')
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go-binary',type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/bytebase-rust'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-group-write-') as tmp:
        root=Path(tmp)
        original=args.go_binary or root/'original'
        if not args.go_binary:
            subprocess.run(['go','build','-p=4','-ldflags=-w -s','-o',original,'./backend/bin/server/main.go'],cwd=source,check=True)
        free=root/'free'
        free.mkdir()
        with servers(free,original.resolve(),args.binary.resolve(),prefix='group-write-free') as (urls,p,q):
            records=verify(urls,[p,q])
        go,rust,key,license=licensed_pair(source,root)
        desc=auth_descriptor(source,'go',root)
        paid=root/'paid'
        paid.mkdir()
        with servers(paid,go,rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='group-write-paid') as (urls,p,q):
            records.extend(verify(urls,[p,q],license))
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/group-write.mjs',
                f'http://127.0.0.1:{p}',f'http://127.0.0.1:{q}',desc],input=jwt(),text=True))
            assert state(urls[0])==state(urls[1])
    summary=dict(web_calls=len(web)*3,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/group-write-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
