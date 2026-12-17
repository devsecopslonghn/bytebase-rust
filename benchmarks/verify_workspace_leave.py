#!/usr/bin/env python3
"""Compare membership removal, switching and session clearing on disposable servers."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_refresh import rows, normalized
from verify_switch import claims, HASH, OLD, ORIGIN, EXPIRY

METHOD='/bytebase.v1.WorkspaceService/LeaveWorkspace'
NAME='workspaces/ws-a'
TARGET='workspaces/ws-b'
A='users/a@example.com'
B='users/b@example.com'


def policy(*admins):
    return json.dumps(dict(bindings=[dict(role='roles/workspaceAdmin',members=admins),
        dict(role='roles/workspaceMember',members=[A,'groups/team'])]))


def setup(urls,admins=(A,B),other=True):
    for url in urls:
        sql(url,f"""DELETE FROM audit_log; DELETE FROM web_refresh_token;
            UPDATE principal SET profile='{{}}' WHERE email='a@example.com';
            UPDATE policy SET payload='{policy(*admins)}' WHERE workspace='ws-a' AND type='IAM';
            UPDATE policy SET payload='{policy(A,B) if other else '{}'}' WHERE workspace='ws-b' AND type='IAM';
            UPDATE user_group SET payload='{{"members":[{{"member":"users/a@example.com"}},{{"member":"users/b@example.com"}}]}}'""")


def state(url):
    result=snapshot(url)
    result['members']=json.loads(sql(url,"""SELECT json_build_object(
        'policies',(SELECT json_object_agg(workspace,payload) FROM policy WHERE type='IAM'),
        'groups',(SELECT json_object_agg(workspace,payload) FROM user_group),
        'profile',(SELECT profile FROM principal WHERE email='a@example.com'))"""))
    for entry in result['audit'] or []:
        assert 'token' not in entry.get('response',{})
    return result


def verify(urls,ports,saas):
    for url in urls:
        sql(url,"""INSERT INTO workspace(resource_id) VALUES ('ws-b');
            INSERT INTO setting(workspace,name,value) VALUES ('ws-b','SYSTEM','{}'),('ws-b','WORKSPACE_PROFILE','{}');
            INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
              ('ws-b','WORKSPACE','workspaces/ws-b','IAM','{}');
            INSERT INTO user_group(id,workspace,name,payload) VALUES ('team','ws-a','source','{}'),('other','ws-b','target','{}')""")
    records=[]
    def compare(label,status,name=NAME,*,admins=(A,B),other=True,rest=False,owner='',auth=True,trigger=''):
        setup(urls,admins,other)
        results=[]
        for url,port in zip(urls,ports):
            headers={'Authorization':'Bearer '+jwt()} if auth else {}
            if owner:
                headers['Cookie']='refresh-token='+OLD
                if owner!='missing':
                    sql(url,f"INSERT INTO web_refresh_token(token_hash,user_email,expires_at) VALUES ('{HASH}','{owner}',to_timestamp({EXPIRY}))")
            if trigger:
                sql(url,f'CREATE TRIGGER fail_leave BEFORE UPDATE ON {trigger} FOR EACH ROW EXECUTE FUNCTION reject_leave()')
            before=time.time()
            reply=call(port,dict(name=TARGET if rest else name),ORIGIN,'/v1/'+name+':leave' if rest else METHOD,headers)
            after=time.time()
            if trigger:
                sql(url,'DROP TRIGGER fail_leave ON '+trigger)
            assert reply['status']==status,(label,reply['status'],reply['body'].get('message'))
            data=state(url)
            sessions=rows(url)
            if status==200 and name==NAME and other:
                assert reply['body']['user']['workspace']==TARGET
                if owner:
                    check=normalized(dict(reply,before=before,after=after),sessions,ORIGIN,EXPIRY)
                    reply,sessions=check['response'],check['state']
                    access=reply['claims']
                else:
                    access=claims(reply['body'].pop('token'),before,after)
                    reply['claims']=access
                assert access['workspace_id']=='ws-b'
            elif status==200 and name==NAME:
                assert len(reply['cookies'])==2 and not sessions
            if status==200:
                ws=name.split('/')[1]
                assert A not in json.dumps(data['members']['policies'][ws])
                assert A not in json.dumps(data['members']['groups'][ws])
            results.append((reply,data,sessions))
        assert results[0]==results[1],(label,results)
        records.append(dict(label=label,status=status,saas=saas))
    compare('anonymous',401,auth=False)
    compare('missing',400,'')
    compare('bad prefix',400,'other/ws-a')
    compare('wildcard',404,'workspaces/-')
    compare('not member',404,TARGET,other=False)
    compare('last admin',400,admins=(A,'users/deleted@example.com'))
    compare('group admin',200,admins=('groups/team',))
    compare('other workspace',200,TARGET,owner='a@example.com')
    compare('native switch',200)
    compare('REST path wins',200,rest=True)
    compare('web switch',200,owner='a@example.com')
    compare('unknown session',401,owner='missing')
    compare('wrong session',401,owner='b@example.com')
    compare('no workspace left',200,other=False)
    compare('clear refresh',200,other=False,owner='a@example.com')
    for url in urls:
        sql(url,"""CREATE FUNCTION reject_leave() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'fixture failure'; END $$""")
    compare('group failure',500,trigger='user_group')
    compare('policy failure after groups',500,trigger='policy')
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
    with tempfile.TemporaryDirectory(prefix='bb-leave-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)

        desc=auth_descriptor(source,args.go,root)
        records=[]
        web=[]
        for saas in [False,True]:
            data=root/str(saas)
            data.mkdir()
            with servers(data,go,args.binary.resolve(),prefix='workspace-leave-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas))
                for codec in ['json','binary']:
                    setup(urls)
                    results=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/workspace-leave.mjs',
                        f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc,codec],input=jwt(),text=True))
                    assert state(urls[0])==state(urls[1])
                    web.extend(dict(saas=saas,**result) for result in results)
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/workspace-leave-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
