#!/usr/bin/env python3
"""Exercise workspace IAM replacements on isolated Go and Rust metadata, including audit records."""
import argparse
from socketserver import ThreadingTCPServer
from threading import Thread
import time
from verify_mail import SMTP
import json
from pathlib import Path
import subprocess
import tempfile
from verify_project_create import snapshot as base_snapshot
from verify_login import PIN, call, jwt, servers, sql, pg_tool
from verify_logout import auth_descriptor

ROBOT = 'robot@service.bytebase.com'


from concurrent.futures import ThreadPoolExecutor

METHOD='/bytebase.v1.WorkspaceService/SetIamPolicy'
OWNER='roles/workspaceAdmin'


def policy(*members,role=OWNER,expression=None):
    binding=dict(role=role,members=list(members))
    if expression is not None:
        binding['condition']=dict(expression=expression)
    return dict(bindings=[binding])


def snapshot(url):
    state=base_snapshot(url)
    state['policies']=json.loads(sql(url,"""SELECT json_agg(json_build_array(workspace,resource,payload,enforce,inherit_from_parent)
        ORDER BY workspace,resource) FROM policy WHERE type='IAM'"""))
    return state


def verify(urls,ports,saas):
    records=[]
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    mutate("""INSERT INTO workspace(resource_id) VALUES ('ws-b');
        INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
        ('ws-b','WORKSPACE','workspaces/ws-b','IAM','{}');
        INSERT INTO user_group(id,workspace,email,name,payload) VALUES
        ('team','ws-a','team@example.com','Team','{"members":[{"member":"users/a@example.com"},{"member":"users/b@example.com"}]}');
        UPDATE policy SET updated_at=to_timestamp(1700000000) WHERE workspace='ws-a'""")
    def compare(label,body,status=200,*,resource='workspaces/ws-a',etag='',subject='a@example.com',rest=False,concurrent=False):
        req=dict(resource=resource)
        if body is not None:
            req['policy']=body
        if etag:
            req['etag']=etag
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        def request(port):
            return call(port,req,'','/v1/'+resource+':setIamPolicy' if rest else METHOD,headers)
        mutate('DELETE FROM audit_log')
        before=snapshot(urls[0])
        results=[]
        for url,port in zip(urls,ports):
            if concurrent:
                with ThreadPoolExecutor(2) as pool:
                    replies=sorted(pool.map(request,[port,port]),key=lambda r:r['status'])
                assert [r['status'] for r in replies]==[200,409],replies
            else:
                replies=[request(port)]
            state=snapshot(url)
            if status!=200:
                assert before['policies']==state['policies'],label
            for reply in replies:
                if reply['status']==200:
                    saved=sql(url,"""SELECT floor(extract(epoch FROM updated_at)*1000)::bigint
                        FROM policy WHERE workspace='ws-a' AND resource='workspaces/ws-a' AND type='IAM'""")
                    assert reply['body']['etag']==saved
                    reply['body']['etag']='<committed-ms>'
            for entry in state['audit'] or []:
                if 'response' in entry:
                    assert entry['response']['etag']==saved
                    entry['response']['etag']='<committed-ms>'
                changes=entry.get('serviceData',{}).get('policyDelta',{}).get('bindingDeltas',[])
                changes.sort(key=lambda c:json.dumps(c,sort_keys=True))
            if concurrent:
                state['audit'].sort(key=lambda e:'status' in e)
            results.append((replies,state))
        (left,a),(right,b)=results
        assert left==right and left[0]['status']==status,(label,left,right)
        for k in a:
            assert a[k]==b[k],(label,k,a[k],b[k])
        records.append(dict(name=label,replies=left,audit=a['audit']))

    user='user:a@example.com'
    base=policy(user)
    compare('anonymous',base,401,subject='')
    compare('denied',base,403,subject=ROBOT)
    compare('foreign',base,403,resource='workspaces/ws-b')
    compare('wildcard',base,403,resource='workspaces/-')
    compare('bad resource',base,400,resource='other')
    compare('missing policy',None,400)
    compare('empty policy',{},400)
    compare('etag disagreement',dict(base,etag='1'),400,etag='2')
    compare('stale',base,409,etag='99')
    compare('no admin',policy(user,role='roles/workspaceMember'),400)
    compare('deleted',policy('user:deleted@example.com'),400)
    compare('invite only',policy('user:pending@example.com'),400)
    compare('service only',policy('serviceAccount:'+ROBOT),400)
    compare('expired admin',policy(user,expression='false'),400)
    compare('unsupported member',policy('bad'),500)
    compare('same etag race',base,etag='1700000000000',concurrent=True)
    compare('empty target',base,resource='')
    compare('duplicate',policy(user,user),rest=True)
    compare('unknown role',dict(bindings=base['bindings']+policy(user,role='roles/unknown')['bindings']),400)
    compare('group admin',policy('group:team@example.com'))
    compare('direct',policy(user,'user:b@example.com'))
    compare('all users',policy(user,'allUsers'),400 if saas else 200)
    pending=['user:p%d@example.com'%i for i in range(19)]
    compare('at limit',policy(user,*pending,'user:deleted@example.com','user:P0@example.com'))
    compare('over limit',policy(user,*pending,'user:b@example.com'),429)
    compare('group over limit',policy(user,*pending,'group:team@example.com'),429)
    compare('machine seat neutral',policy(user,*pending,'serviceAccount:'+ROBOT))
    oversized=['users/a@example.com']+['users/p%d@example.com'%i for i in range(22)]
    payload=dict(bindings=[dict(role=OWNER,members=oversized)])
    mutate("UPDATE policy SET payload='"+json.dumps(payload)+"' WHERE workspace='ws-a' AND type='IAM'")
    compare('over limit reduction',policy(user,*pending,'user:b@example.com'))
    compare('over limit steady',policy(user,*pending,'user:b@example.com','serviceAccount:'+ROBOT))
    compare('over limit growth',policy(user,*pending,'user:b@example.com','user:c@example.com'),429)
    # A no-etag edit appears seat-neutral until the concurrent shrink commits.
    mutate('DELETE FROM audit_log')
    locked=[]
    for url,port in zip(urls,ports):
        with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as editor:
            editor.stdin.write("""BEGIN; SELECT pg_advisory_xact_lock(1008,hashtext('ws-a/WORKSPACE/workspaces/ws-a'));
                UPDATE policy SET payload='{"bindings":[{"role":"roles/workspaceAdmin","members":["users/a@example.com"]}]}'
                WHERE workspace='ws-a' AND type='IAM'; SELECT 1;\n""")
            editor.stdin.flush()
            assert editor.stdout.readline().strip()=='' and editor.stdout.readline().strip()=='1'
            with ThreadPoolExecutor(1) as worker:
                req=dict(resource='workspaces/ws-a',policy=policy(user,*pending,'user:b@example.com'))
                future=worker.submit(call,port,req,'',METHOD,{'Authorization':'Bearer '+jwt()})
                try:
                    for _ in range(100):
                        if sql(url,"""SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()
                            AND wait_event='advisory'""")=='1':
                            break
                        time.sleep(.025)
                    else:
                        raise AssertionError('missing IAM writer wait')
                finally:
                    editor.communicate('COMMIT;\n')
                reply=future.result()
        assert reply['status']==429,reply
        assert sql(url,"SELECT jsonb_array_length(payload->'bindings'->0->'members') FROM policy WHERE workspace='ws-a' AND type='IAM'")=='1'
        locked.append((reply,snapshot(url)))
    assert locked[0]==locked[1],locked
    records.append(dict(name='seat comparison after lock',replies=[locked[0][0]],audit=locked[0][1]['audit']))
    mutate("""CREATE FUNCTION fail_policy() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'fixture failure'; END $$;
        CREATE TRIGGER fail_policy BEFORE INSERT ON policy FOR EACH ROW EXECUTE FUNCTION fail_policy()""")
    compare('rollback',base,500)
    mutate("DROP TRIGGER fail_policy ON policy")
    compare('reset',base)
    return records


def verify_invites(urls,ports):
    with ThreadingTCPServer(('127.0.0.1',0),SMTP) as smtp:
        smtp.messages=[]
        smtp.implicit=smtp.fail=smtp.legacy=False
        setting={'type':'SMTP','from':'fixture@example.com','fromName':'Bytebase',
                 'smtp':dict(host='127.0.0.1',port=smtp.server_address[1],authentication='AUTHENTICATION_NONE')}
        thread=Thread(target=smtp.serve_forever)
        thread.start()
        try:
            outputs=[]
            for url,port in zip(urls,ports):
                sql(url,"""INSERT INTO user_group(id,workspace,email,name,payload) VALUES
                    ('team','ws-a','team@example.com','Team','{"members":[{"member":"users/a@example.com"},{"member":"users/b@example.com"}]}');
                    UPDATE workspace SET payload='{"title":"Example"}' WHERE resource_id='ws-a';
                    UPDATE setting SET value='{"externalUrl":"https://app.example.com"}' WHERE workspace='ws-a' AND name='WORKSPACE_PROFILE';
                    INSERT INTO setting(workspace,name,value) VALUES ('ws-a','EMAIL','"""+json.dumps(setting)+"')")
                smtp.messages.clear()
                def replace(*members):
                    bindings=policy('user:a@example.com')['bindings']+policy(*members,role='roles/workspaceMember')['bindings']
                    reply=call(port,dict(resource='workspaces/ws-a',policy=dict(bindings=bindings)),'',METHOD,
                               {'Authorization':'Bearer '+jwt()})
                    assert reply['status']==200,reply
                def wait_for(count):
                    for _ in range(100):
                        if len(smtp.messages)>=count:
                            return
                        time.sleep(.05)
                    raise AssertionError(('missing invitations',count,len(smtp.messages)))
                replace('group:team@example.com','user:new+test@example.com','user:new+test@example.com')
                wait_for(2)
                replace('user:b@example.com','user:new+test@example.com','user:last@example.com')
                wait_for(3)
                time.sleep(.2)
                assert len(smtp.messages)==3
                messages=sorted(smtp.messages)
                assert all('Subject: [Bytebase]' in body and 'https://app.example.com?workspace=ws-a&email=' in body
                           for _,body in messages),messages
                assert any('new%2Btest%40example.com' in body for _,body in messages)
                outputs.append(messages)
            assert outputs[0]==outputs[1],outputs
            return len(outputs[0])
        finally:
            smtp.shutdown()
            thread.join()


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
    with tempfile.TemporaryDirectory(prefix='bb-policy-') as tmp:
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
            with servers(data,go,args.binary.resolve(),prefix='workspace-iam-'+str(saas),saas=saas) as (urls,port,rust):
                cases=verify(urls,[port,rust],saas)
                records.extend(dict(saas=saas,**case) for case in cases)
                runs=json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/workspace-iam.mjs',
                    f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(), text=True))
                web.extend(dict(saas=saas,**run) for run in runs)
                for url in urls:
                    sql(url,'DELETE FROM audit_log')
                assert snapshot(urls[0])==snapshot(urls[1])
        data=root/'invites'
        data.mkdir()
        with servers(data,go,args.binary.resolve(),prefix='workspace-invites') as (urls,p,q):
            invites=verify_invites(urls,[p,q])
    summary=dict(invites_per_server=invites,web_calls=2*len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/workspace-iam-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
