#!/usr/bin/env python3
"""User pagination, account filters and project visibility across paired servers."""
import argparse
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import urlencode

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor

A='users/a@example.com'
B='users/b@example.com'
D='users/deleted@example.com'
ROBOT='robot@service.bytebase.com'


def verify(urls,ports,saas):
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    mutate("""INSERT INTO user_group(id,workspace,name,payload) VALUES
        ('team','ws-a','Team','{"members":[{"member":"users/a@example.com"},{"member":"users/b@example.com"}]}');
        INSERT INTO user_group(id,workspace,name,email,payload) VALUES
        ('named','ws-a','Named','group@example.com','{"members":[{"member":"users/a@example.com"}]}');
        UPDATE principal SET mfa_config='{"otpSecret":"hidden-fixture","tempOtpSecret":"hidden-fixture","recoveryCodes":["hidden-fixture"]}',
        profile='{"lastLoginTime":"2025-01-01T00:00:00Z","lastChangePasswordTime":"2024-01-01T00:00:00Z","lastLoginWorkspace":"hidden-fixture","source":"SCIM"}'
        WHERE email='a@example.com';
        UPDATE principal SET mfa_config='{"tempOtpSecret":"hidden-fixture"}' WHERE email='b@example.com';
        DELETE FROM audit_log""")
    def compare(label,status=200,*,auth='a@example.com',rest=False,**req):
        headers={'Authorization':'Bearer '+jwt(auth)} if auth else {}
        method='ListUsers'
        path='/v1/users?'+urlencode(req)
        results=[]
        for port in ports:
            if rest:
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
                try:
                    conn.request('GET',path,headers=headers)
                    r=conn.getresponse()
                    reply=dict(status=r.status,body=json.loads(r.read()),cookies=r.headers.get_all('Set-Cookie',[]))
                finally:
                    conn.close()
            else:
                reply=call(port,req,'','/bytebase.v1.UserService/'+method,headers)
            assert 'hidden-fixture' not in json.dumps(reply) and 'password' not in json.dumps(reply)
            results.append(reply)
        assert results[0]==results[1] and results[0]['status']==status,(label,results)
        records.append(dict(saas=saas,method=method,label=label,rest=rest,status=status))
        return results[0]['body']

    mutate("""UPDATE principal SET created_at='2024-01-01',name=CASE WHEN email='b@example.com' THEN 'B%_name' ELSE name END;
        INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','sample','Sample'),('ws-a','other','Other');
        INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
        ('ws-a','PROJECT','projects/sample','IAM','{"bindings":[{"role":"roles/projectOwner","members":["users/b@example.com"]}]}')""")
    compare('anonymous',401,auth='')
    compare('deleted caller',401,auth='deleted@example.com')
    compare('denied before parsing',403,auth=ROBOT,filter='(')
    compare('REST denied',403,auth=ROBOT,rest=True)
    body=compare('default')
    assert [u['name'] for u in body['users']]==([A] if saas else [A,B])
    assert body['users'][0]['mfaEnabled'] and len(body['users'][0]['groups'])==2
    assert compare('REST default',rest=True)==body
    first=compare('first',pageSize=1,showDeleted=True)
    assert [u['name'] for u in first['users']]==[A]
    last=compare('resume',rest=True,page_size=5,page_token=first['nextPageToken'],show_deleted='true')
    assert [u['name'] for u in last['users']]==([D] if saas else [B,D])
    assert 'nextPageToken' not in last
    for token in ['?', 'AAAAAA', 'AA=', 'AA=A', 'AA==\r\nA', 'A\n?']:
        compare('bad token '+repr(token),400,pageToken=token)
    compare('REST invalid size',400,rest=True,pageSize='abc')
    compare('negative size',pageSize=-1)
    compare('cap',pageSize=2000)
    for expr in ['name == "Synthetic A"','email == "a@example.com"','name.contains("SYN")',
                 'email.contains("EXAMPLE")','name.contains("%_")','state == "ACTIVE"',
                 'state == "STATE_ACTIVE"','state == "STATE_UNSPECIFIED"','state == "DELETED"',
                 'state == "STATE_DELETED" || (email.contains("a@") && name.contains("A"))',
                 'project == "projects/none"']:
        compare(expr,filter=expr,showDeleted=True)
    for expr in ['bad','true','(','state == 3','name != "bar"','name.contains(1)',
                 'project == "foo"','name in ["a"]','email.startsWith("a")','state == "UNKNOWN"',
                 'id == "123"','state.contains("A")']:
        compare(expr,400,filter=expr)
    project='project == "projects/sample"'
    assert [u['name'] for u in compare('project',filter=project,rest=True)['users']]==[B]
    assert compare('project and name',filter=project+' && name.contains("Synthetic")')=={}
    mutate("""INSERT INTO role(workspace,resource_id,name,description,permissions) VALUES
        ('ws-a','reader','Reader','','{"permissions":["bb.users.list"]}');
        UPDATE policy SET payload=jsonb_set(payload,'{bindings,1}','{"role":"roles/reader","members":["users/b@example.com"]}')
        WHERE resource_type='WORKSPACE' AND workspace='ws-a' AND type='IAM'""")
    compare('project role',filter=project,auth='b@example.com')
    compare('missing project',500,filter='project == "projects/none"',auth='b@example.com')
    compare('missing project grant',403,filter='project == "projects/other"',auth='b@example.com')
    for label,member in [('group','groups/team'),('all users','allUsers')]:
        binding=dict(role='roles/projectOwner',members=[member])
        mutate("UPDATE policy SET payload=jsonb_set(payload,'{bindings,0}','"+json.dumps(binding)+"') WHERE resource_type='PROJECT' AND workspace='ws-a' AND type='IAM'")
        compare(label,filter=project)
    for url in urls:
        assert sql(url,'SELECT count(*) FROM audit_log')=='0'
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
    with tempfile.TemporaryDirectory(prefix='bb-user-list-') as tmp:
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
            with servers(data,go,args.binary.resolve(),prefix='user-list-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas))
                runs=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/user-list.mjs',
                    f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
                web.extend(dict(saas=saas,**result) for result in runs)
                assert all(sql(url,'SELECT count(*) FROM audit_log')=='0' for url in urls)
    summary=dict(web_calls=len(web)*3,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/user-list-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
