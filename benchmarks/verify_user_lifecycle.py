#!/usr/bin/env python3
"""User state transitions and audit projections across paired servers."""
import argparse
import http.client
import json
from pathlib import Path
import subprocess
import tempfile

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
    from verify_project_create import snapshot
    def compare(label,status,name=B,*,restore=False,auth='a@example.com',rest=False):
        mutate("DELETE FROM audit_log")
        method='UndeleteUser' if restore else 'DeleteUser'
        results=[]
        for port,url in zip(ports,urls):
            headers={'Authorization':'Bearer '+jwt(auth)} if auth else {}
            if rest and not restore:
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
                try:
                    conn.request('DELETE','/v1/'+name,headers=headers)
                    r=conn.getresponse()
                    reply=dict(status=r.status,body=json.loads(r.read()),cookies=r.headers.get_all('Set-Cookie',[]))
                finally:
                    conn.close()
            elif rest:
                reply=call(port,dict(name=A),'','/v1/'+name+':undelete',headers)
            else:
                reply=call(port,dict(name=name),'','/bytebase.v1.UserService/'+method,headers)
            assert 'hidden-fixture' not in json.dumps(reply)
            state=json.loads(sql(url,"SELECT json_object_agg(email,deleted) FROM principal"))
            results.append((reply,snapshot(url)['audit'],state))
        assert results[0]==results[1] and results[0][0]['status']==status,(label,results)
        if status==200:
            assert results[0][2][name[6:]]== (not restore)
        records.append(dict(saas=saas,method=method,label=label,rest=rest,status=status))
        return results[0][0]['body']
    compare('anonymous',401,auth='')
    compare('anonymous restore',401,auth='',restore=True)
    for restore in [False,True]:
        compare('machine',501 if saas else 403,auth=ROBOT,restore=restore)
        compare('empty name',501 if saas else 400,'',restore=restore)
        compare('bad name',501 if saas else 400,'bad',restore=restore)
        compare('missing',501 if saas else 404,'users/none@example.com',restore=restore)
    if saas:
        compare('REST SaaS',501,rest=True)
        compare('REST SaaS restore',501,D,rest=True,restore=True)
        return records
    compare('last admin',400,A)
    compare('already deleted',404,D)
    compare('already active',400,B,restore=True)
    mutate("""CREATE FUNCTION reject_status() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic status failure'; END $$;
        CREATE TRIGGER reject_status BEFORE UPDATE OF deleted ON principal FOR EACH ROW EXECUTE FUNCTION reject_status()""")
    compare('rollback delete',500)
    compare('rollback restore',500,D,restore=True)
    mutate('DROP TRIGGER reject_status ON principal')
    compare('delete',200)
    compare('repeat',404)
    assert compare('restore',200,restore=True)['groups']==['groups/team']
    compare('REST delete',200,rest=True)
    compare('REST restore',200,rest=True,restore=True)
    full=[A]+['users/p%d@example.com'%i for i in range(19)]
    def admins(members):
        payload=dict(bindings=[dict(role='roles/workspaceAdmin',members=members)])
        mutate("UPDATE policy SET payload='"+json.dumps(payload)+"' WHERE workspace='ws-a' AND type='IAM'")
    admins(full+[D])
    compare('restore blocked at seat limit',429,D,restore=True)
    admins(full)
    compare('restore nonmember at seat limit',200,D,restore=True)
    compare('delete nonmember',200,D)
    admins([A,D])
    compare('restore workspace admin',200,D,restore=True)
    compare('delete workspace admin',200,D)
    mutate("""UPDATE policy SET payload='{"bindings":[{"role":"roles/workspaceAdmin","members":["users/a@example.com","groups/team"]}]}' WHERE workspace='ws-a' AND type='IAM'""")
    compare('second admin through group',200,A)
    compare('restore via other member',200,A,restore=True,auth='b@example.com')
    mutate("""UPDATE policy SET payload='{"bindings":[{"role":"roles/workspaceAdmin","members":["allUsers"]}]}' WHERE workspace='ws-a' AND type='IAM'""")
    compare('all users admin',200)
    compare('all users last',400,A)
    compare('restore all users',200,restore=True)
    mutate("""UPDATE policy SET payload='{"bindings":[{"role":"roles/workspaceAdmin","members":["users/a@example.com"]}]}' WHERE workspace='ws-a' AND type='IAM'""")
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
    with tempfile.TemporaryDirectory(prefix='bb-user-lifecycle-') as tmp:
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
            with servers(data,go,args.binary.resolve(),prefix='user-lifecycle-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas))
                if saas:continue
                runs=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/user-lifecycle.mjs',
                    f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
                web.extend(dict(saas=saas,**result) for result in runs)
                assert all(sql(url,"SELECT deleted FROM principal WHERE email='b@example.com'")=='f' for url in urls)
    summary=dict(web_calls=len(web)*2,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/user-lifecycle-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
