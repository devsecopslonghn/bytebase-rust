#!/usr/bin/env python3
"""Public user projections and SaaS membership visibility across paired servers."""
import argparse
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import quote,urlencode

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
    def compare(label,status=200,*,name=None,names=None,auth='a@example.com',rest=False):
        headers={}
        if auth:
            headers['Authorization']=auth if auth in ('invalid','Bearer bad') else 'Bearer '+jwt(auth)
        if names is not None:
            method,req,path='BatchGetUsers',dict(names=names),'/v1/users:batchGet?'+urlencode([('names',v) for v in names])
        elif name is not None:
            method,req,path='GetUser',dict(name=name),'/v1/'+quote(name)
        else:
            method,req,path='GetCurrentUser',{},'/v1/users/me'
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

    compare('anonymous',401,auth='')
    compare('invalid token',401,auth='Bearer bad')
    compare('invalid header',401,auth='invalid')
    compare('deleted caller',401,auth='deleted@example.com')
    compare('machine caller',auth=ROBOT)
    current=compare('current')
    assert current['mfaEnabled'] and len(current['groups'])==2
    assert compare('REST current',rest=True)==current
    assert compare('single',name=A)==current
    assert compare('REST single',name=A,rest=True)==current
    compare('anonymous single',401,name=A,auth='')
    compare('denied',403,name=A,auth=ROBOT)
    compare('deleted',name=D)
    compare('nonmember',404 if saas else 200,name=B)
    compare('missing',404,name='users/missing@example.com')
    for name in ['bad','users/','roles/a@example.com','users/a/b','users/invalid','users/A@EXAMPLE.COM','users/'+ROBOT,'users/a@workload.bytebase.com']:
        compare('invalid '+name,400,name=name)
    compare('empty batch',names=[])
    compare('anonymous batch',401,names=[],auth='')
    compare('denied batch',403,names=[A],auth=ROBOT)
    batch=compare('ordered duplicates',names=[D,A,A])
    assert [u['name'] for u in batch['users']]==[D,A,A]
    assert compare('REST batch',names=[D,A,A],rest=True)==batch
    compare('first unresolved',404,names=[A,'users/first@example.com','users/second@example.com'])
    compare('validate before lookup',400,names=['users/first@example.com','bad'])
    compare('partial visibility',404 if saas else 200,names=[D,A,B])
    for label,member in [('group','groups/team'),('conditional',B),('all users','allUsers')]:
        binding=dict(role='roles/workspaceMember',members=[member],condition={'expression':'false'} if label=='conditional' else {})
        mutate("UPDATE policy SET payload=jsonb_set(payload,'{bindings,1}','"+json.dumps(binding)+"') WHERE workspace='ws-a' AND type='IAM'")
        expected=404 if label=='group' and saas else 200
        body=compare(label,expected,name=B)
        assert 'mfaEnabled' not in body
        compare(label+' batch',expected,names=[B,A])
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
    with tempfile.TemporaryDirectory(prefix='bb-user-read-') as tmp:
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
            with servers(data,go,args.binary.resolve(),prefix='user-read-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas))
                runs=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/user-read.mjs',
                    f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
                web.extend(dict(saas=saas,**result) for result in runs)
                assert all(sql(url,'SELECT count(*) FROM audit_log')=='0' for url in urls)
    summary=dict(web_calls=len(web)*3,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/user-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
