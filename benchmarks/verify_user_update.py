#!/usr/bin/env python3
"""Account updates, field masks and session revocation across paired servers."""
import argparse
import http.client
from urllib.parse import urlencode
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor

ROBOT='robot@service.bytebase.com'


def verify(urls,ports,saas):
    from verify_project_create import snapshot
    from verify_login import PASSWORD
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    def compare(label,status=200,*,user=None,mask=None,auth='a@example.com',rest=False,allow=False):
        mutate("DELETE FROM audit_log")
        results=[]
        for port,url in zip(ports,urls):
            headers={'Authorization':'Bearer '+jwt(auth)} if auth else {}
            req={} if user is None else dict(user=user)
            if mask is not None:req['updateMask']=mask
            if allow:req['allowMissing']=True
            if rest:
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
                try:
                    query=urlencode({k:v for k,v in req.items() if k!='user'})
                    conn.request('PATCH','/v1/'+user['name']+'?'+query,json.dumps(dict(user,name='users/ignored@example.com')),dict(headers,**{'Content-Type':'application/json'}))
                    r=conn.getresponse()
                    reply=dict(status=r.status,body=json.loads(r.read()),cookies=r.headers.get_all('Set-Cookie',[]))
                finally:
                    conn.close()
            else:
                reply=call(port,req,'','/bytebase.v1.UserService/UpdateUser',headers)
            audit=snapshot(url)['audit']
            assert 'hidden-fixture' not in json.dumps([reply,audit])
            state=json.loads(sql(url,"""SELECT json_agg(json_build_array(email,name,phone,deleted,profile-'lastChangePasswordTime',profile?'lastChangePasswordTime',mfa_config,length(password_hash)) ORDER BY email) FROM principal"""))
            sessions=sql(url,"SELECT string_agg(user_email,',' ORDER BY user_email) FROM web_refresh_token")
            profile=reply['body'].get('profile',{})
            if 'lastChangePasswordTime' in profile:
                assert profile['lastChangePasswordTime'].endswith('Z')
                profile['lastChangePasswordTime']='present'
            results.append((reply,audit,state,sessions))
        assert results[0]==results[1] and results[0][0]['status']==status,(label,results)
        records.append(dict(saas=saas,label=label,rest=rest,status=status))
        return results[0]
    a=dict(name='users/a@example.com',title='Changed')
    b=dict(name='users/b@example.com',title='Other')
    c=dict(name='users/new@example.com',email='new@example.com',title='New')
    compare('anonymous',401,user=a,mask='title',auth='')
    compare('missing input',400)
    compare('missing mask',400,user=a)
    compare('invalid name',400,user=dict(name='invalid'),mask='title')
    compare('missing account',404,user=c,mask='title')
    compare('deleted',404,user=dict(name='users/deleted@example.com'),mask='title')
    compare('other user',403 if saas else 200,user=b,mask='title')
    compare('machine',403,user=b,mask='title',auth=ROBOT)
    compare('machine upsert',403,user=c,mask='title',auth=ROBOT,allow=True)
    compare('upsert',501 if saas else 200,user=c,mask='title',allow=True)
    mutate("""CREATE FUNCTION reject_credentials() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'unexpected credential write'; END $$;
        CREATE TRIGGER reject_credentials BEFORE UPDATE OF password_hash ON principal FOR EACH ROW EXECUTE FUNCTION reject_credentials()""")
    compare('self title',user=a,mask='title')
    mutate('DROP TRIGGER reject_credentials ON principal')
    compare('self REST',user=dict(a,phone='+14155552671'),mask='phone',rest=True)
    compare('inferred REST',user=a,rest=True)
    compare('empty mask',user=a,mask='')
    compare('ignored',user=a,mask='unknown')
    compare('bad phone',400,user=dict(a,phone='bad'),mask='phone')
    compare('clear phone',user=a,mask='phone')
    for field in ['password','email','mfaEnabled']:
        compare(field,400,user=a,mask=field)
    if not saas:
        mutate("""INSERT INTO web_refresh_token(token_hash,user_email,expires_at) VALUES ('first','a@example.com',now()+interval '1 hour'),('second','b@example.com',now()+interval '1 hour')""")
        compare('same password',400,user=dict(b,password=PASSWORD),mask='password')
        compare('short password',400,user=dict(b,password='short'),mask='password')
        result=compare('admin reset',user=dict(b,password='hidden-fixture!'),mask='title,password')
        assert result[3]=='a@example.com' and result[0]['body']['profile']['lastChangePasswordTime']=='present'
        compare('new password reuse',400,user=dict(b,password='hidden-fixture!'),mask='password')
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
    with tempfile.TemporaryDirectory(prefix='bb-user-update-') as tmp:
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
            with servers(data,go,args.binary.resolve(),prefix='user-update-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas))
                runs=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/user-update.mjs',
                    f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
                web.extend(dict(saas=saas,**result) for result in runs)
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/user-update-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
