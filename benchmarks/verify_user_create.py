#!/usr/bin/env python3
"""Self-hosted user creation and audit redaction across paired servers."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor

ROBOT='robot@service.bytebase.com'


def verify(urls,ports,saas):
    from verify_project_create import snapshot
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    def compare(label,status=200,*,user=None,auth='a@example.com',rest=False):
        mutate("DELETE FROM audit_log")
        results=[]
        for port,url in zip(ports,urls):
            headers={'Authorization':'Bearer '+jwt(auth)} if auth else {}
            req={} if user is None else dict(user=user)
            policy=sql(url,"SELECT payload FROM policy WHERE workspace='ws-a' AND type='IAM'")
            reply=call(port,user if rest else req,'','/v1/users' if rest else '/bytebase.v1.UserService/CreateUser',headers)
            assert policy==sql(url,"SELECT payload FROM policy WHERE workspace='ws-a' AND type='IAM'")
            assert not reply['cookies'] and sql(url,'SELECT count(*) FROM web_refresh_token')=='0'
            audit=snapshot(url)['audit']
            assert 'password' not in json.dumps(reply.get('body',{})).lower() or status!=200
            assert 'hidden-fixture' not in json.dumps([reply,audit])
            state=json.loads(sql(url,"""SELECT json_agg(json_build_array(email,name,phone,deleted,profile,mfa_config,length(password_hash)) ORDER BY email) FROM principal"""))
            if status==200:
                assert reply['body']['name']=='users/'+user['email']
                assert sql(url,"SELECT length(password_hash)=60 FROM principal WHERE email='"+user['email']+"'")=='t'
            results.append((reply,audit,state))
        assert results[0]==results[1] and results[0][0]['status']==status,(label,results)
        if status==200:
            hashes=[sql(u,"SELECT password_hash FROM principal WHERE email='"+user['email']+"'") for u in urls]
            assert hashes[0]!=hashes[1] and all(h.startswith('$2a$10$') for h in hashes)
        records.append(dict(saas=saas,label=label,rest=rest,status=status))
    base=dict(email='new@example.com',title='New User')
    compare('anonymous',401,user=base,auth='')
    compare('denied',403,user=base,auth=ROBOT)
    compare('title length',400,user=dict(base,title='a'*201))
    compare('email length',400,user=dict(base,email='a'*255))
    compare('password byte length',400,user=dict(base,password='é'*37))
    if saas:
        compare('SaaS',501,user=base)
        compare('REST SaaS',501,user=base,rest=True)
        return records
    compare('missing',400)
    compare('missing email',400,user={})
    compare('missing title',400,user=dict(email='x@example.com'))
    for phone in ['invalid','1234','+123','+15551234567']:
        compare('bad phone '+phone,400,user=dict(base,phone=phone))
    for email in ['INVALID@example.com','bad',ROBOT,'test@workload.bytebase.com']:
        compare('bad email '+email,400,user=dict(base,email=email))
    compare('short',400,user=dict(base,password='short'))
    compare('existing',409,user=dict(base,email='a@example.com'))
    compare('deleted',409,user=dict(base,email='deleted@example.com'))
    compare('generated password',user=base)
    compare('duplicate',409,user=base)
    compare('REST supplied password',user=dict(base,email='rest@example.com',password='hidden-fixture!',phone='+14155552671'),rest=True)
    compare('output only',user=dict(base,email='other@example.com',name='users/ignored@example.com',mfaEnabled=True,groups=['groups/team']))
    mutate("""INSERT INTO principal(email,name,password_hash) SELECT 'u'||i||'@example.com','Fixture','synthetic' FROM generate_series(1,15) i;
        UPDATE policy SET payload='{"bindings":[{"role":"roles/workspaceAdmin","members":["allUsers"]}]}' WHERE workspace='ws-a' AND type='IAM'""")
    compare('all users at limit',429,user=dict(base,email='blocked@example.com'))
    mutate("""UPDATE policy SET payload='{"bindings":[{"role":"roles/workspaceAdmin","members":["users/a@example.com"]}]}' WHERE workspace='ws-a' AND type='IAM'""")
    compare('no automatic membership',user=dict(base,email='allowed@example.com'))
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
    with tempfile.TemporaryDirectory(prefix='bb-user-create-') as tmp:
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
            with servers(data,go,args.binary.resolve(),prefix='user-create-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas))
                if saas:continue
                runs=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/user-create.mjs',
                    f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
                web.extend(dict(saas=saas,**result) for result in runs)
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/user-create-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
