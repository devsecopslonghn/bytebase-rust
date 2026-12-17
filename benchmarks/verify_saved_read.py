#!/usr/bin/env python3
"""Compare full saved query reads, per-object policy access and private stars."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call

ROBOT='robot@service.bytebase.com'
USER='b@example.com'
OWNER='a@example.com'


def seed(urls):
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    mutate("""UPDATE policy SET payload=jsonb_set(payload,'{bindings,1}','{"role":"roles/workspaceMember","members":["users/b@example.com"]}') WHERE type='IAM';
        INSERT INTO project(workspace,resource_id,name,deleted) VALUES
        ('ws-a','alpha','Alpha',false),('old','outside','Other',false),('ws-a','archived','Archive',true),
        ('ws-a','grant','Grant',false),('ws-a','narrow','Scoped',false),('ws-a','timed','Time',false);
        INSERT INTO user_group(id,workspace,name,email,payload) VALUES
        ('team','ws-a','Team','team@example.com','{"members":[{"member":"users/b@example.com","role":"OWNER"}]}'),
        ('external','ws-a','External',NULL,'{"members":[{"member":"users/b@example.com","role":"OWNER"}]}');
        INSERT INTO role(workspace,resource_id,name,description,permissions) VALUES
        ('ws-a','reader','Reader','','{"permissions":["bb.savedQueries.get"]}')""")
    for project,expr in [('grant',''),('narrow','resource.database == "instances/i/databases/d"'),
                         ('timed','request.time < timestamp("2099-01-01T00:00:00Z")')]:
        binding=dict(role='roles/reader',members=['users/'+USER],condition=dict(expression=expr))
        mutate(f"""INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
            ('ws-a','PROJECT','projects/{project}','IAM','{json.dumps(dict(bindings=[binding]))}')""")
    for key,project,creator,member in [
        ('own','alpha',USER,''),('hidden','alpha',OWNER,''),('direct','alpha',OWNER,'users/'+USER),
        ('shared','alpha',OWNER,'groups/team@example.com'),('stale','alpha',OWNER,'groups/team'),
        ('ext','alpha',OWNER,'groups/external'),('machine','alpha',OWNER,'users/'+ROBOT),
        ('other','outside',USER,''),('archive','archived',USER,''),('robot','alpha',ROBOT,''),
        ('project','grant',OWNER,''),('scope','narrow',OWNER,''),('expiry','timed',OWNER,'')]:
        bindings=[dict(level='EDITOR' if key=='direct' else 'VIEWER',members=[member])] if member else []
        mutate(f"""INSERT INTO saved_query(resource_id,project,creator,name,statement,folder,payload,bindings,created_at,updated_at)
         VALUES('{key}','{project}','{creator}','{key}','SELECT é','dir/sub','{{"database":"instances/i/databases/d"}}',
          '{json.dumps(bindings)}','2026-02-01T12:00:00.123456Z','2026-02-02T13:00:00Z')""")


def verify(urls,ports):
    seed(urls)
    records=[]
    get,policy,star='GetSavedQuery','GetSavedQueryPolicy','UpdateSavedQueryStar'
    def check(label,key,method=get,status=200,subject=USER,project='alpha',rest=False,starred=True):
        name='projects/'+project+'/savedQueries/'+key
        req=dict(resource=name) if method==policy else dict(name=name)
        if method==star:
            req['starred']=starred
        answers=[]
        for url,port in zip(urls,ports):
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            if rest:
                suffix={get:'',policy:':getPolicy',star:':updateStar'}[method]
                reply=rest_call(port,'POST' if method==star else 'GET','/v1/'+name+suffix,req if method==star else None,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.SavedQueryService/'+method,headers)
            body=reply['body']
            if len(body.get('content',''))>500:
                raw=base64.b64decode(body.pop('content'))
                body.update(length=len(raw),digest=hashlib.sha256(raw).hexdigest())
            stars=sql(url,"SELECT json_agg(json_build_array(saved_query,principal) ORDER BY saved_query,principal) FROM saved_query_star")
            answers.append((reply,stars))
        (a,left),(b,right)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        records.append(dict(name=label,method=method,status=status,response=a['body'],stars=left))
        return a['body']
    check('anonymous','own',status=401,subject='')
    for key,status in [('own',200),('hidden',404),('absent',404),('direct',200),('shared',200),('ext',200),('stale',404)]:
        for method in [get,policy,star]:
            check(key,key,method,status)
    check('cannot share by machine email','machine',status=404,subject=ROBOT)
    check('machine owner','robot',subject=ROBOT)
    check('admin','hidden',subject=OWNER)
    check('outside','other',project='outside',status=404)
    check('archive','archive',project='archived',status=404)
    check('project mismatch','own',project='grant',status=404)
    check('project role','project',project='grant')
    check('distinct permission','project',policy,404,project='grant')
    check('scoped','scope',project='narrow',status=404)
    check('time only','expiry',project='timed')
    check('repeat star','direct',star,rest=True)
    assert not check('stars private','direct',subject=OWNER).get('starred')
    assert check('rest read','direct',rest=True)['starred']
    check('rest policy','direct',policy,rest=True)
    check('unstar','direct',star,starred=False)
    check('repeat unstar','direct',star,starred=False)
    for url in urls:
        sql(url,"UPDATE saved_query SET statement='é'||repeat('z',2097152) WHERE resource_id='own'")
    assert check('full','own')['length']==2097154
    assert check('preview','own',star)['length']==2097153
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
    with tempfile.TemporaryDirectory(prefix='bb-saved-read-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='saved-read') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/saved-read.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(USER), text=True))
            for url in urls:
                assert sql(url,"SELECT count(*) FROM audit_log")=="0"
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=len(web)*3,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/saved-read-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
