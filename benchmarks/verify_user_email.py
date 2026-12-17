#!/usr/bin/env python3
"""Email changes, metadata references and transaction rollback across paired servers."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor

A='users/a@example.com'
B='users/b@example.com'
ROBOT='robot@service.bytebase.com'


def verify(urls,ports,saas):
    from verify_project_create import snapshot
    records=[]
    def mutate(stmt):
        for u in urls:sql(u,stmt)
    def state(url):
        return json.loads(sql(url,"""SELECT json_build_array(
            (SELECT json_agg(email ORDER BY email) FROM principal),
            (SELECT json_agg(payload ORDER BY resource,type) FROM policy WHERE workspace='ws-a'),
            (SELECT payload FROM user_group WHERE id='team'),
            (SELECT creator FROM query_history LIMIT 1),
            (SELECT json_build_array(creator,bindings) FROM saved_query WHERE resource_id='saved'),
            (SELECT principal FROM saved_query_star LIMIT 1),
            (SELECT json_build_array(creator,last_plan_editor) FROM plan WHERE project='p'),
            (SELECT json_build_array(creator,payload) FROM issue WHERE project='p'),
            (SELECT creator FROM issue_comment WHERE project='p'),
            (SELECT payload FROM task WHERE project='p'),
            (SELECT creator FROM task_run WHERE project='p'),
            (SELECT creator FROM access_grant WHERE project='p'),
            (SELECT creator FROM release WHERE project='p'),
            (SELECT deleter FROM revision WHERE instance='i'),
            (SELECT payload FROM audit_log WHERE payload->>'method'='fixture'))"""))
    mutate("""INSERT INTO project(resource_id,workspace,name) VALUES ('p','ws-a','P');
        INSERT INTO instance(resource_id,workspace,project) VALUES ('i','ws-a','p');
        INSERT INTO db(instance,name,project) VALUES ('i','db','p');
        INSERT INTO user_group(id,workspace,name,payload) VALUES ('team','ws-a','Team',
            '{"members":[{"member":"users/b@example.com"},{"member":"users/xb@example.com"}]}');
        INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
            ('ws-a','PROJECT','projects/p','IAM','{"bindings":[{"role":"roles/projectOwner","members":["users/b@example.com","users/xb@example.com"]}]}'),
            ('ws-a','PROJECT','projects/p','MASKING_EXEMPTION','{"exemptions":[{"members":["users/b@example.com"]},{"members":["users/xb@example.com"]}]}');
        INSERT INTO query_history(project,type,statement,database,creator) VALUES ('p','SQL','select 1','db','b@example.com');
        INSERT INTO saved_query(resource_id,project,name,statement,creator,bindings)
            VALUES ('saved','p','S','select 1','b@example.com','[{"members":["users/b@example.com","users/xb@example.com"]}]');
        INSERT INTO saved_query_star(saved_query,principal) VALUES ('saved','b@example.com');
        INSERT INTO plan(project,id,name,description,creator,last_plan_editor) VALUES ('p',1,'P','','b@example.com','b@example.com');
        INSERT INTO issue(project,id,name,creator,status,type,payload) VALUES ('p',1,'I','b@example.com','OPEN','GRANT_REQUEST',
            '{"roleGrant":{"user":"users/b@example.com"},"approval":{"approvers":[{"principal":"users/b@example.com"},{"principal":"users/xb@example.com"}]}}');
        INSERT INTO issue_comment(project,issue_id,creator) VALUES ('p',1,'b@example.com');
        INSERT INTO task(project,id,plan_id,instance,type,payload) VALUES ('p',1,1,'i','DDL',
            '{"skipper":"b@example.com","releaseState":{"deletedRevisions":[{"deleter":"b@example.com"},{"deleter":"xb@example.com"}]}}');
        INSERT INTO task_run(project,id,task_id,attempt,status,creator) VALUES ('p',1,1,1,'DONE','b@example.com');
        INSERT INTO access_grant(id,project,creator) VALUES ('1','p','b@example.com');
        INSERT INTO release(project,creator) VALUES ('p','b@example.com');
        INSERT INTO revision(instance,db_name,version,deleter) VALUES ('i','db','1','b@example.com');
        DELETE FROM audit_log;
        INSERT INTO audit_log(workspace,payload) VALUES ('ws-a','{"user":"users/b@example.com","method":"fixture"}')""")
    def compare(label,status=200,name=B,email='next@example.com',*,auth='a@example.com',rest=False):
        mutate("DELETE FROM audit_log WHERE payload->>'method'!='fixture'")
        results=[]
        for port,url in zip(ports,urls):
            headers={'Authorization':'Bearer '+jwt(auth)} if auth else {}
            before=state(url)
            reply=call(port,dict(name=A if rest else name,email=email),'','/v1/'+name+':updateEmail' if rest else '/bytebase.v1.UserService/UpdateEmail',headers)
            after=state(url)
            if status!=200:assert before==after,label
            results.append((reply,snapshot(url)['audit'],after))
        assert results[0]==results[1] and results[0][0]['status']==status,(label,results)
        records.append(dict(saas=saas,label=label,rest=rest,status=status))
        return results[0]
    compare('anonymous',401,auth='')
    compare('denied',403,auth=ROBOT)
    compare('long',400,email='x'*255)
    if saas:
        compare('SaaS',501)
        compare('REST SaaS',501,rest=True)
        return records
    compare('bad name',400,'bad')
    compare('missing',404,'users/none@example.com')
    compare('deleted',404,'users/deleted@example.com')
    compare('same',400,email='b@example.com')
    compare('invalid',400,email='invalid')
    compare('reserved',400,email=ROBOT)
    compare('duplicate',409,email='a@example.com')
    compare('deleted duplicate',409,email='deleted@example.com')
    mutate("""CREATE FUNCTION reject_rename() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic rename failure'; END $$;
        CREATE TRIGGER reject_rename BEFORE UPDATE ON audit_log FOR EACH ROW EXECUTE FUNCTION reject_rename()""")
    compare('late rollback',500)
    mutate("DROP TRIGGER reject_rename ON audit_log")
    reply,_,data=compare('references',email='new%_mail@example.com')
    assert reply['body']['groups']==['groups/team']
    encoded=json.dumps(data)
    assert '"b@example.com"' not in encoded and '"users/b@example.com"' not in encoded
    assert 'users/xb@example.com' in encoded
    compare('REST rename back',name='users/new%25_mail@example.com',email='b@example.com',rest=True)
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
    with tempfile.TemporaryDirectory(prefix='bb-user-email-') as tmp:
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
            with servers(data,go,args.binary.resolve(),prefix='user-email-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas))
                if saas:continue
                runs=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/user-email.mjs',
                    f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc],input=jwt(),text=True))
                web.extend(dict(saas=saas,**result) for result in runs)
    summary=dict(web_calls=len(web)*2,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/user-email-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
