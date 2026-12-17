#!/usr/bin/env python3
"""Compare moving personal folders and deleting queries with dependent stars."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_saved_read import USER, OWNER, seed


def verify(urls,ports):
    seed(urls)
    records=[]
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    mutate("""INSERT INTO saved_query(resource_id,project,creator,name,statement,folder)
        SELECT key,'alpha','b@example.com',key,'SELECT 1',path FROM (VALUES
          ('parent','dir'),('otherpath','dir2/child'),('nested','dir/sub/deep'),
          ('special','a_b%/child'),('similar','axb%/child'),('web','web'),
          ('fail','fail/me')) v(key,path);
        INSERT INTO saved_query_star(saved_query,principal) VALUES
         ('own','a@example.com'),('own','b@example.com'),('direct','b@example.com'),('fail','b@example.com')""")
    def state(url):
        return json.loads(sql(url,"""SELECT json_build_array(
          (SELECT json_agg(json_build_array(resource_id,folder) ORDER BY resource_id) FROM saved_query),
          (SELECT json_agg(json_build_array(saved_query,principal) ORDER BY saved_query,principal) FROM saved_query_star))"""))
    def check(label,status=200,*,key=None,source='dir',target='new',subject=USER,project='alpha',rest=False):
        parent='projects/'+project
        req=dict(name=parent+'/savedQueries/'+key) if key else dict(parent=parent,sourceFolder=source,targetFolder=target)
        method='DeleteSavedQuery' if key else 'MoveMySavedQueries'
        mutate('DELETE FROM audit_log')
        answers=[]
        for url,port in zip(urls,ports):
            before=state(url)
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            if rest:
                reply=rest_call(port,'DELETE' if key else 'POST','/v1/'+(req['name'] if key else parent+'/savedQueries:moveMy'),
                                None if key else req,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.SavedQueryService/'+method,headers)
            after=state(url)
            if status!=200:
                assert before==after,label
            answers.append((reply,snapshot(url)['audit'],after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert one==two,(label,one,two)
        records.append(dict(name=label,status=status,body=a['body'],audit=left))
        return a['body']
    check('anonymous',401,subject='')
    check('wildcard',400,project='-')
    check('foreign',404,project='outside')
    check('empty source',400,source='')
    check('too long',400,source='é'*257)
    check('long target',400,target='t'*257)
    check('slashes',400,source='///')
    check('segment',400,target='a//b')
    check('recursive',400,target='dir/sub')
    check('same',target='/dir/')
    check('unknown',source='ghost')
    assert check('subtree',source='/dir/',target='/x/y/',rest=True)['movedCount']==3
    assert check('unfile',source='x/y',target='')['movedCount']==3
    assert check('literal wildcard',source='a_b%',target='ok')['movedCount']==1
    check('anonymous delete',401,key='own',subject='')
    check('editor',404,key='direct')
    check('absent',404,key='missing')
    check('archive',404,key='archive',project='archived')
    check('denied',404,key='hidden')
    check('grant without delete',404,project='grant',key='project')
    check('delete with stars',key='own',rest=True)
    check('repeat',404,key='own')
    check('admin',key='parent',subject=OWNER)
    mutate("""CREATE FUNCTION fail_row() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture'; END$$;
        CREATE TRIGGER fail_row BEFORE DELETE OR UPDATE ON saved_query FOR EACH ROW EXECUTE FUNCTION fail_row()""")
    check('rollback stars',500,key='fail')
    check('rollback folder',500,source='fail')
    mutate("DROP TRIGGER fail_row ON saved_query; DELETE FROM audit_log")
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
    with tempfile.TemporaryDirectory(prefix='bb-saved-organize-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='saved-organize') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/saved-organize.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(USER), text=True))
            for url in urls:
                sql(url,"DELETE FROM audit_log")
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=len(web)*2,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/saved-organize-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
