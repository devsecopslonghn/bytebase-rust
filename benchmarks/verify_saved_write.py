#!/usr/bin/env python3
"""Compare saved query creation, masked edits and audit metadata."""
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
import base64

def verify(urls,ports):
    seed(urls)
    records=[]
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    mutate("""INSERT INTO instance(resource_id,workspace,project) VALUES ('global','ws-a',NULL),('local','ws-a','alpha');
        INSERT INTO db(instance,name,project) VALUES ('global','demo','alpha'),('local','demo','alpha'),('global','other','grant');
        UPDATE role SET permissions='{"permissions":["bb.savedQueries.create","bb.savedQueries.update"]}' WHERE resource_id='reader';
        INSERT INTO saved_query_star(saved_query,principal) VALUES ('own','b@example.com')""")
    content=base64.b64encode('SELECT 42 /* é */'.encode()).decode()
    shared='instances/global/databases/demo'
    local='projects/alpha/instances/local/databases/demo'
    def clean(obj,newid):
        if isinstance(obj,list):
            return [clean(x,newid) for x in obj]
        if isinstance(obj,dict):
            return {k:clean(v,newid) for k,v in obj.items() if k not in ['updateTime','createTime']}
        return 'generated' if newid and obj==newid else obj
    def check(label,status=200,*,key=None,project='alpha',subject=OWNER,rest=False,mask='title',absent=False,resource=None,**fields):
        parent='projects/'+project
        method='UpdateSavedQuery' if key else 'CreateSavedQuery'
        req={} if key else dict(parent=parent)
        if key:
            fields['name']=resource if resource is not None else parent+'/savedQueries/'+key
            if mask is not None:
                req['updateMask']=mask
        if not absent:
            req['savedQuery']=fields
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        mutate("DELETE FROM audit_log")
        answers=[]
        for url,port in zip(urls,ports):
            if rest:
                path='/v1/'+(fields['name'] if key else parent+'/savedQueries')
                if key and mask is not None:
                    path+='?updateMask='+mask
                answer=rest_call(port,'PATCH' if key else 'POST',path,{k:v for k,v in fields.items() if k!='name'},headers)
            else:
                answer=call(port,req,'','/bytebase.v1.SavedQueryService/'+method,headers)
            audit=snapshot(url)['audit']
            assert content not in json.dumps(audit),(label,audit)
            body=answer['body']
            generated=None
            if answer['status']==200:
                assert body.get('name') and body.get('createTime') and body.get('updateTime')
                if not key:
                    generated=body['name']
                row=json.loads(sql(url,"""SELECT json_build_array(name,folder,creator,octet_length(statement),payload->>'database')
                     FROM saved_query WHERE resource_id='"""+body['name'].split('/')[-1]+"'"))
                assert row==[body.get('title',''),body.get('folder',''),body['creator'][6:],len(base64.b64decode(body.get('content',''))),body.get('database')],(label,row,str(body)[:300])
            answers.append(clean([answer,audit],generated))
        a,b=answers
        assert a==b and a[0]['status']==status,(label,str(a)[:1300],str(b)[:1300])
        records.append(dict(name=label,status=status,audit=a[1]))
        return a[0]['body']
    check('anonymous',401,subject='')
    check('ordinary',403,subject=USER)
    check('archived',404,project='archived')
    check('foreign',404,project='outside')
    check('wildcard',404,project='-')
    check('narrow',403,project='narrow',subject=USER)
    check('timed',project='timed',subject=USER,title='time')
    check('no message',400,absent=True)
    check('defaults')
    check('create',title='demo',folder='/a/b/',database=shared,content=content,creator='users/b@example.com',starred=True)
    check('REST create',rest=True,title='x',database=local,content=content)
    check('invalid title',400,title='é'*201)
    check('invalid folder',400,folder='bad//path')
    check('missing database',404,database='instances/global/databases/missing')
    check('wrong owner',404,database='instances/global/databases/other')
    check('project mismatch',404,database='projects/grant/instances/local/databases/demo')
    check('invalid database',400,database='bad')
    check('local short form',400,database='instances/local/databases/demo')
    check('workspace long form',400,database='projects/alpha/'+shared)
    def edit(label,status=200,key='own',**kw):
        return check(label,status,key=key,subject=USER,**kw)
    check('anonymous edit',401,key='own',subject='')
    edit('empty mask',400,mask=None)
    edit('missing',404,key='missing')
    edit('viewer',404,key='shared')
    edit('hidden',404,key='hidden')
    edit('archived update',404,key='archive',project='archived')
    edit('invalid mask',400,mask='starred')
    edit('folder length',400,folder='a'*257)
    edit('invalid path',400,mask='folder',folder='a//b')
    edit('wrong database',404,mask='database',database='instances/global/databases/other')
    edit('project update',key='project',project='grant',title='updated')
    edit('editor',key='direct',title='edit',content=content,mask='title,content')
    edit('inferred',rest=True,mask=None,title='rest')
    edit('unchanged dangling link',mask='database,content',database='instances/i/databases/d',content=content)
    assert edit('all',rest=True,mask='title,folder,content,database',title='all',folder='/x/y/',content=content,database=local)['starred']
    edit('clear database',mask='database')
    edit('clear fields',mask='title,folder,content')
    edit('empty name',400,resource='')
    edit('malformed name',400,resource='bad')
    edit('wildcard name',404,project='-')
    edit('empty name mask',400,resource='',mask=None)
    check('nonutf8',500,content='/w==')
    edit('invalid bytes',500,mask='content',content='/w==')
    edit('missing nested message',400,absent=True)
    edit('duplicate mask',mask='title,title',title='dup')
    edit('input limits',400,folder='x'*257,title='x'*201)
    mutate("UPDATE saved_query SET statement=repeat('x',2097153) WHERE resource_id='own'")
    large=edit('full reload',title='full')
    assert len(base64.b64decode(large['content']))==2097153
    mutate("""CREATE FUNCTION fail_write() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture'; END$$;
        CREATE TRIGGER fail_write BEFORE INSERT OR UPDATE ON saved_query FOR EACH ROW EXECUTE FUNCTION fail_write()""")
    def state():
        return [sql(url,"SELECT md5(json_agg(q ORDER BY resource_id)::text) FROM saved_query q") for url in urls]
    before=state()
    check('rollback insert',500,title='will fail',content=content)
    edit('rollback update',500,mask='title,content',title='will fail',content=content)
    assert before==state()
    mutate("DROP TRIGGER fail_write ON saved_query")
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
    with tempfile.TemporaryDirectory(prefix='bb-saved-write-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='saved-write') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/saved-write.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            for url in urls:
                sql(url,"DELETE FROM audit_log")
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=len(web)*2,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/saved-write-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
