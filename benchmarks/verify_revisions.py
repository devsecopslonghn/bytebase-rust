#!/usr/bin/env python3
"""Compare revision history, batch validation, partial commits and soft deletion."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_org_read import OWNER,USER


def seed(urls):
    from verify_database_catalog import seed as catalog_seed
    catalog_seed(urls)
    for url in urls:
        sql(url,"""CREATE SEQUENCE fixture_rev;
            ALTER TABLE revision ALTER COLUMN resource_id SET DEFAULT ('fixture-' || nextval('fixture_rev')::text),
                ALTER COLUMN created_at SET DEFAULT '2024-02-01T00:00:00Z';
            CREATE FUNCTION fixture_deleted() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN IF NEW.deleted_at IS NOT NULL THEN NEW.deleted_at='2024-02-02T00:00:00Z'; END IF; RETURN NEW; END $$;
            CREATE TRIGGER fixture_delete BEFORE UPDATE OF deleted_at ON revision FOR EACH ROW EXECUTE FUNCTION fixture_deleted();
            INSERT INTO sheet_blob(sha256,content) VALUES(decode(repeat('ab',32),'hex'),'select 1');
            INSERT INTO sheet_blob_ref(project,sha256) VALUES('alpha',decode(repeat('ab',32),'hex'));
            INSERT INTO plan(project,id,creator,name,description) VALUES ('alpha',1,'users/a@example.com','Revision plan','fixture');
            INSERT INTO task(project,id,plan_id,instance,db_name,type,environment) VALUES ('alpha',2,1,'shared','demo','DATABASE_MIGRATE','prod');
            INSERT INTO task_run(project,id,task_id,attempt,status) VALUES ('alpha',3,2,1,'DONE');
            INSERT INTO release(project,train,iteration,release_id,creator,payload)
                VALUES ('alpha','one',1,'one','users/a@example.com',
                    jsonb_build_object('files',jsonb_build_array(jsonb_build_object('path','v1/test file.sql','sheetSha256',repeat('ab',32)))));
            INSERT INTO revision(resource_id,instance,db_name,version,deleted_at,deleter,payload) VALUES
            ('a','shared','demo','1',NULL,NULL,'{"sheetSha256":"legacy","type":"VERSIONED"}'),
            ('b','shared','demo','2',NULL,NULL,'{"sheetSha256":"old","project":"previous","type":"DECLARATIVE","release":"projects/previous/releases/test","file":"folder/test.sql"}'),
            ('c','shared','demo','2','2024-02-03 00:00:00+00','b@example.com','{"sheetSha256":"gone","project":"alpha","type":"VERSIONED"}'),
            ('d','local','demo','3',NULL,NULL,'{"type":"VERSIONED"}')""")

def state(url):
    return json.loads(sql(url,"SELECT json_agg(r ORDER BY resource_id) FROM revision r"))

def verify(urls,ports):
    seed(urls)
    records=[]
    shared='instances/shared/databases/demo'
    local='projects/alpha/instances/local/databases/demo'
    sheet='projects/alpha/sheets/'+'ab'*32
    release='projects/alpha/releases/one'
    file=release+'/files/v1%2Ftest%20file.sql'
    task='projects/alpha/plans/1/rollout/stages/prod/tasks/2/taskRuns/3'
    revision=dict(version='3.1',sheet=sheet,type='VERSIONED')
    def check(label,status=200,*,parent=shared,subject=OWNER,key=None,delete=False,rest=False,batch=None,**opts):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        method='BatchCreateRevisions' if batch is not None else 'DeleteRevision' if delete else 'GetRevision' if key else 'ListRevisions'
        name=parent+'/revisions'+('/'+key if key else ':batchCreate' if batch is not None else '')
        req=dict(name=name) if key else dict(parent=parent,**opts)
        if batch is not None:
            req['requests']=[dict(parent=parent,revision=r) for r in batch]
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                from urllib.parse import urlencode
                reply=rest_call(port,'DELETE' if delete else 'POST' if batch is not None else 'GET','/v1/'+name+'?'+urlencode(opts),req if batch is not None else None,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.RevisionService/'+method,headers)
            after=state(url)
            if (batch is None and not delete) or (status!=200 and label!='late failure'):
                assert before==after,label
            if label=='late failure': assert len(after)==len(before)+1
            answers.append((reply,snapshot(url)['audit'],after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert one==two,(label,one,two)
        records.append(dict(name=label,status=status,body=a['body'],audit=left))
        return a['body']
    check('anonymous',401,subject='')
    check('default')
    check('all',showDeleted=True)
    check('deleted',key='c')
    check('project',parent=local,rest=True)
    check('project get',parent=local,key='d',rest=True)
    check('wrong scope',404,key='d')
    check('foreign',404,parent='instances/foreign/databases/other')
    check('denied',403,parent=shared.replace('demo','denied'),subject=USER)
    check('page invalid',400,pageToken='?')
    page=check('first',pageSize=1,showDeleted=True)
    check('second',pageSize=1,showDeleted=True,pageToken=page['nextPageToken'],rest=True)
    check('missing delete',key='missing',delete=True)
    check('delete',key='a',delete=True,rest=True)
    check('after delete',key='a')
    check('repeat',key='a',delete=True)
    check('empty batch',batch=[])
    check('no revision',400,batch=[None])
    check('no version',400,batch=[{}])
    check('invalid version',400,batch=[dict(revision,version='1.a')])
    check('overflow',400,batch=[dict(revision,version='18446744073709551616')])
    check('missing sheet',400,batch=[dict(version='3')])
    check('unknown sheet',404,batch=[dict(revision,sheet='projects/alpha/sheets/notfound')])
    check('prevalidate',404,batch=[revision,dict(revision,sheet='projects/alpha/sheets/bad')])
    check('task syntax',400,batch=[dict(revision,taskRun='bad')])
    check('task missing',404,batch=[dict(revision,taskRun=task+'0')])
    check('task mismatch',404,batch=[dict(revision,taskRun=task.replace('prod','test'))])
    check('release only',400,batch=[dict(revision,release=release)])
    check('unrelated',400,batch=[dict(revision,release=release,file='bad')])
    check('bad file',400,batch=[dict(revision,release=release,file=release+'/files/missing')])
    check('linked',batch=[dict(revision,release=release,file=file,taskRun=task)],rest=True)
    check('duplicate',500,batch=[revision])
    check('two revisions',batch=[dict(revision,version='5',sheet='projects/alpha/sheets/'+'AB'*32),dict(revision,version='6',type='DECLARATIVE')])
    check('late failure',400,batch=[dict(revision,version='7'),dict(revision,version='8',taskRun='bad')])
    check('local create',parent=local,batch=[dict(revision,version='9')])
    check('after batch',showDeleted=True,pageSize=100)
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
    with tempfile.TemporaryDirectory(prefix='bb-revisions-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='revisions') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/revisions.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert state(urls[0])==state(urls[1])

    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/revisions-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
