#!/usr/bin/env python3
"""Compare release history, categories, immutability and state changes."""
import argparse
import base64
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_org_read import OWNER,USER


@contextmanager
def insert_limit(urls,engine,level,limit):
    where="WHERE id='sample' AND workspace='ws-a'"
    saved=[sql(url,'SELECT payload FROM review_config '+where) for url in urls]
    config=json.dumps(dict(sqlReviewRules=[dict(engine=engine,level=level,
        type='STATEMENT_INSERT_ROW_LIMIT',numberPayload=dict(number=limit))]))
    assert all(saved)
    try:
        for url in urls:
            sql(url,f"UPDATE review_config SET payload='{config}' {where}")
        yield
    finally:
        for url,payload in zip(urls,saved):
            sql(url,f"UPDATE review_config SET payload=$saved${payload}$saved$ {where}")


def seed(urls):
    from verify_revisions import seed as base
    base(urls)
    for url in urls:
        sql(url,"""ALTER TABLE release ALTER COLUMN created_at SET DEFAULT '2024-02-01 00:00:00+00';
          UPDATE release SET created_at='2024-01-31 00:00:00+00',creator='a@example.com',category='base';
          INSERT INTO release(project,train,iteration,release_id,creator,category,deleted,payload) VALUES
          ('alpha','two',2,'two','b@example.com','patch',false,'{"type":"VERSIONED","files":[{"version":"1.2","path":"v.sql","sheetSha256":"abc"}],"vcsSource":{"url":"https://example.com","branch":"main","pullRequest":{"number":3}}}'),
          ('alpha','two',1,'prev','b@example.com','patch',false,'{}'),
          ('alpha','old',1,'old','a@example.com','hidden',true,'{}'),
          ('alpha','empty',1,'empty','a@example.com','',false,'{}')""")

def state(url):
    return json.loads(sql(url,"""SELECT json_build_object(
        'releases',(SELECT json_agg(r ORDER BY release_id) FROM release r),
        'sheets',(SELECT json_agg(b ORDER BY sha256) FROM sheet_blob b),
        'refs',(SELECT json_agg(f ORDER BY project,sha256) FROM sheet_blob_ref f))"""))

def verify(urls,ports,number,managed_url):
    seed(urls)
    records=[]
    def check(label,status=200,*,parent='projects/alpha',subject=OWNER,key=None,op='ListReleases',rest=False,**opts):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        name=parent+'/releases'+('/'+key if key else '')
        if key and op=='ListReleases': op='GetRelease'
        req=dict(name=name) if key else dict(parent=parent,**opts)
        if op=='UpdateRelease': req=dict(release=dict(name=name,category='other'),updateMask='category')
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                from urllib.parse import urlencode
                verb,suffix={'DeleteRelease':('DELETE',''),'UndeleteRelease':('POST',':undelete'),'ListReleaseCategories':('GET',':listCategories')}.get(op,('GET',''))
                if op=='CheckRelease':
                    verb,suffix,body='POST',':check',opts
                elif op=='CreateRelease':
                    verb='POST'
                    body=req['release']
                else:
                    body=None
                reply=rest_call(port,verb,'/v1/'+name+suffix+'?'+urlencode({} if op=='CheckRelease' else {k:v for k,v in opts.items() if k!='release'}),body,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.ReleaseService/'+op,headers)
            after=state(url)
            if status!=200 or op not in ('CreateRelease','DeleteRelease','UndeleteRelease'): assert before==after,label
            answers.append((reply,snapshot(url)['audit'],after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert one==two,(label,one,two)
        records.append(dict(name=label,status=status,body=a['body'],audit=left))
        return a['body']
    check('anonymous',401,subject='')
    check('member',subject=USER)
    check('all',showDeleted=True)
    check('categories',op='ListReleaseCategories')
    token=check('page',pageSize=2)['nextPageToken']
    check('second',pageToken=token,pageSize=2,rest=True)
    check('negative',400,pageSize=-1)
    check('bad token',400,pageToken='???')
    check('filter',filter='category == "patch"',rest=True)
    check('unsupported',400,filter='category != "patch"')
    check('invalid',400,filter='title == "abc"')
    check('numeric',400,filter='category == 3')
    check('missing project',404,parent='projects/missing')
    check('one',key='one')
    check('two',key='two',rest=True)
    check('old',404,key='old')
    check('absent',404,key='unknown')
    check('update',501,op='UpdateRelease',key='one')
    check('delete',op='DeleteRelease',key='one',rest=True)
    check('again',404,op='DeleteRelease',key='one')
    check('active categories',op='ListReleaseCategories',rest=True)
    check('restore',op='UndeleteRelease',key='one',rest=True)
    check('active',op='UndeleteRelease',key='one')
    check('unknown',404,op='UndeleteRelease',key='unknown')
    # create
    ref=dict(path='test.sql',version='2',sheet='projects/alpha/sheets/'+'AB'*32)
    inline=dict(version='10',path='inline.sql',statement='U0VMRUNUIDE=')
    shared='instances/shared/databases/demo'
    local='projects/alpha/instances/local/databases/demo'
    def dry(label,status=200,*,files=(inline,),targets=(shared,),kind='VERSIONED',**kw):
        return check(label,status,op='CheckRelease',release=dict(type=kind,files=files),targets=targets,**kw)
    dry('check anonymous',401,subject='')
    dry('check project owner',subject=USER)
    dry('check unauthorized project',403,parent='projects/archived',subject=USER)
    check('check nil',400,op='CheckRelease')
    dry('check archived',400,parent='projects/archived')
    dry('check missing project',404,parent='projects/missing')
    dry('check type',400,kind='TYPE_UNSPECIFIED')
    dry('check vcs type',400,vcsUser={})
    dry('check vcs id',400,vcsUser=dict(vcsType='GITHUB'))
    dry('check vcs length',400,vcsUser=dict(vcsType='GITHUB',userId='é'*257))
    dry('check vcs control',400,vcsUser=dict(vcsType='GITHUB',userId='a',displayName='a\nb'))
    dry('check empty targets',400,targets=())
    dry('check bad target',400,targets=['bad'])
    dry('check project mismatch',400,targets=['projects/other/'+shared])
    dry('check group mismatch',400,targets=['projects/other/databaseGroups/g'])
    dry('check missing group',404,targets=['projects/alpha/databaseGroups/g'])
    for target in ('instances/local/databases/demo','instances/shared/databases/denied',
                   'instances/shared/databases/gone','instances/retired/databases/demo',
                   'projects/alpha/'+shared,'instances/foreign/databases/other'):
        dry('check hidden '+target,404,targets=[target])
    dry('check no files',400,files=())
    dry('check duplicate',400,files=(inline,inline))
    dry('check missing sheet',404,files=(dict(ref,sheet='projects/alpha/sheets/'+'cc'*32),))
    dry('check unsynced',500,targets=['instances/shared/databases/empty'])
    changed=dict(inline,version='1')
    dry('check modified',files=(changed,))
    dry('check constants',files=(inline,ref,changed))
    dry('check project database',targets=[local])
    from verify_task_pg import admin_metadata
    for url in urls:
        sql(url,f"""INSERT INTO instance(workspace,resource_id,metadata) VALUES ('ws-a','ready','{admin_metadata(number)}');
            INSERT INTO db(instance,project,name) VALUES ('ready','alpha','alpha');
            INSERT INTO db_schema(instance,db_name) VALUES ('ready','alpha')""")
    engines=['clickhouse','cosmosdb','databricks','elasticsearch','hive','redis']
    names=','.join(f"'{engine}'" for engine in engines)
    for url in urls:
        sql(url,f"""INSERT INTO instance(workspace,resource_id,metadata)
                SELECT 'ws-a','check-'||name,jsonb_build_object('engine',upper(name))
                FROM unnest(ARRAY[{names}]) AS name;
            INSERT INTO db(instance,project,name)
                SELECT 'check-'||name,'alpha','1' FROM unnest(ARRAY[{names}]) AS name;
            INSERT INTO db_schema(instance,db_name)
                SELECT 'check-'||name,'1' FROM unnest(ARRAY[{names}]) AS name""")
    targets=[f'instances/check-{engine}/databases/1' for engine in engines]
    cache=dict(version='30',path='cache.redis',statement=base64.b64encode(b'SET key value').decode())
    for rest in (False,True):
        result=dry(f'no release evaluator REST={rest}',files=(ref,cache),targets=targets,rest=rest)
        assert result==dict(results=[dict(file=file['path'],target=target)
                                     for target in targets for file in (ref,cache)]),result
    mixed=dry('mixed report support',targets=[targets[-1],'instances/ready/databases/alpha'])
    assert mixed['riskLevel']=='LOW' and 'riskLevel' not in mixed['results'][0],mixed
    dry('check configured postgres',files=(inline,ref),targets=['instances/ready/databases/alpha'])
    values="INSERT INTO public.accounts (id, label) VALUES (1, 'Đà; Nẵng'),(2, 'a');"
    batch=dict(version='34',path='limit.sql',statement=base64.b64encode(
        ('  '+values+'\n  '+values[:-1]).encode()).decode())
    with insert_limit(urls,'POSTGRES','ERROR',1):
        result=dry('multiple insert violations',files=(batch,),targets=['instances/ready/databases/alpha'],rest=True)
        assert result['affectedRows']=='4' and result['riskLevel']=='LOW',result
        assert [a['startPosition']['line'] for a in result['results'][0]['advices']]==[1,2],result
    sql(managed_url,"""CREATE ROLE report_owner; ALTER DATABASE alpha OWNER TO report_owner;
        CREATE ROLE report_login LOGIN NOINHERIT PASSWORD 'synthetic-pg-fixture'""")
    for url in urls:
        sql(url,"""UPDATE project SET setting=setting||'{"postgresDatabaseTenantMode":true}' WHERE resource_id='alpha';
            UPDATE instance SET metadata=jsonb_set(metadata,'{dataSources,0,username}','"report_login"') WHERE resource_id='ready'""")
    tenant=['instances/ready/databases/alpha']
    dry('tenant anonymous',401,targets=tenant,subject='')
    denied=dry('tenant role denied',targets=tenant)
    assert '42501' in json.dumps(denied),denied
    sql(managed_url,'GRANT report_owner TO report_login')
    granted=dry('tenant role granted',targets=tenant,rest=True)
    assert '42501' not in json.dumps(granted) and granted.get('riskLevel')=='LOW',granted
    for url in urls:
        sql(url,"""UPDATE project SET setting=setting-'postgresDatabaseTenantMode' WHERE resource_id='alpha';
            UPDATE instance SET metadata=jsonb_set(metadata,'{dataSources,0,username}','"preview"') WHERE resource_id='ready'""")
    dry('check rest',rest=True,files=(inline,ref),targets=[shared,local])
    for url in urls:
        sql(url, """INSERT INTO db_group(project,resource_id,name,expression) VALUES
            ('alpha','none','None','{"expression":"false"}'),
            ('alpha','only','Only','{"expression":"resource.instance_id == ''local''"}'),
            ('alpha','demo','Demo','{"expression":"resource.database_name == ''demo''"}')""")
    groups='projects/alpha/databaseGroups/'
    dry('check empty group',targets=[groups+'none'])
    dry('check scoped group',targets=[groups+'only'])
    dry('check group ordering',targets=[groups+'demo'])
    for url in urls:
        sql(url,"UPDATE project SET setting=jsonb_set(setting,'{ciSamplingSize}','1') WHERE resource_id='alpha'")
    dry('check ordered sample',targets=[shared,local])
    dry('check invalid unsampled',404,targets=[shared,'instances/shared/databases/missing'])
    for url in urls:
        sql(url,"UPDATE project SET setting=setting-'ciSamplingSize' WHERE resource_id='alpha'")
    for url in urls:
        sql(url, """INSERT INTO sheet_blob(sha256,content) VALUES(decode(repeat('dd',32),'hex'),'SELECT 42');
            INSERT INTO sheet_blob_ref(project,sha256) VALUES('archived',decode(repeat('dd',32),'hex'));
            INSERT INTO revision(resource_id,instance,db_name,version,payload) VALUES
            ('applied','shared','demo','11',jsonb_build_object('type','VERSIONED','sheetSha256',repeat('ab',32)))""")
    person=dict(vcsType='GITHUB',userId='operator',userName='é'*300,displayName='Team')
    dry('check inaccessible sheet',404,files=(dict(ref,sheet='projects/archived/sheets/'+'dd'*32),),vcsUser=person)
    for url in urls:
        assert sql(url, 'SELECT count(*) FROM vcs_provider_user')=='0'
    dry('check unchanged',files=(dict(ref,version='11'),),vcsUser=person)
    for url in urls:
        payload=json.loads(sql(url,"SELECT payload FROM vcs_provider_user WHERE workspace='ws-a' AND vcs_type='GITHUB' AND user_id='operator'"))
        assert payload==dict(userName='é'*256,displayName='Team'),payload
        sql(url, """INSERT INTO vcs_provider_user(workspace,vcs_type,user_id)
            SELECT 'ws-a','GITLAB','row-'||n FROM generate_series(1,19) n""")
    dry('check active refresh',files=(changed,),vcsUser=dict(person,userName='new'))
    dry('check full window',429,files=(changed,),vcsUser=dict(person,userId='another'))
    for url in urls:
        assert sql(url,"SELECT count(*) FROM vcs_provider_user WHERE workspace='ws-a'")=='20'
        assert sql(url,"SELECT payload->>'userName' FROM vcs_provider_user WHERE user_id='operator'")=='new'
        sql(url,"UPDATE vcs_provider_user SET last_seen_at=now()-interval '91 days' WHERE user_id='row-1'")
    dry('check expired slot',files=(changed,),vcsUser=dict(person,userId='another'))
    from concurrent.futures import ThreadPoolExecutor
    from verify_sessions import pg_tool
    from verify_refresh import blocked
    for url,port in zip(urls,ports):
        sql(url,"DELETE FROM vcs_provider_user WHERE user_id='row-2'")
        def admit(uid):
            req=dict(parent='projects/alpha',targets=[shared],release=dict(type='VERSIONED',files=[changed]),
                     vcsUser=dict(person,userId=uid))
            return call(port,req,'','/bytebase.v1.ReleaseService/CheckRelease',
                        {'Authorization':'Bearer '+jwt(OWNER)})['status']
        with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as lock:
            lock.stdin.write("BEGIN; SELECT pg_advisory_xact_lock(1004,hashtext('ws-a')); SELECT pg_backend_pid();\n")
            lock.stdin.flush()
            lock.stdout.readline()
            pid=int(lock.stdout.readline())
            with ThreadPoolExecutor(max_workers=2) as pool:
                first=pool.submit(admit,'race-1')
                try:
                    blocked(url,pid)
                    second=pool.submit(admit,'race-2')
                finally:
                    lock.communicate('ROLLBACK;\n',timeout=5)
                assert sorted([first.result(),second.result()])==[200,429]
        assert sql(url,"SELECT count(*) FROM vcs_provider_user WHERE user_id LIKE 'race-%'")=='1'
        assert sql(url,"SELECT count(*) FROM audit_log")=='0'
    records.append(dict(name='concurrent VCS admission',statuses=[200,429],admitted=1))
    def create(label,status,*files,kind='VERSIONED',**kw):
        return check(label,status,op='CreateRelease',release=dict(category='patch',type=kind,files=files),**kw)
    check('nil',400,op='CreateRelease')
    create('empty',400)
    create('missing content',400,dict(path='empty',version='1'))
    create('conflict',400,dict(ref,statement=inline['statement']))
    create('bad sheet',400,dict(ref,sheet='bad'))
    create('missing ref',404,inline,dict(ref,sheet='projects/alpha/sheets/'+'cc'*32))
    create('duplicate',400,ref,ref)
    create('missing version',400,dict(ref,version=''))
    create('bad version',400,dict(ref,version='1.a'))
    create('invalid template',400,inline,releaseIdTemplate='x')
    create('suffix',400,inline,releaseIdTemplate='{iteration}x')
    create('no date',400,inline,releaseIdTemplate='x{iteration}')
    create('no zone',400,inline,releaseIdTimezone='Not/AZone')
    create('mixed',200,inline,ref)
    create('iteration',200,ref)
    create('declarative',200,dict(version='1'),dict(inline,version='1'),kind='DECLARATIVE',releaseIdTemplate='new_{date}_{iteration}')
    create('rest create',200,ref,rest=True,releaseIdTemplate='web_{date}_{iteration}',releaseIdTimezone='Asia/Ho_Chi_Minh')
    check('vcs',op='CreateRelease',release=dict(type='VERSIONED',files=[ref],vcsSource=dict(url='https://example.com',commitSha='abc',pullRequest=dict(number='6',title='change'))))
    for url in urls:
        sql(url,"""INSERT INTO release(project,train,iteration,release_id,creator,category,payload) VALUES
            ('alpha','a',101,'a101','a@example.com','base','{}'),
            ('alpha','a1',1,'a101','a@example.com','base','{}')""")
    check('ambiguous get',500,key='a101')
    check('ambiguous delete',500,key='a101',op='DeleteRelease')
    check('ambiguous undelete',500,key='a101',op='UndeleteRelease')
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
    with tempfile.TemporaryDirectory(prefix='bb-releases-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='releases') as (urls,port,rust):
            from verify_pg_preview import target
            managed=root/'managed'
            managed.mkdir()
            with target(managed) as number:
                records=verify(urls,[port,rust],number,f'postgresql://preview@/alpha?host={managed}&port={number}')
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/releases.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert state(urls[0])==state(urls[1])

    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/releases-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
