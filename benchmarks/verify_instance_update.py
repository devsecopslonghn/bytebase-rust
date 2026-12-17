#!/usr/bin/env python3
"""Compare instance updates, batch preflight, persisted rows and audits on disposable metadata databases."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_database_catalog import seed

from verify_project_create import snapshot

def state(url):
    return json.loads(sql(url,"SELECT json_agg(json_build_array(resource_id,project,deleted,environment,metadata) ORDER BY resource_id) FROM instance"))

def verify(urls,ports):
    seed(urls)
    records=[]
    shared='instances/shared'
    local='projects/alpha/instances/local'
    def patch(name=shared,mask='title',**fields):
        return dict(instance=dict(name=name,**fields),updateMask=mask)
    def check(label,req,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        batch='requests' in req
        method='BatchUpdateInstances' if batch else 'UpdateInstance'
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                if batch:
                    parent=req.get('parent','')
                    reply=rest_call(port,'POST','/v1/'+(parent+'/' if parent else '')+'instances:batchUpdate',dict(requests=req['requests']),headers)
                else:
                    reply=rest_call(port,'PATCH','/v1/'+req['instance']['name']+'?updateMask='+req['updateMask'],req['instance'],headers)
            else:reply=call(port,req,'','/bytebase.v1.InstanceService/'+method,headers)
            after=state(url)
            answers.append((reply,sorted(snapshot(url)['audit'] or [],key=lambda row:row['parent']),before!=after,after))
        a,audit,changed,_=answers[0]
        assert answers[0]==answers[1],(label,answers[0][:3],answers[1][:3])
        if label=='basic':
            source=next(row[-1] for row in answers[1][3] if row[0]=='shared')['dataSources'][0]
            assert source['obfuscatedPassword'] and 'password' not in source
        assert 'hidden-fixture' not in json.dumps(answers)
        if a['status']>=400:
            assert changed==(label=='partial'),label
        records.append(dict(name=label,reply=a,audit=audit,changed=changed))
    check('anonymous',patch(),'')
    check('empty',{})
    check('bad',patch('bad'))
    check('missing mask',dict(instance=dict(name=shared)))
    check('empty mask',patch(mask=''))
    check('unsupported',patch(mask='state'))
    check('empty sources',patch(mask='dataSources'))
    check('allow missing',dict(patch('instances/missing'),allowMissing=True))
    check('foreign',patch('instances/foreign'))
    check('missing',patch('instances/none'))
    check('retired',patch('instances/retired'))
    check('hidden',patch('instances/local'))
    check('archived',patch('projects/archived/instances/owned-archive'))
    check('denied',patch(),USER)
    check('project',patch(local,title='Project'),USER)
    check('title',patch(title='Shared PG',dataSources=[dict(id='hidden',password='hidden-fixture')]))
    check('REST',patch(local,title='REST'),rest=True)
    check('labels',patch(mask='labels',labels={'team':'Admin_A'}))
    check('invalid key',patch(mask='labels',labels={'A':'value'}))
    check('invalid value',patch(mask='labels',labels={'team':'not valid'}))
    check('clear labels',patch(mask='labels'))
    for env in ['bad','environments/none','environments/prod','']:
        check('env '+env,patch(mask='environment',environment=env))
    check('sync',patch(mask='syncDatabases,externalLink',syncDatabases=dict(databases=['demo']),externalLink='https://example.invalid'))
    check('sync clear',patch(mask='syncDatabases,externalLink'))
    check('interval',patch(mask='syncInterval',syncInterval='60s'))
    check('activation',patch(mask='activation',activation=True))
    admin=dict(type='ADMIN',id='admin',username='sample',host='localhost',port='5432',useSsl=True,password='hidden-fixture')
    reader=dict(type='READ_ONLY',id='readonly')
    for label,sources in [
        ('bad type',[dict(id='a')]),('bad id',[dict(type='ADMIN')]),
        ('duplicate',[admin,admin]),('no admin',[reader]),('extra reader',[admin,reader,dict(reader,id='another')]),
        ('basic',[admin,reader]),('replace',[dict(admin,password='')]),
        ('neon combined', [dict(admin,useSsl=False)]),('pooler',[dict(admin,host='db-pooler.example.invalid')])]:
        mask='dataSources,vendor' if label in ('neon combined','pooler') else 'dataSources'
        check(label,patch(mask=mask,dataSources=sources,vendor='NEON'))
    check('neon local',patch(local,'vendor',vendor='NEON'))
    check('neon',patch(mask='vendor',vendor='NEON'))
    check('batch',dict(requests=[patch(title='First'),patch(title='Last')]))
    check('batch missing',dict(requests=[patch(title='Skip'),patch('instances/missing')]))
    check('batch deleted',dict(requests=[patch(title='Skip'),patch('instances/retired')]))
    check('batch mixed',dict(requests=[patch(title='Skip'),patch(local)]))
    check('batch parent',dict(parent='projects/alpha',requests=[patch(local,title='Local')]),USER)
    check('batch REST',dict(requests=[patch(title='API')]),rest=True)
    check('batch REST local',dict(parent='projects/alpha',requests=[patch(local,title='API')]),rest=True)
    check('partial',dict(requests=[patch(title='Applied'),patch(mask='state')]))
    check('batch empty',dict(requests=[]))
    for p in ['','bad','projects/-','projects/default','projects/default-ws-a','projects/none','projects/archived','projects/alpha']:
        check('parent '+p,dict(parent=p,requests=[]))
    check('bad batch',dict(requests=[patch('bad')]))
    check('missing item',dict(requests=[{}]))
    check('mixed project',dict(parent='projects/alpha',requests=[patch()]))
    check('no mask deleted',dict(instance=dict(name='instances/retired')))
    check('empty name',patch(''))
    check('inactive',patch(mask='activation'))
    check('missing batch',dict(requests=[dict(patch('instances/missing'),allowMissing=True)]))
    return records

def rollback(url,port):
    sql(url,"""CREATE FUNCTION reject_instance_write() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'fixture rollback'; END $$;
        CREATE TRIGGER reject_write AFTER UPDATE ON instance FOR EACH ROW EXECUTE FUNCTION reject_instance_write()""")
    try:
        before=state(url)
        req=dict(instance=dict(name='instances/shared',title='Rollback',
                              environment='environments/prod',labels={'rollback':'yes'}),
                 updateMask='title,environment,labels')
        reply=call(port,req,'','/bytebase.v1.InstanceService/UpdateInstance',{'Authorization':'Bearer '+jwt(OWNER)})
        assert reply['status']==500 and 'fixture rollback' in reply['body']['message'],reply
        assert state(url)==before
    finally:
        sql(url,"DROP TRIGGER reject_write ON instance; DROP FUNCTION reject_instance_write()")
    return 'title, environment and labels preserved'

def contention(url,port):
    from concurrent.futures import ThreadPoolExecutor
    from verify_sessions import pg_tool
    from verify_refresh import blocked
    # Simulate a transfer that commits after authorization but before UPDATE.
    query="WHERE resource_id='local'"
    with ThreadPoolExecutor(1) as pool, subprocess.Popen(
        [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
    ) as writer:
        try:
            writer.stdin.write("BEGIN; UPDATE instance SET project=NULL "+query+"; SELECT pg_backend_pid();\n")
            writer.stdin.flush()
            pid=int(writer.stdout.readline())
            req=dict(instance=dict(name='projects/alpha/instances/local',title='stale'),updateMask='title')
            update=pool.submit(call,port,req,'','/bytebase.v1.InstanceService/UpdateInstance',{'Authorization':'Bearer '+jwt(USER)})
            blocked(url,pid)
            writer.stdin.write("COMMIT;\n")
            writer.stdin.flush()
            answer=update.result(timeout=10)
            assert answer['status']==404,answer
            assert sql(url,"SELECT project IS NULL FROM instance "+query)=="t"
            assert sql(url,"SELECT metadata->>'title' FROM instance "+query)=="API"
        finally:
            writer.stdin.close()
            writer.wait(timeout=5)
            sql(url,"UPDATE instance SET project='alpha' "+query)
    return 'stale write rejected'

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
    with tempfile.TemporaryDirectory(prefix='bb-instance-update-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='instance-update') as (urls,port,rust):
            records=verify(urls,[port,rust])
            rollbacks=[rollback(url,p) for url,p in zip(urls,[port,rust])]
            race=contention(urls[1],rust)
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/instance-update.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(rollback=rollbacks,rust_contention=race,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/instance-update-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
