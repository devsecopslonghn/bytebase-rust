#!/usr/bin/env python3
"""Compare database changes, authorization, stored metadata and audits on disposable metadata databases."""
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

def check_denial(reply):
    import base64
    method='/bytebase.v1.DatabaseService/UpdateDatabase'
    perm='bb.databases.update'
    body=reply['body']
    detail,=body['details']
    resources=detail['debug']['resources']
    assert sorted(resources)==['projects/alpha','projects/beta']
    assert body['message']==f'permission denied for method "{method}", user does not have permission "{perm}", extra [{" ".join(resources)}]'
    wire=b''.join(bytes([tag,len(s)])+s.encode() for tag,s in zip([10,18,26,26],[method,perm,*resources]))
    assert detail['value']==base64.b64encode(wire).decode().rstrip('=')
    assert detail['type']=='bytebase.v1.PermissionDeniedDetail'
    assert detail['debug']==dict(method=method,requiredPermissions=[perm],resources=resources)
    assert body['code']=='permission_denied' and reply['status']==403 and not reply['cookies']

def state(url):
    return json.loads(sql(url,"SELECT json_agg(json_build_array(instance,name,project,environment,metadata) ORDER BY instance,name) FROM db"))

def verify(urls,ports):
    seed(urls)
    for url in urls:
        sql(url,"""INSERT INTO project(workspace,resource_id,name) VALUES('ws-a','beta','Beta');
        UPDATE db SET metadata='{"release":"r1","labels":{"prior":"old"}}' WHERE instance='shared' AND name='demo'""")
    records=[]
    shared='instances/shared/databases/demo'
    local='projects/alpha/instances/local/databases/demo'
    def patch(name=shared,mask='labels',**fields):
        return dict(database=dict(name=name,**fields),updateMask=mask)
    def check(label,req,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        batch='requests' in req
        method='BatchUpdateDatabases' if batch else 'UpdateDatabase'
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                if batch:
                    reply=rest_call(port,'POST','/v1/'+req['parent']+'/databases:batchUpdate',dict(requests=req['requests']),headers)
                else:
                    reply=rest_call(port,'PATCH','/v1/'+req['database']['name']+'?updateMask='+req['updateMask'],req['database'],headers)
            else:
                reply=call(port,req,'','/bytebase.v1.DatabaseService/'+method,headers)
            after=state(url)
            audit=sorted(snapshot(url)['audit'] or [],key=lambda row: row['parent'])
            answers.append((reply,audit,before!=after,after))
        a,audit,changed,_=answers[0]
        if label=='move denied':
            # Go iterates a project set. Validate each order, including its encoded detail.
            check_denial(a)
            check_denial(answers[1][0])
            a=answers[1][0]
        else:assert answers[0][0]==answers[1][0],(label,answers[0][0],answers[1][0])
        assert answers[0][1]==answers[1][1],(label,audit,answers[1][1])
        assert answers[0][2:]==answers[1][2:],(label,answers[0][3],answers[1][3])
        if label=='partial':assert a['status']==400 and changed
        elif a['status']!=200:assert not changed,label
        records.append(dict(name=label,reply=a,audit=audit,changed=changed))
    check('anonymous',patch(),'')
    check('empty',{})
    check('malformed',patch('invalid'))
    check('missing mask',dict(database=dict(name=shared)))
    check('unknown mask',patch(mask='state'))
    check('outside',patch('instances/foreign/databases/other'))
    check('missing',patch(shared+'x'))
    check('gone',patch(shared.replace('demo','gone')))
    check('retired',patch(shared.replace('shared','retired')))
    check('member',patch(labels=dict(env='blue')),USER)
    check("redaction",patch(instanceResource=dict(dataSources=[dict(id="test",password="hidden-fixture",sshPrivateKey="hidden-fixture",username="ok")]),labels={"x":"y"}))
    check('labels',patch(labels=dict(env='green')))
    check('clear',patch())
    check('local REST',patch(local,labels=dict(env='red')),rest=True)
    for env in ['bad','environments/missing','environments/prod','']:
        check('environment '+env,patch(mask='environment',environment=env))
    for project in ['bad','projects/missing','projects/archived','projects/beta']:
        check('move local '+project,patch(local,'project',project=project))
    check('move denied',patch(mask='project',project='projects/beta'),USER)
    check('move',patch(mask='project,labels,environment',project='projects/beta',labels={'a':'b'},environment='environments/prod'))
    check('member denied',patch(),USER)
    check('back',patch(mask='project',project='projects/alpha'))
    parent='instances/shared'
    for p in ['-',parent,'projects/alpha','projects/alpha/instances/local']:
        check('batch '+p,dict(parent=p,requests=[patch(labels={'b':p})]))
    check('batch empty',dict(parent=parent,requests=[]))
    check('batch mismatch',dict(parent=parent,requests=[patch(),patch(local)]))
    check('partial',dict(parent=parent,requests=[patch(labels={'b':'partial'}),patch(mask='state')]))
    check('batch REST',dict(parent=parent,requests=[patch(),patch(labels={'b':'done'})]),rest=True)
    return records

def rollback(url,port):
    sql(url,"""CREATE FUNCTION reject_database_write() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'fixture rollback'; END $$;
        CREATE TRIGGER reject_write AFTER UPDATE ON db FOR EACH ROW EXECUTE FUNCTION reject_database_write()""")
    try:
        before=state(url)
        req=dict(database=dict(name='instances/shared/databases/demo',project='projects/beta',
                              environment='environments/prod',labels={'rollback':'yes'}),
                 updateMask='project,environment,labels')
        reply=call(port,req,'','/bytebase.v1.DatabaseService/UpdateDatabase',{'Authorization':'Bearer '+jwt(OWNER)})
        assert reply['status']==500 and 'fixture rollback' in reply['body']['message'],reply
        assert state(url)==before
    finally:
        sql(url,"DROP TRIGGER reject_write ON db; DROP FUNCTION reject_database_write()")
    return 'project, environment and labels preserved'

def contention(url,port):
    from concurrent.futures import ThreadPoolExecutor
    from verify_sessions import pg_tool
    from verify_refresh import blocked
    # Simulate a transfer that commits after authorization but before UPDATE.
    query="WHERE instance='shared' AND name='demo'"
    with ThreadPoolExecutor(1) as pool, subprocess.Popen(
        [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
    ) as writer:
        try:
            writer.stdin.write("BEGIN; UPDATE db SET project='beta' "+query+"; SELECT pg_backend_pid();\n")
            writer.stdin.flush()
            pid=int(writer.stdout.readline())
            req=dict(database=dict(name='instances/shared/databases/demo',labels={'stale':'writer'}),updateMask='labels')
            update=pool.submit(call,port,req,'','/bytebase.v1.DatabaseService/UpdateDatabase',{'Authorization':'Bearer '+jwt(USER)})
            blocked(url,pid)
            writer.stdin.write("COMMIT;\n")
            writer.stdin.flush()
            answer=update.result(timeout=10)
            assert answer['status']==404,answer
            assert sql(url,"SELECT project FROM db "+query)=="beta"
            assert sql(url,"SELECT metadata->'labels'->>'b' FROM db "+query)=="done"
        finally:
            writer.stdin.close()
            writer.wait(timeout=5)
            sql(url,"UPDATE db SET project='alpha' "+query)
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
    with tempfile.TemporaryDirectory(prefix='bb-database-write-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='database-write') as (urls,port,rust):
            records=verify(urls,[port,rust])
            rolled_back=[rollback(url,server) for url,server in zip(urls,[port,rust])]
            race=contention(urls[1],rust)
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/database-write.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(rollback=rolled_back,rust_contention=race,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/database-write-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
