#!/usr/bin/env python3
"""Exercise project archive and purge on isolated Go and Rust metadata, including audit records."""
import argparse
import base64
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
from verify_project_create import snapshot
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor

ROBOT = 'robot@service.bytebase.com'


def normalize_denial(body, names):
    # acl.go iterates projectIDMap. Verify both representations in their
    # original order before comparing the resource set in canonical order.
    detail, = body['details']
    resources = detail['debug']['resources']
    assert sorted(resources) == sorted(names)
    def encoded(values):
        # The two short strings in this fixture use one-byte lengths.
        return b''.join(bytes((26, len(v))) + v.encode('ascii') for v in values)
    wire = base64.b64decode(detail['value'] + '==')
    assert wire.endswith(encoded(resources))
    suffix = 'extra [' + ' '.join(resources) + ']'
    assert body['message'].endswith(suffix)
    prefix = wire[:-len(encoded(resources))]
    resources.sort()
    body['message'] = body['message'][:-len(suffix)] + 'extra [' + ' '.join(resources) + ']'
    detail['value'] = base64.b64encode(prefix + encoded(resources)).decode().rstrip('=')


def state(url):
    data = snapshot(url)
    data.update(json.loads(sql(url, """SELECT json_build_object(
      'instances',(SELECT json_agg(resource_id ORDER BY resource_id) FROM instance),
      'databases',(SELECT json_agg(json_build_array(instance,project) ORDER BY instance) FROM db),
      'schemas',(SELECT count(*) FROM db_schema),
      'queries',(SELECT json_agg(json_build_array(resource_id,project) ORDER BY resource_id) FROM saved_query),
      'stars',(SELECT count(*) FROM saved_query_star),
      'roles',(SELECT count(*) FROM service_account WHERE project IS NOT NULL),
      'identities',(SELECT count(*) FROM workload_identity WHERE project IS NOT NULL),
      'refs',(SELECT json_agg(project ORDER BY project) FROM sheet_blob_ref),
      'blobs',(SELECT count(*) FROM sheet_blob),
      'groups',(SELECT count(*) FROM db_group),
      'history',(SELECT count(*) FROM query_history),
      'webhooks',(SELECT count(*) FROM project_webhook))""")))
    return data


def verify(urls, ports):
    def mutate(statement):
        for url in urls:
            sql(url, statement)
    mutate("""INSERT INTO workspace(resource_id) VALUES ('ws-b');
      INSERT INTO project(resource_id,workspace,name)
      SELECT id,'ws-a',id FROM unnest(ARRAY['alpha','beta','failure','default','default-ws-a','json','binary','gamma']) id;
      INSERT INTO project(resource_id,workspace,name) VALUES ('outside','ws-b','outside');
      INSERT INTO role(workspace,resource_id,name,description,permissions) VALUES
          ('ws-a','delete-role','Delete','','{"permissions":["bb.projects.delete"]}');
      INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
      ('ws-a','PROJECT','projects/alpha','IAM','{"bindings":[{"role":"roles/delete-role","members":["serviceAccounts/robot@service.bytebase.com"]}]}');
      INSERT INTO instance(resource_id,workspace,project) VALUES ('shared','ws-a',NULL),('owned','ws-a','alpha');
      INSERT INTO db(instance,name,project) VALUES ('shared','demo','alpha'),('owned','demo','alpha');
      INSERT INTO db_schema(instance,db_name) VALUES ('shared','demo'),('owned','demo');
      INSERT INTO service_account(name,email,workspace,project,service_key_hash)
          VALUES ('Local','local@service.bytebase.com','ws-a','alpha','fixture');
      INSERT INTO workload_identity(name,email,workspace,project) VALUES ('Work','work@workload.bytebase.com','ws-a','alpha');
      INSERT INTO saved_query(resource_id,creator,project,name,statement) VALUES
          ('user','a@example.com','alpha','user','select 1'),
          ('local','local@service.bytebase.com','beta','local','select 2');
      INSERT INTO saved_query_star(saved_query,principal) VALUES
          ('user','work@workload.bytebase.com'),('local','a@example.com'),('user','a@example.com');
      INSERT INTO sheet_blob VALUES ('hash','select 1');
      INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha','hash'),('default','hash');
      INSERT INTO project_webhook(project) VALUES ('alpha');
      INSERT INTO db_group(project,resource_id) VALUES ('alpha','group');
      INSERT INTO query_history(creator,project,database,statement,type) VALUES ('a@example.com','alpha','demo','select 1','QUERY');
      CREATE FUNCTION skip_delete() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN IF OLD.resource_id='failure' THEN RETURN NULL; END IF; RETURN OLD; END $$;
      CREATE TRIGGER skip_delete BEFORE DELETE ON project FOR EACH ROW EXECUTE FUNCTION skip_delete()""")
    records = []

    def compare(label, ids, status=200, *, purge=False, rest=False, subject='a@example.com'):
        batch = isinstance(ids, list)
        req = dict(names=['projects/'+i for i in ids]) if batch else dict(name='projects/'+ids)
        if purge:
            req['purge'] = True
        method = 'BatchDeleteProjects' if batch else 'DeleteProject'
        headers = {'Authorization':'Bearer '+jwt(subject)} if subject else {}
        mutate('DELETE FROM audit_log')
        before = state(urls[0])
        results = []
        for port in ports:
            if not rest:
                response = call(port, req, '', '/bytebase.v1.ProjectService/'+method, headers)
            else:
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
                try:
                    path = '/v1/projects:batchDelete' if batch else '/v1/'+req['name']+('?purge=true' if purge else '')
                    conn.request('POST' if batch else 'DELETE', path, body=json.dumps(req) if batch else None,
                                 headers={**headers,'Content-Type':'application/json'})
                    res = conn.getresponse()
                    response = dict(status=res.status, body=json.loads(res.read()), cookies=res.headers.get_all('Set-Cookie', []))
                finally:
                    conn.close()
            if batch and status == 403:
                normalize_denial(response['body'], req['names'])
            results.append(response)
        assert results[0] == results[1] and results[0]['status']==status, (label,results)
        left, right = map(state, urls)
        for key in left:
            assert left[key]==right[key], (label,key,left[key],right[key])
            if key!='audit' and (status!=200 or (not purge and key!='projects')):
                assert left[key]==before[key], (label,key)
        records.append(dict(name=label,status=status,response=results[0]['body'],audit=left['audit']))
        return left

    compare('anonymous','alpha',401,subject='')
    compare('denied','beta',403,subject=ROBOT)
    compare('mixed permissions',['alpha','beta'],403,subject=ROBOT)
    compare('empty',[],400)
    compare('missing',['alpha','missing'],404)
    compare('outside','outside',404)
    compare('legacy default','default',400)
    compare('default in batch',['alpha','default-ws-a'],400)
    compare('default purge precedence',['alpha','default'],400,purge=True)
    compare('active','alpha',400,purge=True)
    compare('project grant','alpha',subject=ROBOT)
    compare('archive','alpha')
    compare('archive repeated','alpha')
    compare('mixed archived',['alpha','beta'],400,purge=True)
    compare('batch duplicates',['alpha','beta','beta','failure'],rest=True)
    compare('late guard rollback',['alpha','failure'],500,purge=True)
    after=compare('batch purge',['beta','alpha','alpha'],purge=True,rest=True)
    assert after['databases']==[['shared','default-ws-a']] and after['schemas']==1
    assert after['queries']==[['user','default-ws-a']] and after['stars']==1
    assert after['refs']==['default'] and after['blobs']==1
    assert not any(after[k] for k in ['groups','history','webhooks','roles','identities','policies'])
    compare('purged','alpha',404,purge=True)
    compare('rest archive','gamma',rest=True)
    compare('rest purge','gamma',rest=True,purge=True)
    # Rust currently has no external sample manager. Test its guard separately.
    for payload in [{'instances':[{'projectId':'failure'}]}, {'projectId':'failure'}]:
        sql(urls[1], f"""DELETE FROM audit_log;
            INSERT INTO sample_instance_setup(workspace,replica_id,payload)
            VALUES ('ws-a','fixture','{json.dumps(payload)}')""")
        before = state(urls[1])
        result = call(ports[1], dict(name='projects/failure',purge=True), '',
                      '/bytebase.v1.ProjectService/DeleteProject', {'Authorization':'Bearer '+jwt()})
        assert result['status']==500 and 'managed sample cleanup unavailable' in result['body']['message'], result
        sql(urls[1], "DELETE FROM audit_log; DELETE FROM sample_instance_setup WHERE workspace='ws-a'")
        assert before == state(urls[1])
    mutate('DELETE FROM audit_log')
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
    with tempfile.TemporaryDirectory(prefix='bb-delete-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='project-delete') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/project-delete.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(), text=True))
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(rust_sample_guards=2,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/project-delete-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
