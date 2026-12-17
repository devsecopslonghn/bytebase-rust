#!/usr/bin/env python3
"""Exercise project IAM replacements on isolated Go and Rust metadata, including audit records."""
import argparse
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
from verify_project_create import snapshot
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor

ROBOT = 'robot@service.bytebase.com'


from concurrent.futures import ThreadPoolExecutor

METHOD='/bytebase.v1.ProjectService/SetIamPolicy'
OWNER='roles/projectOwner'


def policy(*members,role=OWNER,expression=None):
    binding=dict(role=role,members=list(members))
    if expression is not None:
        binding['condition']=dict(expression=expression)
    return dict(bindings=[binding])


def verify(urls,ports):
    records=[]
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    mutate("""INSERT INTO workspace(resource_id) VALUES ('ws-b');
        INSERT INTO project(resource_id,name,workspace,deleted) VALUES
        ('alpha','Title','ws-a',false),('archive','Archived','ws-a',true),
        ('outside','Other','ws-b',false),('race','Race','ws-a',false),('failure','Failure','ws-a',false);
        INSERT INTO role(workspace,resource_id,name,description,permissions) VALUES
        ('ws-a','local','Local','','{"permissions":["bb.projects.getIamPolicy"]}');
        CREATE FUNCTION fail_policy() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN IF NEW.resource='projects/failure' THEN RAISE EXCEPTION 'fixture failure'; END IF; RETURN NEW; END $$;
        CREATE TRIGGER fail_policy BEFORE INSERT ON policy FOR EACH ROW EXECUTE FUNCTION fail_policy()""")
    def compare(label,body,status=200,*,name='alpha',etag='',subject='a@example.com',rest=False,concurrent=False):
        resource='projects/'+name
        req=dict(resource=resource)
        if body is not None:
            req['policy']=body
        if etag:
            req['etag']=etag
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        def request(port):
            return call(port,req,'','/v1/'+resource+':setIamPolicy' if rest else METHOD,headers)
        mutate('DELETE FROM audit_log')
        before=snapshot(urls[0])
        results=[]
        for url,port in zip(urls,ports):
            if concurrent:
                with ThreadPoolExecutor(2) as pool:
                    replies=sorted(pool.map(request,[port,port]),key=lambda r:r['status'])
                assert [r['status'] for r in replies]==[200,409],replies
            else:
                replies=[request(port)]
            state=snapshot(url)
            if status!=200:
                assert before['policies']==state['policies'],label
            for reply in replies:
                if reply['status']==200:
                    saved=sql(url,f"""SELECT floor(extract(epoch FROM updated_at)*1000)::bigint
                        FROM policy WHERE workspace='ws-a' AND resource='{resource}' AND type='IAM'""")
                    assert reply['body']['etag']==saved
                    reply['body']['etag']='<committed-ms>'
            for entry in state['audit'] or []:
                if 'response' in entry:
                    assert entry['response']['etag']==saved
                    entry['response']['etag']='<committed-ms>'
                changes=entry.get('serviceData',{}).get('policyDelta',{}).get('bindingDeltas',[])
                changes.sort(key=lambda c:json.dumps(c,sort_keys=True))
            if concurrent:
                state['audit'].sort(key=lambda e:'status' in e)
            results.append((replies,state))
        (left,a),(right,b)=results
        assert left==right and left[0]['status']==status,(label,left,right)
        for k in a:
            assert a[k]==b[k],(label,k,a[k],b[k])
        records.append(dict(name=label,replies=left,audit=a['audit']))

    user='user:a@example.com'
    base=policy(user)
    compare('anonymous',base,401,subject='')
    compare('denied',base,403,subject=ROBOT)
    compare('outside',base,404,name='outside')
    compare('missing',base,404,name='missing')
    compare('archived',base,404,name='archive')
    compare('policy absent',None,400)
    compare('empty',{},400)
    compare('etag conflict',dict(base,etag='one'),400,etag='two')
    compare('missing etag',base,409,etag='stale')
    compare('unsupported principal',policy('unknown'),500)
    compare('no role',policy(user,role=''),400)
    compare('unknown role',policy(user,role='roles/bad'),400)
    compare('rollback',base,500,name='failure')
    compare('initial',policy(user,user,'allUsers','group:team@example.com','workloadIdentity:w@example.com','serviceAccount:'+ROBOT))
    compare('stale',base,409,etag='123')
    compare('replace',base,rest=True)
    compare('unchanged',base)
    compare('custom role',policy(user,role='roles/local'))
    mutate("""UPDATE setting SET value='{"maximumRoleExpiration":"3600s"}' WHERE workspace='ws-a' AND name='WORKSPACE_PROFILE'""")
    compare('retain after tightening',policy(user,role='roles/local'))
    compare('new grant needs expiration',policy(user,'group:team@example.com',role='roles/local'),400)
    compare('owner exempt',base)
    compare('expiration accepted',policy(user,role='roles/local',expression='request.time < timestamp("2020-01-01T00:00:00Z")'))
    compare('stale before role validation',policy(user,role='roles/missing'),409,etag='stale')
    mutate("""UPDATE setting SET value='{}' WHERE workspace='ws-a' AND name='WORKSPACE_PROFILE'""")
    compare('condition',policy(user,expression='resource.database == "instances/test/databases/one"'))
    compare('clear',policy())
    compare('prepare race',base,name='race')
    mutate("""UPDATE policy SET updated_at=to_timestamp(1700000000.123) WHERE resource='projects/race'""")
    compare('concurrent conditional',dict(policy('group:team@example.com'),etag='1700000000123'),name='race',concurrent=True)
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
    with tempfile.TemporaryDirectory(prefix='bb-policy-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='project-policy') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/project-policy.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(), text=True))
            for url in urls:
                sql(url,'DELETE FROM audit_log')
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=2*len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/project-policy-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
