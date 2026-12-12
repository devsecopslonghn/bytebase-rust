#!/usr/bin/env python3
"""Compare object grant replacement, audit severity and optimistic concurrency."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_saved_read import USER, OWNER, seed

METHOD='/bytebase.v1.SavedQueryService/SetSavedQueryPolicy'
EMPTY=hashlib.sha256(b'[]').hexdigest()
PARENT='projects/alpha/savedQueries/'


def verify(urls,ports):
    seed(urls)
    records=[]
    viewer=dict(level='VIEWER',members=['user:a@example.com'])
    editor=dict(level='EDITOR',members=['group:team@example.com'])
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    def check(label,status=200,bindings=None,etag=EMPTY,key='own',subject=USER,rest=False,missing=False):
        req=dict(resource=PARENT+key)
        if not missing:
            req['policy']=dict(etag=etag,bindings=[viewer] if bindings is None else bindings)
        mutate('DELETE FROM audit_log')
        results=[]
        for url,port in zip(urls,ports):
            saved="SELECT json_agg(json_build_array(resource_id,bindings,updated_at) ORDER BY resource_id) FROM saved_query"
            before=sql(url,saved)
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            if rest:
                reply=rest_call(port,'POST','/v1/'+req['resource']+':setPolicy',req,headers)
            else:
                reply=call(port,req,'',METHOD,headers)
            after=sql(url,saved)
            if status!=200:
                assert before==after,label
            results.append((reply,snapshot(url)['audit'],after))
        (a,left,first),(b,right,second)=results
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert first==second,label
        records.append(dict(name=label,status=status,body=a['body'],audit=left))
        return a['body'].get('etag')
    check('anonymous',401,subject='')
    check('missing object',404,key='absent')
    check('not creator',404,key='hidden')
    check('editor cannot grant',404,key='direct')
    check('workspace admin cannot grant',404,subject=OWNER)
    check('policy missing',400,missing=True)
    check('zero level',400,[dict(members=['user:x'])])
    check('empty members',400,[dict(level='VIEWER')])
    check('duplicate level',400,[viewer,viewer])
    check('duplicate member',400,[viewer,dict(viewer,level='EDITOR')])
    for value in ['user:','allUsers','serviceAccount:test','users/a@example.com','group:']:
        check('invalid '+value,400,[dict(viewer,members=[value])])
    check('missing etag',409,etag='')
    current=check('multiple grants',bindings=[viewer,editor])
    check('stale etag',409)
    assert current==check('idempotent',bindings=[viewer,editor],etag=current,rest=True)
    assert check('clear',bindings=[],etag=current,rest=True)==EMPTY
    mutate("""CREATE FUNCTION fail_policy() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture'; END$$;
        CREATE TRIGGER fail_policy BEFORE UPDATE ON saved_query FOR EACH ROW EXECUTE FUNCTION fail_policy()""")
    check('rollback',500)
    mutate('DROP TRIGGER fail_policy ON saved_query')
    for url,port in zip(urls,ports):
        def compete(binding):
            req=dict(resource=PARENT+'own',policy=dict(etag=EMPTY,bindings=[binding]))
            return call(port,req,'',METHOD,{'Authorization':'Bearer '+jwt(USER)})
        with ThreadPoolExecutor(max_workers=2) as pool:
            replies=sorted(pool.map(compete,[viewer,editor]),key=lambda r:r['status'])
        assert [x['status'] for x in replies]==[200,409],replies
        stored=json.loads(sql(url,"SELECT bindings FROM saved_query WHERE resource_id='own'"))
        assert len(stored)==1 and stored[0]['level']==replies[0]['body']['bindings'][0]['level']
    records.append(dict(name='same etag contenders',statuses=[200,409]))
    mutate("DELETE FROM audit_log; UPDATE saved_query SET bindings='[]' WHERE resource_id='own'")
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
    with tempfile.TemporaryDirectory(prefix='bb-saved-policy-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='saved-policy') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/saved-policy.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(USER), text=True))
            for url in urls:
                sql(url,"DELETE FROM audit_log")
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=len(web)*3,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/saved-policy-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
