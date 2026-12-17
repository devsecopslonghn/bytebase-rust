#!/usr/bin/env python3
"""Compare issue comment reads, events, scoped threads and pagination."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from urllib.parse import urlencode
from verify_org_read import seed


def verify(urls,ports):
    seed(urls)
    for url in urls:
        sql(url,"""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','hidden','Hidden');
        INSERT INTO issue(project,id,creator,name,status,type)
        SELECT project,id,'a@example.com','Sample','OPEN','DATABASE_CHANGE'
        FROM (VALUES ('alpha',1),('alpha',2),('outside',1),('hidden',1)) t(project,id);
        INSERT INTO issue_comment(project,issue_id,resource_id,creator,payload,thread_state,parent_id,created_at,updated_at)
        SELECT 'alpha',1,id,creator,payload::jsonb,state,parent,'2025-04-02T00:00:00.123456Z','2025-04-03T00:00:00Z'
        FROM (VALUES
        ('a','a@example.com','{"comment":"Hello 世界"}',NULL,NULL),
        ('b','b@example.com','{"comment":"review","statementAnchor":{"specId":"spec","sheetSha256":"sha","startPosition":{"line":1,"column":2}}}','OPEN',NULL),
        ('c',NULL,'{"comment":"bot","reviewMetadata":{"fingerprint":"fixture-private","title":"Check","priority":"P1","attempt":"3","targets":["db"],"codes":["code"]}}','RESOLVED',NULL),
        ('d',NULL,'{"reviewRunCompletion":{"attempt":"4","postedCount":3,"keptCount":1,"supersededCount":2}}',NULL,NULL),
        ('e','b@example.com','{"approval":{"status":"APPROVED"}}',NULL,NULL),
        ('f','b@example.com','{"issueUpdate":{"fromTitle":"","toTitle":"updated","fromStatus":"OPEN","toStatus":"DONE","fromLabels":["one"]}}',NULL,NULL),
        ('g','b@example.com','{"reviewSubmission":{}}',NULL,NULL),
        ('h','a@example.com','{"planUpdate":{"toSpecs":[{"id":"spec","changeDatabaseConfig":{"sheetSha256":"abc","targets":["db"]}}]}}',NULL,NULL),
        ('r1','a@example.com','{"comment":"reply"}',NULL,'b'),
        ('r2','a@example.com','{"comment":"other"}',NULL,'c')
        ) t(id,creator,payload,state,parent)""")
    records=[]
    issue='projects/alpha/issues/1'
    base=issue+'/issueComments/'

    def check(label,name=None,*,subject=OWNER,parent=issue,rest=False,**kwargs):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        path='/bytebase.v1.IssueService/'+('GetIssueComment' if name else 'ListIssueComments')
        req=dict(name=name) if name else dict(parent=parent,**kwargs)
        route='/v1/'+(name or parent+'/issueComments?'+urlencode(kwargs))
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            reply=rest_call(port,'GET',route,None,headers) if rest else call(port,req,'',path,headers)
            assert "fixture-private" not in json.dumps(reply)
            assert sql(url,'SELECT count(*) FROM audit_log')=='0'
            answers.append(reply)
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,reply=answers[0]))
        return answers[0]

    for key in ['a','b','c','d','e','f','g','h','r1']:
        assert check('get '+key,base+key)['status']==200
    assert len(check('top')['body']['issueComments'])==8
    check('REST reply',base+'r1',rest=True)
    check('REST list',rest=True,pageSize=2)
    token=check('first',pageSize=3)['body']['nextPageToken']
    check('next',pageSize=3,pageToken=token)
    check('bad token',pageToken='!')
    check('negative',pageSize=-1)
    check('empty issue',parent='projects/alpha/issues/2')
    check('wrong issue','projects/alpha/issues/2/issueComments/a')
    check('missing comment',base+'missing')
    check('missing issue',parent='projects/alpha/issues/99')
    check('missing issue get','projects/alpha/issues/99/issueComments/a')
    check('invalid id',parent='projects/alpha/issues/x')
    check('invalid name','projects/alpha/issues/x/issueComments/a')
    check('anonymous',subject=None)
    check('member',subject=USER)
    assert check('denied',parent='projects/hidden/issues/1',subject=USER)['status']==403
    check('foreign',parent='projects/outside/issues/1')
    for f in ['root == null',f'root == "{base}b"',f'root in ["{base}b","{base}c"]','root in []','root == 1','root == other','root != null','root in null','bad == null','true','root == "projects/alpha/issues/2/issueComments/b"']:
        check(f,filter=f)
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
    with tempfile.TemporaryDirectory(prefix='bb-issue-comments-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='issue-comments') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/issue-comments.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/issue-comments-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
