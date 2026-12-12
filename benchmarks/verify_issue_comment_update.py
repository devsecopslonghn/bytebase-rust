#!/usr/bin/env python3
"""Compare mask handling, storage and audit of issue comment edits."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_org_read import seed
from verify_project_create import snapshot


def verify(urls,ports):
    seed(urls)
    for url in urls:
        sql(url,"""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','hidden','Hidden');
        INSERT INTO issue(project,id,creator,name,status,type) VALUES
        ('alpha',1,'a@example.com','Issue','OPEN','DATABASE_CHANGE'),
        ('alpha',2,'a@example.com','Other','OPEN','DATABASE_CHANGE');""")
    records=[]
    issue='projects/alpha/issues/1'
    base=issue+'/issueComments/'

    def check(label,id='plain',*,subject=OWNER,parent=issue,rest=False,mask='comment',allow=False,comment='edited',**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        body=dict(name=base+id,comment=comment,**fields) if id else None
        req=dict(parent=parent,allowMissing=allow)
        if mask:req['updateMask']=mask
        if body:req['issueComment']=body
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,"""DELETE FROM audit_log; DELETE FROM issue_comment;
            INSERT INTO issue_comment(project,issue_id,resource_id,creator,payload,thread_state,parent_id,created_at,updated_at)
            SELECT 'alpha',1,id,creator,payload::jsonb,state,parent,'2025-01-02T00:00:00Z','2025-01-02T00:00:00Z'
            FROM (VALUES
            ('root','a@example.com','{"comment":"initial"}','OPEN',NULL),
            ('plain','a@example.com','{"comment":"initial"}',NULL,NULL),
            ('reply','a@example.com','{"comment":"initial"}',NULL,'root'),
            ('bot',NULL,'{"comment":"automatic","reviewMetadata":{"title":"check"}}','OPEN',NULL),
            ('event','a@example.com','{"reviewSubmission":{}}',NULL,NULL),
            ('hybrid','a@example.com','{"comment":"initial","reviewSubmission":{}}',NULL,NULL),
            ('empty','a@example.com','{}',NULL,NULL)
            ) t(id,creator,payload,state,parent)""")
            def rows():
                return json.loads(sql(url,"""SELECT json_agg(json_build_array(project,issue_id,creator,payload,thread_state,parent_id,resource_id,created_at=updated_at) ORDER BY resource_id)
                    FROM issue_comment"""))
            before=rows()
            path='/v1/'+parent+':comment'+('?updateMask='+mask if mask else '')
            reply=rest_call(port,'PATCH',path,body,headers) if rest else call(port,req,'','/bytebase.v1.IssueService/UpdateIssueComment',headers)
            audit=snapshot(url)['audit']
            after=rows()
            changed=[row for row in after if row not in before]
            if reply['status']==200:
                result=reply['body']
                for e in audit or []:
                    assert e['response']==result
                if allow and id=='missing':
                    assert result['name']==base+changed[0][6]
                    changed[0][6]='<id>'
                for r in [result]+[e['response'] for e in audit or []]:
                    if allow and id=='missing':
                        r.update(name=base+'<id>',createTime='<time>')
                    if r['updateTime']!='2025-01-02T00:00:00Z':
                        r['updateTime']='<time>'
            else:
                assert after==before
            answers.append(dict(reply=reply,audit=audit,changes=changed))
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,**answers[0]))
        return answers[0]['reply']['status']

    assert check('plain')==200
    check('REST',rest=True)
    check('REST inferred',rest=True,mask=None)
    check('REST state','root',rest=True,mask='thread_state',threadState='RESOLVED')
    for key in ['root','reply','bot','event','hybrid','empty','missing']:
        check('edit '+key,key)
    check('missing body',None)
    check('missing mask',mask=None)
    check('empty text',comment='')
    check('long text',comment='x'*65537)
    check('unknown path',mask='creator')
    check('invalid combined','root',mask='comment,creator')
    check('bad state','root',mask='threadState')
    check('plain state',mask='threadState',threadState='OPEN')
    assert check('resolve','root',mask='threadState',threadState='RESOLVED')==200
    check('review state','bot',mask='threadState',threadState='RESOLVED')
    check('review both','bot',mask='comment,threadState',threadState='RESOLVED')
    check('both','root',mask='comment,threadState',threadState='RESOLVED')
    check('wrong parent',parent='projects/alpha/issues/2')
    check('invalid id',parent='projects/alpha/issues/x')
    check('create','missing',allow=True,mask='creator',threadState='OPEN')
    check('create member','missing',allow=True,subject=USER)
    check('edit member',subject=USER)
    check('anonymous',subject=None)
    check('denied',subject=USER,parent='projects/hidden/issues/1')
    # Plan resolution needs a rollout check. Do not mutate either field
    # until the Rust worker can consume that request.
    url=urls[1]
    sql(url,"""INSERT INTO plan(project,id,creator,name,description) VALUES
        ('alpha',1,'a@example.com','sample','');
        UPDATE issue SET plan_id=1 WHERE project='alpha' AND id=1""")
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    req=dict(parent=issue,issueComment=dict(name=base+'root',comment='edit',threadState='RESOLVED'),updateMask='comment,threadState')
    reply=call(ports[1],req,'','/bytebase.v1.IssueService/UpdateIssueComment',headers)
    assert reply['body']['code']=='unimplemented',reply
    assert sql(url,"SELECT thread_state||':'||(payload->>'comment') FROM issue_comment WHERE resource_id='root'")=='OPEN:initial'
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
    with tempfile.TemporaryDirectory(prefix='bb-issue-comment-update-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='issue-comment-update') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/issue-comment-update.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(rust_plan_resolution='unchanged',web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/issue-comment-update-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
