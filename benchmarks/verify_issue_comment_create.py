#!/usr/bin/env python3
"""Compare creation, storage, validation and audit of issue comments."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
import hashlib
from verify_org_read import seed
from verify_project_create import snapshot


def verify(urls,ports):
    seed(urls)
    statement='a😀c\r\nline2\rthird\n'
    sha=hashlib.sha256(statement.encode()).hexdigest()
    anchor=dict(spec='spec',sheetSha256=sha,startPosition=dict(line=1),endPosition=dict(line=2))
    stored=dict(anchor,specId='spec')
    del stored['spec']
    for url in urls:
        sql(url,f"""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','hidden','Hidden');
        INSERT INTO sheet_blob VALUES (decode('{sha}','hex'),convert_from(decode('{statement.encode().hex()}','hex'),'UTF8'));
        INSERT INTO sheet_blob_ref VALUES ('alpha',decode('{sha}','hex'));
        INSERT INTO plan(project,id,creator,name,description,config) VALUES
        ('alpha',1,'a@example.com','test','','{{"specs":[{{"id":"spec","changeDatabaseConfig":{{"sheetSha256":"{sha}"}}}},{{"id":"create","createDatabaseConfig":{{}}}}]}}');
        INSERT INTO issue(project,id,creator,name,status,type,plan_id) VALUES
        ('alpha',1,'a@example.com','Issue','OPEN','DATABASE_CHANGE',1),
        ('alpha',2,'a@example.com','Other','OPEN','DATABASE_CHANGE',NULL);
        INSERT INTO issue_comment(project,issue_id,resource_id,creator,payload,thread_state,parent_id) VALUES
        ('alpha',1,'root','a@example.com','{json.dumps(dict(comment="initial",statementAnchor=stored))}','RESOLVED',NULL),
        ('alpha',1,'plain','a@example.com','{{"comment":"initial"}}',NULL,NULL),
        ('alpha',1,'reply','a@example.com','{{"comment":"initial"}}',NULL,'root'),
        ('alpha',2,'other','a@example.com','{{"comment":"initial"}}','OPEN',NULL)""")
    records=[]
    issue='projects/alpha/issues/1'
    base=issue+'/issueComments/'

    def check(label,*,subject=OWNER,parent=issue,rest=False,comment='Hello 世界',**fields):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        body=dict(comment=comment,**fields)
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,"DELETE FROM audit_log; DELETE FROM issue_comment WHERE resource_id NOT IN ('root','plain','reply','other')")
            reply=rest_call(port,'POST','/v1/'+parent+':comment',body,headers) if rest else call(port,dict(parent=parent,issueComment=body),'','/bytebase.v1.IssueService/CreateIssueComment',headers)
            audit=snapshot(url)['audit']
            rows=json.loads(sql(url,"""SELECT coalesce(json_agg(json_build_array(project,issue_id,creator,payload,thread_state,parent_id,resource_id,created_at=updated_at)),'[]')
                FROM issue_comment WHERE resource_id NOT IN ('root','plain','reply','other')"""))
            assert sql(url,"SELECT thread_state FROM issue_comment WHERE resource_id='root'")=='RESOLVED'
            if reply['status']==200:
                assert len(rows)==1
                result=reply['body']
                assert result['name']==parent+'/issueComments/'+rows[0][6]
                assert result['createTime']==result['updateTime']
                for entry in audit or []:
                    if 'response' in entry:
                        assert entry['response']==result,(label,entry,result)
                rows[0][6]='<id>'
                for r in [result]+[e['response'] for e in audit or [] if 'response' in e]:
                    r.update(name=parent+'/issueComments/<id>',createTime='<time>',updateTime='<time>')
            else:
                assert not rows
            answers.append(dict(reply=reply,audit=audit,rows=rows))
        assert answers[0]==answers[1],(label,answers)
        records.append(dict(name=label,**answers[0]))
        return answers[0]['reply']['status']

    assert check('plain')==200
    assert check('too long',comment='x'*65537)==400
    assert check('REST',rest=True,threadState='OPEN')==200
    check('project member',subject=USER)
    check('empty',comment='')
    check('event',approval=dict(status='APPROVED'))
    check('resolved',threadState='RESOLVED')
    check('unspecified state',threadState='THREAD_STATE_UNSPECIFIED')
    check('reply state',root=base+'root',threadState='OPEN')
    assert check('reply resolved',root=base+'root')==200
    for id in ['plain','reply','other','missing']:
        check('reply '+id,root=base+id)
    check('wrong issue',root='projects/alpha/issues/2/issueComments/other')
    check('missing issue',parent='projects/alpha/issues/99')
    check('missing plan',parent='projects/alpha/issues/2',statementAnchor=anchor)
    check('hidden',subject=USER,parent='projects/hidden/issues/1')
    check('anonymous',subject=None)
    check('bad id',parent='projects/alpha/issues/abc')
    assert check('anchor',statementAnchor=anchor)==200
    check('reply inside',root=base+'root',statementAnchor=anchor)
    check('reply outside',root=base+'root',statementAnchor=dict(anchor,endPosition=dict(line=3)))
    check('reply no root',root=base+'missing',statementAnchor=anchor)
    check('missing spec',statementAnchor=dict(anchor,spec='absent'))
    check('not SQL',statementAnchor=dict(anchor,spec='create'))
    check('missing sheet',statementAnchor=dict(anchor,sheetSha256='0'*64))
    for label,start,end in [('unicode',(1,2),(1,4)),('column',(1,1),(1,5)),('trailing line',(4,0),(4,0)),('line',(1,0),(5,0)),('reverse',(3,0),(1,0)),('zero width',(1,1),(1,1)),('mixed',(1,0),(2,1)),('invalid',(0,0),(1,0))]:
        check(label,statementAnchor=dict(anchor,startPosition=dict(line=start[0],column=start[1]),endPosition=dict(line=end[0],column=end[1])))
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
    with tempfile.TemporaryDirectory(prefix='bb-issue-comment-create-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='issue-comment-create') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/issue-comment-create.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/issue-comment-create-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
