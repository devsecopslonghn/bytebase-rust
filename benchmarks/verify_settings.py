#!/usr/bin/env python3
"""Compare setting permissions, projections and omission of private fields."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER


def seed(urls):
    from verify_org_read import seed as base
    base(urls)
    for url in urls:
        sql(url,"""UPDATE setting SET value='{"externalUrl":"https://example.com","directorySyncTokenHash":"fixture-hidden","require2fa":true,"refreshTokenDuration":"100s","passwordRestriction":{"minLength":10}}' WHERE name='WORKSPACE_PROFILE';
        INSERT INTO setting(workspace,name,value) VALUES
        ('old','AI','{"model":"fixture-hidden"}'),
        ('ws-a','APP_IM','{"settings":[{"type":"SLACK","slack":{"token":"fixture-hidden"}},{"type":"LARK","lark":{"appId":"hidden","appSecret":"fixture-hidden"}}]}'),
        ('ws-a','AI','{"enabled":true,"model":"test","provider":"OPEN_AI","apiKey":"fixture-hidden"}'),
        ('ws-a','EMAIL','{"type":"SMTP","smtp":{"username":"mailer","host":"test.invalid","port":25,"password":"fixture-hidden"}}'),
        ('ws-a','WORKSPACE_APPROVAL','{"rules":[{"source":"EXPORT_DATA"},{"source":"CHANGE_DATABASE","template":{"flow":{"roles":["roles/projectOwner"]}}}]}'),
        ('ws-a','MCP','{"capability":"READ_ONLY"}'),
        ('ws-a','SEMANTIC_TYPES','{"types":[{"id":"example","title":"test","algorithm":{"md5Mask":{"salt":"local-salt"}}}]}'),
        ('ws-a','DATA_CLASSIFICATION','{"configs":[{"id":"demo","title":"example"}]}')""")

def state(url):
    return sql(url,"SELECT json_agg(s ORDER BY workspace,name) FROM setting s")

def verify(urls,ports):
    seed(urls)
    records=[]
    def check(label,status=200,*,key=None,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        method='GetSetting' if key else 'ListSettings'
        name='settings'+('/'+key if key else '')
        req=dict(name=name) if key else {}
        answers=[]
        for url,port in zip(urls,ports):
            before=state(url)
            if rest:
                reply=rest_call(port,'GET','/v1/'+name,None,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.SettingService/'+method,headers)
            assert before==state(url),label
            assert 'fixture-hidden' not in json.dumps(reply),label
            if method=='ListSettings' and reply['status']==200:
                reply['body']['settings'].sort(key=lambda x:x['name'])
            answers.append(reply)
        a,b=answers
        assert a==b and a['status']==status,(label,a,b)
        records.append(dict(name=label,status=status,body=a['body']))
        return a['body']
    check('anonymous',401,subject='')
    check('anonymous get',401,key='ENVIRONMENT',subject='')
    check('list')
    check('list rest',rest=True)
    check('member list',403,subject=USER)
    check('unknown',400,key='UNKNOWN')
    check('system',400,key='SYSTEM')
    check('missing',404,key='EXPORT')
    for url in urls:
        sql(url,"""INSERT INTO setting(workspace,name,value) VALUES
        ('ws-a','EXPORT','{"sharepoint":{"tenantId":"tenant","clientId":"client","clientSecret":"fixture-hidden"}}')""")
    for key in ('AI','EXPORT','EMAIL','MCP','WORKSPACE_PROFILE','ENVIRONMENT','WORKSPACE_APPROVAL','SEMANTIC_TYPES','DATA_CLASSIFICATION','APP_IM'):
        check(key,key=key)
        check('member '+key,200 if key in ('WORKSPACE_PROFILE','ENVIRONMENT') else 403,key=key,subject=USER,rest=True)
    check('all')
    return records

def verify_email(urls,ports):
    from verify_mail import SMTP,ThreadingTCPServer,Thread
    records=[]
    with ThreadingTCPServer(('127.0.0.1',0),SMTP) as sink:
        sink.legacy=sink.implicit=sink.fail=False
        sink.messages=[]
        thread=Thread(target=sink.serve_forever)
        thread.start()
        try:
            def check(label,setting=None,status=200,*,subject=OWNER,rest=False,deliver=False):
                parent='workspaces/ws-a'
                req=dict(parent=parent,to='test@example.com')
                if setting is not None: req['emailSetting']=setting
                headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
                answers=[]
                for url,port in zip(urls,ports):
                    before=state(url)
                    sink.messages.clear()
                    if rest:
                        reply=rest_call(port,'POST','/v1/'+parent+'/settings/EMAIL:test',req,headers)
                    else:
                        reply=call(port,req,'','/bytebase.v1.SettingService/TestEmailSetting',headers)
                    assert state(url)==before,label
                    assert len(sink.messages)==int(deliver),(label,reply)
                    if deliver:
                        commands,body=sink.messages[0]
                        assert 'Subject: Bytebase email config test' in body
                        assert 'This is a test email from Bytebase to verify your email configuration.' in body
                        if label=='stored SMTP password': assert 'CRAM-MD5' in commands
                        assert 'RCPT TO:<test@example.com>' in commands
                    answers.append(reply)
                a,b=answers
                assert a==b and a['status']==status,(label,a,b)
                records.append(dict(name=label,status=status,body=a['body'],messages=int(deliver)))
            check('anonymous email',status=401,subject='')
            check('denied email',status=403,subject=USER)
            check('missing email',status=400)
            check('no email type',{})
            check('no SMTP',dict(type='SMTP'),rest=True)
            config={'type':'SMTP','from':'fixture@example.com','smtp':dict(host='127.0.0.1',port=sink.server_address[1],authentication='AUTHENTICATION_NONE')}
            check('local SMTP',config,deliver=True)
            check('local SMTP REST',config,rest=True,deliver=True)
            config['smtp'].update(username='fixture',authentication='CRAM_MD5')
            stored=dict(config,smtp=dict(config['smtp'],password='local-only'))
            for url in urls:
                sql(url,f"""UPDATE setting SET value='{json.dumps(stored)}' WHERE workspace='ws-a' AND name='EMAIL'""")
            check('stored SMTP password',config,deliver=True)
        finally:
            sink.shutdown()
            thread.join()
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
    with tempfile.TemporaryDirectory(prefix='bb-settings-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='settings') as (urls,port,rust):
            records=verify(urls,[port,rust])
            records.extend(verify_email(urls,[port,rust]))
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/settings.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/settings-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
