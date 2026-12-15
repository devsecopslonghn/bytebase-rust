#!/usr/bin/env python3
"""Compare TestWebhook and submitted issue events against real provider renderers with loopback transports."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import threading
import time

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor

HERE=Path(__file__).resolve().parent
METHOD='/bytebase.v1.ProjectService/TestWebhook'


class Sink(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_POST(self):
        payload=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        self.server.posts.append(dict(content=self.headers.get('Content-Type'),payload=payload))
        status=self.server.status
        if getattr(self.server,'fail_once',False):
            self.server.fail_once=False
            status=503
        self.send_response(status)
        self.end_headers()
        if self.server.status!=204:
            self.wfile.write(self.server.body.encode())


def binaries(root,source,transport='webhook_transport.go'):
    main=source/'backend/bin/server/main.go'
    patch=(HERE/'oracles'/transport).read_text().split('package main',1)[1]
    # Keep the application entry point. Add only the fixture transport.
    fixture=root/'main.go'
    fixture.write_text(main.read_text().replace('func main()',patch+'\nfunc main()'))
    overlay=root/'overlay.json'
    overlay.write_text(json.dumps({'Replace':{str(main):str(fixture)}}))
    go=root/'go'
    subprocess.run(['go','build','-p=1','-overlay',overlay,'-ldflags=-w -s','-o',go,
                    './backend/bin/server/main.go'],cwd=source,check=True)
    return go,test_server(root)


def loopback_binary():
    # Licensed fixtures need the ignored loopback test, not the release CLI.
    if binary := os.environ.get('BB_LOOPBACK_TEST_BINARY'):
        return str(Path(binary).resolve(strict=True))
    output = subprocess.check_output(
        ['cargo', 'test', '--locked', '--lib', '--no-run', '--message-format=json'],
        cwd=HERE.parent, text=True)
    binary, = [msg['executable'] for msg in map(json.loads, output.splitlines())
               if msg.get('executable') and msg['target']['name'] == 'bytebase_rust']
    return binary


def test_server(root):
    binary = loopback_binary()
    rust=root/'test-server'
    rust.write_text('#!/bin/sh\nexec '+shlex.quote(binary)+' --ignored --exact auth::service::loopback_server\n')
    rust.chmod(0o700)
    return rust


def verify(sink,urls,ports):
    for url in urls:
        sql(url,"""INSERT INTO project(resource_id,name,workspace,deleted) VALUES
           ('alpha','Alpha','ws-a',false),('archive','Archive','ws-a',true);
           INSERT INTO project_webhook(project,resource_id,payload) VALUES
           ('alpha','saved','{"type":"SLACK","url":"https://hooks.slack.com/hidden-fixture"}'),
           ('alpha','teams','{"type":"TEAMS","url":"https://private.powerplatform.com/hidden-fixture"}');
           INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
           ('ws-a','PROJECT','projects/alpha','IAM','{"bindings":[{"role":"roles/projectOwner","members":["serviceAccounts/robot@service.bytebase.com"]}]}');
           DELETE FROM audit_log""")
    records=[]
    def compare(label,kind='SLACK',url='',*,name='',status=200,body='ok',code=200,send=True,
                project='alpha',subject='a@example.com',rest=False,title='Daily Ops'):
        sink.status=status
        sink.body=body
        parent='projects/'+project
        req=dict(project=parent,webhook=dict(type=kind,name=name,title=title,url=url))
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        results=[]
        for port in ports:
            sink.posts=[]
            reply=call(port,req,'','/v1/'+parent+':testWebhook' if rest else METHOD,headers)
            results.append((reply,sink.posts))
        (a,left),(b,right)=results
        assert a==b and a['status']==code,(label,a,b)
        assert left==right and len(left)==int(send),(label,left,right)
        assert 'hidden-fixture' not in json.dumps(a) and 'private.powerplatform' not in json.dumps(a)
        records.append(dict(name=label,reply=a,posts=left))

    saved='projects/alpha/webhooks/saved'
    compare('anonymous',code=401,send=False,subject='')
    compare('not member',code=401,send=False,subject='b@example.com')
    compare('permission',code=403,send=False,subject='robot@service.bytebase.com',project='archive')
    compare('no user record',code=500,send=False,subject='robot@service.bytebase.com',name=saved)
    compare('archived',code=404,send=False,project='archive')
    compare('missing project',code=404,send=False,project='missing')
    compare('missing hook',code=404,send=False,name='projects/alpha/webhooks/missing')
    compare('wrong parent',code=400,send=False,name='projects/other/webhooks/saved')
    compare('bad name',code=400,send=False,name='bad')
    compare('wrong provider',code=400,send=False,name='projects/alpha/webhooks/teams')
    compare('invalid destination',url='https://example.invalid',code=400,send=False)
    compare('stored',name=saved)
    compare('stored status',name=saved,status=403,body='hidden-fixture')
    compare('stored body',name=saved,body='hidden-fixture')
    compare('title escaping',name=saved,title='Daily_ops & Admin <Team> @ Ops')
    compare('REST stored',name=saved,rest=True)
    for kind,host,success in [
        ('SLACK','hooks.slack.com','ok'),('DISCORD','discord.com','{}'),
        ('DINGTALK','oapi.dingtalk.com','{}'),('WECOM','qyapi.weixin.qq.com','{}'),
        ('LARK','open.larksuite.com','{}'),('FEISHU','open.feishu.cn','{}'),
        ('TEAMS','example.office.com','1'),('TEAMS','example.powerplatform.com',''),
        ('GOOGLE_CHAT','chat.googleapis.com/v1/spaces/test/messages?key=fake&token=fake','{}')]:
        url='https://'+host
        compare(host,kind,url,body=success)
        compare(host+' status',kind,url,status=400,body='synthetic failure')
    compare('Discord no content','DISCORD','https://discord.com',status=204,body='')
    compare('Teams accepted','TEAMS','https://example.logic.azure.com',status=202,body='')
    compare('Slack response','SLACK','https://hooks.slack.com',body='channel_not_found')
    compare('WeCom response','WECOM','https://qyapi.weixin.qq.com',body='{"errcode":1,"errmsg":"declined"}')
    compare('Feishu response','FEISHU','https://open.feishu.cn',body='{"code":1,"msg":"declined"}')
    for url in urls:
        assert sql(url,'SELECT count(*) FROM audit_log')=='0'
    return records


def verify_issue_events(sink,urls,ports):
    # Only the transport is replaced. Both real provider renderers send
    # to the local sink, including the background retry after a 503.
    cases=[]
    parent='projects/alpha'
    headers={'Authorization':'Bearer '+jwt()}
    config=dict(specs=[dict(id='create',createDatabaseConfig=dict(
        target='instances/local',database='app'))])
    for url in urls:
        sql(url,f"""INSERT INTO plan(project,id,name,description,creator,config)
            SELECT 'alpha',n,'Review & ship <v2>','','a@example.com','{json.dumps(config)}'
            FROM generate_series(1,12) n;
            INSERT INTO project_webhook(project,resource_id,payload)
            VALUES ('alpha','other','{{"activities":["PIPELINE_FAILED"],"type":"SLACK",
                   "url":"https://hooks.slack.com/unused"}}')""")
    providers=[
        ('SLACK','hooks.slack.com','ok'),('DISCORD','discord.com','{}'),
        ('DINGTALK','oapi.dingtalk.com','{}'),('WECOM','qyapi.weixin.qq.com','{}'),
        ('LARK','open.larksuite.com','{}'),('FEISHU','open.feishu.cn','{}'),
        ('TEAMS','example.office.com','1'),('TEAMS','example.powerplatform.com',''),
        ('GOOGLE_CHAT','chat.googleapis.com/v1/spaces/test/messages?key=fake&token=fake','{}'),
        ('SLACK','hooks.slack.com','ok'),('SLACK','hooks.slack.com','ok'),
    ]
    method='/bytebase.v1.IssueService/CreateIssue'
    rejected=dict(parent=parent,issue=dict(type='DATABASE_CHANGE',plan=parent+'/plans/12'))
    for url,port in zip(urls,ports):
        sink.posts=[]
        sql(url,"""UPDATE project_webhook SET payload=payload ||
                   '{"activities":["ISSUE_CREATED"]}'::jsonb WHERE resource_id='saved';
            CREATE FUNCTION reject_issue() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'synthetic failure'; END $$;
            CREATE TRIGGER reject_issue BEFORE INSERT ON issue FOR EACH ROW
            WHEN (NEW.plan_id=12) EXECUTE FUNCTION reject_issue()""")
        assert call(port,rejected,'',method)['status']==401
        assert call(port,rejected,'',method,headers)['status']==500
        assert sql(url,"SELECT count(*) FROM issue WHERE project='alpha' AND plan_id=12")=='0'
        time.sleep(.1)
        assert not sink.posts,sink.posts
    cases.append(dict(name='unauthenticated and rolled back submissions',posts=[]))
    for plan,(kind,host,success) in enumerate(providers,1):
        draft=plan==10
        retry=plan==11
        description='' if draft else ('é'*450+'hidden suffix' if plan==1 else 'Ship <SQL> & verify')
        request=dict(parent=parent,issue=dict(type='DATABASE_CHANGE',plan=f'{parent}/plans/{plan}',
                                             draft=draft,description=description))
        answers=[]
        for url,port in zip(urls,ports):
            hook=dict(type=kind,url='https://'+host,activities=[10 if draft else 'ISSUE_CREATED'])
            sql(url,f"""UPDATE project_webhook SET payload='{json.dumps(hook)}'
                        WHERE project='alpha' AND resource_id='saved'""")
            sink.posts=[]
            sink.body=success
            sink.status=200
            sink.fail_once=retry
            result=call(port,request,'',method,headers)
            assert result['status']==200,result
            name=result['body']['name']
            if draft:
                assert not sink.posts
                update=dict(issue=dict(name=name,draft=False),updateMask='draft')
                result=call(port,update,'','/bytebase.v1.IssueService/UpdateIssue',headers)
                assert result['status']==200,result
            duplicate=call(port,dict(parent=parent,issue=dict(request['issue'],draft=False)),'',
                           method,headers)
            assert duplicate['status']==409,duplicate
            deadline=time.monotonic()+15
            expected=2 if retry else 1
            while len(sink.posts)<expected:
                assert time.monotonic()<deadline,(plan,port,sink.posts)
                time.sleep(.02)
            time.sleep(.1)
            assert len(sink.posts)==expected and sink.posts[0]==sink.posts[-1],sink.posts
            payload=json.dumps(sink.posts[0],ensure_ascii=False)
            assert 'hidden suffix' not in payload and 'https://app.invalid/'+name in payload,payload
            if plan==1:
                assert 'é'*450+'... (view details in Bytebase)' in payload,payload
            answers.append(dict(provider=kind,plan=plan,draft=draft,retry=retry,posts=sink.posts))
        assert answers[0]==answers[1],(plan,answers)
        cases.append(answers[0])
    return cases


def verify_rollout_events(sink,urls,ports):
    headers={'Authorization':'Bearer '+jwt()}
    records=[]
    for url in urls:
        sql(url,"""DELETE FROM project_webhook WHERE resource_id='other';
            INSERT INTO instance(workspace,resource_id,environment,metadata)
              VALUES ('ws-a','local','prod','{"engine":"POSTGRES"}');
            INSERT INTO db(instance,project,name) VALUES ('local','alpha','used');
            INSERT INTO changelog(instance,db_name,status) VALUES ('local','used','DONE');
            INSERT INTO setting(workspace,name,value)
              VALUES ('ws-a','ENVIRONMENT','{"environments":[{"id":"test"},{"id":"prod"}]}')
              ON CONFLICT(workspace,name) DO UPDATE SET value=excluded.value;
            INSERT INTO plan(project,id,name,description,creator,config)
              SELECT 'alpha',n,'Release & test <v2>','','a@example.com','{"hasRollout":true}'
              FROM generate_series(21,31) n;
            INSERT INTO task(project,id,plan_id,instance,environment,type)
              SELECT 'alpha',n,n,'local','test','DATABASE_CREATE' FROM generate_series(21,29) n;
            INSERT INTO task(project,id,plan_id,instance,environment,type)
              SELECT 'alpha',n+100,n,'local','prod','DATABASE_CREATE' FROM generate_series(21,29) n;
            INSERT INTO task_run(project,id,task_id,attempt,status)
              SELECT 'alpha',n+100,n+100,0,'DONE'
              FROM generate_series(21,29) n WHERE n<>22;
            UPDATE task SET payload='{"skipped":true}' WHERE project='alpha' AND id=122;
            INSERT INTO task(project,id,plan_id,instance,environment,db_name,type,payload)
              SELECT 'alpha',n,30,'local','prod','used','DATABASE_MIGRATE',
                     jsonb_build_object('sheetSha256',repeat('F',64))
              FROM generate_series(301,302) n;
            INSERT INTO plan_webhook_delivery(project,plan_id,event_type) VALUES ('alpha',21,'PIPELINE_FAILED')""")
    providers=[
        ('SLACK','hooks.slack.com','ok'),('DISCORD','discord.com','{}'),
        ('DINGTALK','oapi.dingtalk.com','{}'),('WECOM','qyapi.weixin.qq.com','{}'),
        ('LARK','open.larksuite.com','{}'),('FEISHU','open.feishu.cn','{}'),
        ('TEAMS','example.office.com','1'),('TEAMS','example.powerplatform.com',''),
        ('GOOGLE_CHAT','chat.googleapis.com/v1/spaces/test/messages?key=fake&token=fake','{}'),
        ('SLACK','hooks.slack.com','ok')]
    for plan,(kind,host,success) in enumerate(providers,21):
        failed=plan==30
        activity='PIPELINE_FAILED' if failed else 'PIPELINE_COMPLETED'
        name=f'projects/alpha/plans/{plan}/rollout'
        pair=[]
        for url,port in zip(urls,ports):
            hook=dict(type=kind,url='https://'+host,activities=[activity])
            sql(url,f"""UPDATE project_webhook SET payload='{json.dumps(hook)}'
                        WHERE project='alpha' AND resource_id='saved'""")
            sink.posts=[]
            sink.status=200
            sink.body=success
            if failed:
                sql(url,"""INSERT INTO task_run(project,id,task_id,attempt,status)
                    VALUES ('alpha',301,301,0,'AVAILABLE'),('alpha',302,302,0,'AVAILABLE')""")
            else:
                req=dict(parent=name+'/stages/-',tasks=[name+f'/stages/test/tasks/{plan}'],reason='finished')
                reply=call(port,req,'','/bytebase.v1.RolloutService/BatchSkipTasks',headers)
                assert reply['status']==200,reply
            deadline=time.monotonic()+25
            while not sink.posts or (failed and sql(url,"SELECT count(*) FROM task_run WHERE id IN (301,302) AND status='FAILED'")!='2'):
                assert time.monotonic()<deadline,(plan,port,sink.posts)
                time.sleep(.05)
            assert sql(url,f"SELECT event_type FROM plan_webhook_delivery WHERE project='alpha' AND plan_id={plan}")==activity
            time.sleep(.15)
            assert len(sink.posts)==1,sink.posts
            body=json.dumps(sink.posts,ensure_ascii=False)
            assert 'https://app.invalid/'+name in body and 'prod' in body,body
            pair.append(dict(provider=kind,rollout=plan,activity=activity,posts=sink.posts))
        assert pair[0]==pair[1],(plan,pair)
        records.append(pair[0])
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    source=parser.parse_args().source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-webhooks-') as tmp:
        root=Path(tmp)
        go,rust=binaries(root,source)
        with ThreadingHTTPServer(('127.0.0.1',0),Sink) as sink:
            t=threading.Thread(target=sink.serve_forever,daemon=True)
            t.start()
            try:
                env={'BB_WEBHOOK_FIXTURE_PORT':str(sink.server_port)}
                with servers(root,go,rust,prefix='project-delivery',external='https://app.invalid',fixture_env=env) as (urls,a,b):
                    records=verify(sink,urls,[a,b])
                    sink.body='ok'
                    sink.posts=[]
                    web=json.loads(subprocess.check_output(['node',HERE/'connect-web-client/project-delivery.mjs',
                        f'http://127.0.0.1:{a}',f'http://127.0.0.1:{b}',auth_descriptor(source,'go',root)],input=jwt(),text=True))
                    assert len(sink.posts)==4 and all(post==sink.posts[0] for post in sink.posts)
                    records.extend(verify_issue_events(sink,urls,[a,b]))
                    records.extend(verify_rollout_events(sink,urls,[a,b]))
            finally:
                sink.shutdown()
                t.join()
    summary=dict(source=PIN,cases=len(records),web_calls=len(web),posts_per_server=sum(len(c['posts']) for c in records)+2,status='passed')
    Path('benchmarks/results/project-delivery-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
