#!/usr/bin/env python3
"""Compare TestWebhook against real provider renderers with loopback transports."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import threading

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
        self.send_response(self.server.status)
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
    subprocess.run(['go','build','-p=4','-overlay',overlay,'-ldflags=-w -s','-o',go,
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
            finally:
                sink.shutdown()
                t.join()
    summary=dict(source=PIN,cases=len(records),web_calls=len(web),posts_per_server=sum(len(c['posts']) for c in records)+2,status='passed')
    Path('benchmarks/results/project-delivery-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
