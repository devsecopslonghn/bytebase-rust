#!/usr/bin/env python3
"""Compare messaging settings, permissions, previews and redacted audits."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_org_read import OWNER,USER,seed


def verify(urls,ports,mock=False):
    seed(urls)
    for url in urls:
        sql(url,"UPDATE principal SET phone='+12025550123' WHERE email='a@example.com'")
        settings=[{'type':name,name.lower():{}} for name in ('SLACK','LARK','FEISHU','WECOM','DINGTALK','TEAMS')]
        settings[0]['slack']['token']='fixture-private-old'
        settings[1]['lark']['appSecret']='fixture-private'
        sql(url,"INSERT INTO setting(workspace,name,value) VALUES('ws-a','APP_IM','"+json.dumps(dict(settings=settings))+"') ON CONFLICT (workspace,name) DO UPDATE SET value=excluded.value")
    records=[]
    def check(label,key,value,mask,status=200,*,allow=False,preview=False,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        name='settings/'+key
        setting=dict(name=name,value=value)
        req=dict(setting=setting,allowMissing=allow,validateOnly=preview)
        if mask is not None:req['updateMask']=mask
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                from urllib.parse import urlencode
                reply=rest_call(port,'PATCH','/v1/'+name+'?'+urlencode({k:v for k,v in req.items() if k!='setting'}),setting,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.SettingService/UpdateSetting',headers)
            after=state(url)
            audit=snapshot(url)['audit']
            if preview or status!=200:assert before==after,label
            assert 'fixture-private' not in json.dumps(audit),label
            answers.append((reply,audit,after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert one==two,label
        records.append(dict(mock=mock,name=label,status=status,body=a['body'],audit=left))
    def save(label,items,mask='value.appIm.slack',status=200,**kw):
        check(label,'APP_IM',dict(appIm=dict(settings=items)),mask,status,**kw)
    def slack(token):
        return dict(type='SLACK',slack=dict(token=token))
    save('anonymous',[],status=401,subject='')
    save('member',[],status=403,subject=USER)
    save('mask',[],None,400)
    save('unknown path',[],'value.appIm.teams',400)
    save('unsupported',[dict(type='WEBHOOK_TYPE_UNSPECIFIED')],status=400)
    save('duplicate',[slack('fixture-private'),slack('fixture-private')],status=400)
    save('ignored provider',[slack('fixture-private')],'value.appIm.lark')
    save('preview removal',[],preview=True)
    save('remove',[],rest=True,mask='value.app_im.slack')
    save('teams removal',[],'value.appImSettingValue.teams')
    save('all remaining',[],'value.appIm.feishu,value.appIm.wecom,value.appIm.dingtalk')
    if mock:
        for token in ['rejected','missing-scopes','unavailable']:
            save(token,[slack('fixture-private-'+token)],status=400)
        save('preview add',[slack('fixture-private-preview')],preview=True)
        save('add',[slack('fixture-private-add')])
        save('replace',[slack('fixture-private-replace')])
        assert 'fixture-private-replace' in state(urls[1])
        for agent,token,status in [('bad','invalid-agent',400),('123','wecom-error',400),('123','wecom-ok',200)]:
            save(token,[dict(type='WECOM',wecom=dict(corpId='corp',agentId=agent,secret='fixture-private-'+token))],'value.appIm.wecom',status)
        assert 'fixture-private-wecom-ok' in state(urls[1])
        for token in ['feishu-error','lark-error','feishu-ok','lark-ok']:
            key=token.split('-')[0]
            save(token,[{'type':key.upper(),key:dict(appId=token,appSecret='fixture-private')}],'value.appIm.'+key,200 if token.endswith('-ok') else 400)
        teams=dict(type='TEAMS',teams=dict(tenantId='tenant',clientId='client',clientSecret='fixture-private'))
        save('teams',[teams],'value.appImSettingValue.teams')
        ding=dict(type='DINGTALK',dingtalk=dict(clientId='ding',clientSecret='fixture-private',robotCode='bot'))
        save('dingtalk',[ding],'value.appIm.dingtalk')
    return records

def state(url):
    return sql(url,"SELECT json_agg(s ORDER BY workspace,name) FROM setting s WHERE name!='SYSTEM'")

def mock_pair(root,source):
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    from threading import Thread
    from verify_project_delivery import test_server
    events=[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            from urllib.parse import urlsplit,parse_qs
            parsed=urlsplit(self.path)
            if parsed.path=='/v1.0/users/a@example.com':
                assert self.headers['Authorization']=='Bearer graph'
                events.append('graph-user')
                self.respond(dict(id='user'))
                return
            assert parsed.path=='/cgi-bin/gettoken'
            query=parse_qs(parsed.query)
            assert query['corpid']==['corp']
            name=query['corpsecret'][0].removeprefix('fixture-private-')
            events.append(name)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(dict(errcode=7 if name=='wecom-error' else 0,errmsg='result',access_token='fake',expires_in=3600)).encode())
        def respond(self,reply):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(reply).encode())
        def do_POST(self):
            if self.path=='/tenant/oauth2/v2.0/token':
                from urllib.parse import parse_qs
                data=parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
                assert data==dict(client_id=['client'],client_secret=['fixture-private'],scope=['https://graph.microsoft.com/.default'],grant_type=['client_credentials'])
                events.append('graph-token')
                self.respond(dict(access_token='graph',expires_in=3600))
                return
            if self.path.startswith(('/v1.0/','/topapi/')):
                data=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                if self.path=='/v1.0/oauth2/accessToken':
                    assert data==dict(appKey='ding',appSecret='fixture-private')
                    events.append('ding-token')
                    self.respond(dict(accessToken='fake',expireIn=3600))
                elif self.path.startswith('/topapi/v2/user/getbymobile'):
                    assert data==dict(mobile='2025550123')
                    # Go modifies its local URL after constructing the request.
                    suffix='' if 'ding-user' not in events else '?access_token=fake'
                    assert self.path=='/topapi/v2/user/getbymobile'+suffix
                    events.append('ding-user')
                    self.respond(dict(errcode=0,result=dict(userid='user')))
                else:
                    assert self.path=='/v1.0/robot/oToMessages/batchSend'
                    assert self.headers['x-acs-dingtalk-access-token']=='fake'
                    assert json.loads(data.pop('msgParam'))==dict(title='test',text='test')
                    assert data==dict(robotCode='bot',userIds=['user'],msgKey='sampleMarkdown')
                    events.append('ding-test')
                    self.respond({})
                return
            if self.path.startswith('/open-apis/'):
                data=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                if self.path=='/open-apis/auth/v3/tenant_access_token/internal':
                    name=data['app_id']
                    assert data['app_secret']=='fixture-private'
                    events.append(name)
                    reply=dict(code=8 if name=='feishu-error' else 0,msg='bad',tenant_access_token=name,expire=3600)
                else:
                    assert self.path=='/open-apis/contact/v3/users/batch_get_id'
                    assert data=={'emails':['a@example.com']}
                    name=self.headers['Authorization'].removeprefix('Bearer ')
                    events.append(name+'-lookup')
                    reply=dict(code=9 if name=='lark-error' else 0,msg='missing',data=dict(user_list=[]))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(reply).encode())
                return
            assert self.path=='/api/auth.test'
            assert self.headers['Content-Type']=='application/x-www-form-urlencoded'
            token=self.headers['Authorization'].removeprefix('Bearer fixture-private-')
            events.append(token)
            self.send_response(503 if token=='unavailable' else 200)
            scopes='users:read,users:read.email,channels:manage,groups:write,im:write,chat:write,mpim:write'
            self.send_header('x-oauth-scopes','users:read' if token=='missing-scopes' else scopes)
            self.end_headers()
            self.wfile.write(json.dumps(dict(ok=token!='rejected',error='invalid_auth')).encode())
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        port=server.server_port
        path=source/'backend/plugin/webhook/slack/app.go'
        src=path.read_text()
        endpoint='https://slack.com/api/auth.test'
        assert src.count(endpoint)==1
        overlay=root/'slack.go'
        overlay.write_text(src.replace(endpoint,f'http://127.0.0.1:{port}/api/auth.test'))
        mapping=root/'overlay.json'
        wecom=source/'backend/plugin/webhook/wecom/app.go'
        changed=root/'wecom.go'
        target='https://qyapi.weixin.qq.com/cgi-bin/gettoken'
        assert target in wecom.read_text()
        changed.write_text(wecom.read_text().replace(target,f'http://127.0.0.1:{port}/cgi-bin/gettoken'))
        feishu=source/'backend/plugin/webhook/feishu/app.go'
        platform=root/'platform.go'
        src=feishu.read_text()
        for host in ['open.feishu.cn','open.larksuite.com']:
            assert f'"https://{host}"' in src
            src=src.replace(f'"https://{host}"', f'"http://127.0.0.1:{port}"')
        platform.write_text(src)
        replacements={str(path):str(overlay),str(wecom):str(changed),str(feishu):str(platform)}
        for provider,hosts in [('teams',['login.microsoftonline.com','graph.microsoft.com']),('dingtalk',['api.dingtalk.com','oapi.dingtalk.com'])]:
            path=source/f'backend/plugin/webhook/{provider}/app.go'
            fixture=root/(provider+'.go')
            src=path.read_text()
            for host in hosts:
                assert 'https://'+host in src
                src=src.replace('https://'+host,f'http://127.0.0.1:{port}')
            src=src.replace(f'http://127.0.0.1:{port}/.default','https://graph.microsoft.com/.default')
            if provider=='dingtalk':
                src=src.replace(f'strings.HasPrefix(url, "http://127.0.0.1:{port}")',f'strings.HasPrefix(url, "http://127.0.0.1:{port}/v1.0/")')
            fixture.write_text(src)
            replacements[str(path)]=str(fixture)
        mapping.write_text(json.dumps({'Replace':replacements}))
        go=root/'mock-go'
        subprocess.run(['go','build','-p=4','-overlay',mapping,'-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        rust=test_server(root)
        worker=Thread(target=server.serve_forever,daemon=True)
        worker.start()
        try:
            with servers(root,go,rust,prefix='im-write-loopback',fixture_env={'BB_TEST_IM_PORT':str(port)}) as (urls,p,q):
                records=verify(urls,[p,q],mock=True)
        finally:
            server.shutdown()
            worker.join()
        assert events==[name for name in ('rejected','missing-scopes','unavailable','preview','add','replace','wecom-error','wecom-ok') for _ in range(2)]+[event for name in ['feishu-error','lark-error','feishu-ok','lark-ok'] for _ in range(2) for event in ([name] if name=='feishu-error' else [name,name+'-lookup'])]+['graph-token','graph-user']*2+['ding-token','ding-user','ding-test']*2,events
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
    with tempfile.TemporaryDirectory(prefix='bb-im-write-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='im-write') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/im-write.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert state(urls[0])==state(urls[1])


        mocked=root/'mock'
        mocked.mkdir()
        records.extend(mock_pair(mocked,source))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/im-write-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
