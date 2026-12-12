#!/usr/bin/env python3
"""Exercise project webhook mutations on isolated Go and Rust metadata, including audit records."""
import argparse
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
from uuid import UUID
from verify_project_create import snapshot
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor

ROBOT = 'robot@service.bytebase.com'



def verify(urls,ports):
    records=[]
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    mutate("""INSERT INTO workspace(resource_id) VALUES ('ws-b');
        INSERT INTO project(resource_id,name,workspace,deleted) VALUES
        ('alpha','Title','ws-a',false),('archive','Archived','ws-a',true),
        ('outside','Other','ws-b',false),('beta','Other','ws-a',false)""")
    slack=dict(type='SLACK',title='Channel',url='https://hooks.slack.com/services/hidden-fixture',
               notificationTypes=['ISSUE_CREATED'],directMessage=True)
    def compare(label,verb='Add',status=200,*,project='alpha',hook=None,mask=None,
                subject='a@example.com',rest=False,missing=False,created=False):
        parent='projects/'+project
        name=parent+'/webhooks/one'
        value=dict(slack if hook is None else hook)
        req=dict(webhook=value)
        if verb=='Add':
            req['project']=parent
        else:
            if not rest or verb!='Update' or mask is not None:
                value.setdefault('name',name)
        if mask is not None:
            req['updateMask']=mask
        if missing:
            req['allowMissing']=True
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        mutate('DELETE FROM audit_log')
        results=[]
        for url,port in zip(urls,ports):
            def hooks():
                return sql(url,"SELECT json_agg(json_build_array(project,resource_id,payload) ORDER BY resource_id) FROM project_webhook")
            before=hooks()
            if not rest:
                reply=call(port,req,'','/bytebase.v1.ProjectService/'+verb+'Webhook',headers)
            else:
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
                path='/v1/'+(parent if verb=='Add' else name)+':'+verb.lower()+'Webhook'
                if mask is not None:
                    path+='?updateMask='+mask
                try:
                    conn.request('PATCH' if verb=='Update' else 'POST', path,
                        body=json.dumps(value if verb=='Update' else req),
                        headers={**headers,'Content-Type':'application/json'})
                    res=conn.getresponse()
                    reply=dict(status=res.status,body=json.loads(res.read()),cookies=res.headers.get_all('Set-Cookie',[]))
                finally:
                    conn.close()
            audit=snapshot(url)['audit']
            assert 'hidden-fixture' not in json.dumps([reply,audit])
            if reply['status']!=200:
                assert before==hooks()
            elif verb=='Add' or created:
                uid=reply['body']['webhooks'][0]['name'].split('/')[-1]
                assert str(UUID(uid))==uid
                sql(url,f"UPDATE project_webhook SET resource_id='one' WHERE resource_id='{uid}'")
                for response in [reply['body'],audit[0]['response']]:
                    assert response['webhooks'][0]['name']==parent+'/webhooks/'+uid
                    response['webhooks'][0]['name']=name
            results.append((reply,audit,hooks()))
        (a,logs,rows),(b,other,stored)=results
        assert a==b and a['status']==status,(label,a,b)
        assert logs==other,(label,logs,other)
        assert rows==stored,label
        records.append(dict(name=label,status=status,response=a['body'],audit=logs))
    compare('anonymous',status=401,subject='')
    compare('denied',status=403,subject=ROBOT)
    compare('missing',status=404,project='missing')
    compare('foreign',status=404,project='outside')
    compare('archive',status=404,project='archive')
    compare('external URL required',status=400)
    mutate("""UPDATE setting SET value='{"externalUrl":"https://example.invalid"}' WHERE name='WORKSPACE_PROFILE'""")
    compare('unspecified',status=400,hook={})
    compare('activity',status=400,hook=dict(slack,notificationTypes=['TYPE_UNSPECIFIED']))
    for label,kind,url in [
        ('bad escape','SLACK','https://hooks.slack.com/%zz/hidden-fixture'),
        ('scheme','SLACK','ftp://hooks.slack.com/hidden-fixture'),
        ('domain','SLACK','https://example.invalid/hidden-fixture'),
        ('suffix','TEAMS','https://exampleoffice.com/hidden-fixture'),
        ('chat https','GOOGLE_CHAT','http://chat.googleapis.com/v1/spaces/a/messages'),
        ('chat key','GOOGLE_CHAT','https://chat.googleapis.com/v1/spaces/a/messages'),
        ('chat token','GOOGLE_CHAT','https://chat.googleapis.com/v1/spaces/a/messages?key=hidden-fixture')]:
        compare(label,status=400,hook=dict(slack,type=kind,url=url))
    mutate("""CREATE FUNCTION fail_hook() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN IF NEW.payload->>'title'='reject' THEN RAISE EXCEPTION 'fixture error'; END IF; RETURN NEW; END $$;
        CREATE TRIGGER fail_hook BEFORE INSERT OR UPDATE ON project_webhook FOR EACH ROW EXECUTE FUNCTION fail_hook()""")
    compare('insert failure',status=500,hook=dict(slack,title='reject'))
    compare('create',rest=True)
    compare('update failure','Update',500,mask='title',hook=dict(title='reject'))
    compare('other parent','Remove',404,project='beta')
    compare('update denied','Update',403,mask='title',subject=ROBOT)
    compare('immutable','Update',400,mask='type')
    compare('invalid field','Update',400,mask='notificationTypes')
    compare('empty activities','Update',400,mask='notificationType',hook={})
    compare('change activities','Update',mask='notificationType',hook=dict(notificationTypes=['ISSUE_APPROVED']))
    compare('inferred name','Update',400,rest=True,hook=dict(name='projects/alpha/webhooks/one'))
    compare('title','Update',rest=True,hook=dict(title='Renamed'))
    compare('clear direct','Update',rest=True,mask='direct_message',hook={})
    compare('invalid URL change','Update',400,mask='url',hook=dict(url='https://invalid.example/hidden-fixture'))
    compare('change URL','Update',mask='url',hook=dict(url='https://hooks.slack-gov.com/hidden-fixture'))
    compare('remove','Remove',rest=True)
    compare('already absent','Remove',404)
    compare('update absent','Update',404,mask='title')
    compare('allow missing','Update',mask='title',missing=True,created=True)
    compare('cleanup','Remove')
    for kind,host in [('TEAMS','test.powerplatform.com'),('DISCORD','discord.com'),('DINGTALK','oapi.dingtalk.com'),
                      ('FEISHU','open.feishu.cn'),('LARK','open.larksuite.com'),('WECOM','qyapi.weixin.qq.com'),
                      ('GOOGLE_CHAT','chat.googleapis.com/v1/spaces/a/messages?key=fake&token=hidden-fixture')]:
        compare('create '+kind,hook=dict(type=kind,url='https://'+host))
        compare('remove '+kind,'Remove',hook={})
    # Check the unmodified release servers without any outbound delivery.
    for rest in [False, True]:
        path='/v1/projects/alpha:testWebhook' if rest else '/bytebase.v1.ProjectService/TestWebhook'
        req=dict(project='projects/alpha',webhook=dict(type='SLACK',name='projects/alpha/webhooks/absent'))
        replies=[call(port,req,'',path,{'Authorization':'Bearer '+jwt()}) for port in ports]
        assert replies[0]==replies[1] and replies[0]['status']==404,replies
        records.append(dict(name='test absent REST' if rest else 'test absent Connect',response=replies[0]))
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
    with tempfile.TemporaryDirectory(prefix='bb-webhook-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='project-webhook') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/project-webhook.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(), text=True))
            for url in urls:
                sql(url,"DELETE FROM audit_log")
                assert sql(url,"SELECT count(*) FROM project_webhook")=="0"
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=len(web)*3,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/project-webhook-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
