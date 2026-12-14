#!/usr/bin/env python3
"""Authenticated bootstrap against pinned HA application and Rust on isolated metadata."""
import argparse
from datetime import datetime
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
import time
from verify_login import PIN, auth_descriptor, call, jwt, servers, sql

METHOD='/bytebase.v1.ActuatorService/GetActuatorInfo'


def verify(urls,go_port,rust_port,saas,descriptor,web):
    from verify_task_pg import wait_for
    for url in urls:
        wait_for(url, "SELECT count(*) FROM replica_heartbeat WHERE last_heartbeat>now()-interval '30 seconds'", '1')
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    def compare(name,status=200,auth=None,rest=False,workspace="ws-a"):
        headers={'Authorization':'Bearer '+jwt()} if auth is None else auth
        values=[]
        for side,port in [('go',go_port),('rust',rust_port)]:
            start=int(time.time())
            if rest:
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
                try:
                    conn.request('GET','/v1/actuator/info',headers=headers)
                    res=conn.getresponse()
                    response=dict(status=res.status,body=json.loads(res.read()),cookies=res.headers.get_all('Set-Cookie',[]))
                finally:conn.close()
            else:response=call(port,{},'',METHOD,headers)
            assert response['status']==status and not response['cookies'],(side,name,response)
            if status==200:
                body=response['body']
                assert start<=datetime.fromisoformat(body.pop('lastActiveTime')).timestamp()<=time.time()
                assert body['replicaCount']==1,(side,name,body['replicaCount'])
                assert body['workspace']=='workspaces/'+workspace
                assert 'hidden' not in json.dumps(body)
            values.append(response)
        assert values[0]==values[1],(name,values)
        records.append(dict(name=name,saas=saas,rest=rest,matched=values[0]))
    mutate("""INSERT INTO vcs_provider_user(workspace,vcs_type,user_id,last_seen_at) VALUES
        ('ws-a','GITHUB','one',now()),('ws-a','GITHUB','two',now()-interval '91 days')""")
    compare('anonymous',401,{})
    compare('anonymous-rest',401,{},True)
    compare('expired',401,{'Authorization':'Bearer '+jwt(expiry=1)})
    compare('deactivated',401,{'Authorization':'Bearer '+jwt('deleted@example.com')})
    compare('non-member',401,{'Authorization':'Bearer '+jwt('b@example.com')})
    compare('mcp',401,{'Authorization':'Bearer '+jwt(token_use='mcp')})
    compare('wrong-source',401,{'Authorization':'Bearer '+jwt(workspace='unknown')})
    compare('user')
    compare('service-account',auth={'Authorization':'Bearer '+jwt('robot@service.bytebase.com')})
    compare('cookie',auth={'Cookie':'access-token='+jwt()},rest=True)
    mutate("""INSERT INTO project(resource_id,name,workspace) VALUES ('default','Legacy','ws-a');
      INSERT INTO instance(resource_id,workspace,metadata,deleted) VALUES
      ('test-sample-instance','ws-a','{"activation":true}',false),
      ('inactive','ws-a','{}',false),('prod-sample-instance','ws-a','{"activation":true}',true);
      INSERT INTO setting(workspace,name,value) VALUES ('ws-a','MCP','{"capability":"READ_ONLY"}'),
      ('ws-a','AI','{"enabled":true,"sqlReviewEnabled":true}'),
      ('ws-a','ENVIRONMENT','{"environments":[{"id":"prod","tags":{"protected":"protected"}}]}');
      INSERT INTO idp(resource_id,workspace,name,domain,type,config) VALUES ('one','ws-a','provider','hidden','OAUTH2','{}');
      UPDATE workspace SET payload='{"logo":"hidden"}' WHERE resource_id='ws-a';
      UPDATE setting SET value='{"externalUrl":"https://workspace.example","disallowSignup":true,"require2fa":true,
        "watermark":true,"refreshTokenDuration":"600s","announcement":{"text":"hidden"}}' WHERE name='WORKSPACE_PROFILE';
      INSERT INTO db_group(project,resource_id) VALUES ('default','sample');
      UPDATE policy SET payload='{"bindings":[{"role":"roles/workspaceAdmin","members":["users/a@example.com","users/A@example.com","users/deleted@example.com","users/pending@example.com"]}]}' WHERE workspace='ws-a';
      DELETE FROM vcs_provider_user""")
    compare('legacy')
    compare('rest',rest=True)
    script=Path(__file__).parent/'connect-web-client/actuator.mjs'
    web.extend(json.loads(subprocess.check_output(['node',script,f'http://127.0.0.1:{go_port}',f'http://127.0.0.1:{rust_port}',descriptor],text=True,input=jwt())))
    mutate("""INSERT INTO project(resource_id,name,workspace) VALUES ('default-ws-a','Current','ws-a');
      UPDATE project SET deleted=true WHERE resource_id='default';
      UPDATE setting SET value='{"capability":99}' WHERE name='MCP';
      INSERT INTO sample_instance_setup(workspace,replica_id,activated_at,expires_at,payload) VALUES
      ('ws-a','fixture',now(),'2100-01-01','{"instances":[{"projectId":"sample","instanceId":"demo","title":"Demo","databaseName":"demo","roleName":"demo"}]}')""")
    compare('current')
    mutate("""INSERT INTO workspace(resource_id) VALUES ('ws-b');
      INSERT INTO setting(workspace,name,value) VALUES ('ws-b','WORKSPACE_PROFILE','{}');
      INSERT INTO user_group(id,workspace,email,name,payload) VALUES
      ('group-b','ws-b','team@example.com','Team','{"members":[{"member":"users/a@example.com"},{"member":"users/pending@example.com"},{"member":"users/deleted@example.com"}]}');
      INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
      ('ws-b','WORKSPACE','workspaces/ws-b','IAM','{"bindings":[{"members":["groups/group-b","users/b@example.com","users/PENDING@example.com"]}]}')""")
    compare('workspace-isolation',auth={'Authorization':'Bearer '+jwt(workspace='ws-b')},workspace='ws-b')
    assert records[-1]['matched']['body']['userCountInIam']==3
    compare('original-workspace')
    mutate("""UPDATE sample_instance_setup SET deleted_at=now();
      UPDATE setting SET value='{"capability":"UNKNOWN"}' WHERE name='MCP';
      UPDATE setting SET value='{"enabled":"invalid"}' WHERE name='AI'""")
    compare('unreadable-optional')
    mutate("""UPDATE sample_instance_setup SET payload='{}';
      UPDATE policy SET payload='{"bindings":[{"role":"roles/workspaceAdmin","members":["users/a@example.com","allUsers"]}]}' WHERE workspace='ws-a'""")
    compare('all-users')
    mutate("DELETE FROM setting WHERE name='WORKSPACE_PROFILE'")
    compare('missing-profile',500)
    for url in urls:assert sql(url,'SELECT count(*) FROM audit_log')=='0'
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
    records=[]
    with tempfile.TemporaryDirectory(prefix='bb-actuator-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        descriptor=auth_descriptor(source,args.go,root)
        web=[]
        for saas in [False,True]:
            prefix='actuator-'+('saas' if saas else 'self')
            data=root/prefix
            data.mkdir()
            with servers(data,go,args.binary.resolve(),prefix=prefix,saas=saas,external='https://deployment.example' if saas else '') as params:
                records.extend(verify(*params,saas,descriptor,web))
    Path('benchmarks/results/actuator-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    Path('benchmarks/results/actuator-web.json').write_text(json.dumps(web,indent=2)+chr(10))
    summary=json.dumps(dict(source=PIN,web_calls=len(web),cases=len(records),oracle='full Go app --ha',services_cleaned=True,status='passed'),indent=2)
    Path('benchmarks/results/actuator-summary.json').write_text(summary+'\n')
    print(summary)


if __name__=='__main__':
    main()
