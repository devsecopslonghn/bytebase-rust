#!/usr/bin/env python3
"""Compare Neon onboarding via isolated metadata and a loopback-only HTTPS provider."""
import argparse
from contextlib import contextmanager
import http.server
import json
from pathlib import Path
import subprocess
import tempfile
import threading
from urllib.parse import urlsplit,parse_qs

from verify_auth_info import fixture_tls
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_org_read import OWNER,USER,seed
from verify_project_create import snapshot
from verify_roles import rest_call

SECRET='synthetic-neon-key-'
PROVIDER='console.neon.tech'
PATH='/bytebase.v1.InstanceService/DiscoverNeonBranches'


class Provider(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_GET(self):
        assert self.headers['Host']==PROVIDER
        assert self.headers['Accept']=='application/json'
        auth=self.headers['Authorization']
        assert auth.startswith('Bearer '+SECRET)
        case=auth.removeprefix('Bearer '+SECRET)
        route=urlsplit(self.path)
        query=parse_qs(route.query)
        path=route.path.removeprefix('/api/v2')
        self.server.requests.append((case,path))
        status=200
        if case.isdigit():
            status=int(case)
            body=dict(error='private-provider-message')
        elif case=='bad':
            body=dict(project=dict(id='wrong',name='Wrong'))
        elif path=='/users/me/organizations':
            body=dict(organizations=[dict(id='team')])
        elif path=='/projects':
            assert query==dict(limit=['100'],org_id=['team'])
            body=dict(projects=[dict(id='project',name='Demo'),dict(id='denied',name='Hidden')],
                      unavailable_project_ids=['paused'])
        elif path=='/projects/project':
            body=dict(project=dict(id='project',name='Demo'))
        elif path=='/projects/denied/branches':
            status,body=403,{}
        elif path=='/projects/project/branches':
            assert query['limit']==['100'] and query['sort_by']==['created_at'] and query['sort_order']==['asc']
            if case=='cycle':
                body=dict(branches=[],pagination=dict(next='same'))
            elif 'cursor' in query:
                assert query['cursor']==['next /?']
                body=dict(branches=[dict(id='br3',name='Third')])
            else:
                body=dict(branches=[dict(id='br1',name='Main'),dict(id='br2',name='Preview')],
                          pagination=dict(next='next /?'))
        elif case=='target' and path.endswith('/roles/preview/reveal_password'):
            body=dict(password='synthetic-pg-fixture')
        elif path.endswith('/roles/owner/reveal_password'):
            body=dict(password='')
        elif path.startswith('/projects/project/branches/'):
            branch,kind=path.split('/')[-2:]
            assert branch in ('br1','br2','br3','br4','br5')
            if kind=='databases':
                body=dict(databases=[dict(name='postgres' if case=='target' else 'app',owner_name='owner')])
            elif kind=='roles':
                if case=='partial' and branch=='br2':
                    status,body=404,{}
                else:
                    body=dict(roles=[dict(name='owner'),dict(name='reader'),dict(name='preview')] if case=='target' else [dict(name='owner'),dict(name='reader')])
            else:
                assert kind=='endpoints'
                host='ep-pooler.neon.tech' if case=='partial' and branch=='br3' else 'ep.neon.tech'
                body=dict(endpoints=[dict(branch_id=branch,type='read_write',host=host)])
        else:
            raise AssertionError(path)
        data=json.dumps(body).encode()
        self.send_response(status)
        if status==429:
            self.send_header('Retry-After','3')
        if status==302:
            self.send_header('Location','https://console.neon.tech/forbidden')
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class LocalProxy(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_CONNECT(self):
        assert self.path==PROVIDER+':443'
        self.send_response(200)
        self.end_headers()
        self.wfile.flush()
        with self.server.tls.wrap_socket(self.connection,server_side=True) as sock:
            Provider(sock,self.client_address,self.server)


@contextmanager
def provider(root):
    with http.server.ThreadingHTTPServer(('127.0.0.1',0),LocalProxy) as server:
        server.requests=[]
        server.tls=fixture_tls(root,'go',root/'ca.pem',dns_names=[PROVIDER])
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            yield dict(HTTPS_PROXY=f'http://127.0.0.1:{server.server_port}',SSL_CERT_FILE=str(root/'ca.pem')),server.requests
        finally:
            server.shutdown()
            thread.join()


def verify(urls,ports,requests):
    seed(urls)
    records=[]
    def check(label,case='ok',*,parent='projects/alpha',project='project',subject=OWNER,
              rest=False,tokens=None,expect=200,local=False,**options):
        replies=[]
        out=[]
        before=len(requests)
        for i,(url,port) in enumerate(zip(urls,ports)):
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            sql(url,'DELETE FROM audit_log')
            state="SELECT json_agg(i ORDER BY resource_id) FROM instance i"
            old=sql(url,state)
            body=dict(apiKey=SECRET+case,projectId=project)
            if tokens:
                body['pageToken']=tokens[1-i]
            if parent is not None:
                body['parent']=parent
            body.update(options)
            if rest:
                path='/v1/'+(parent+'/' if parent else '')+'instances:discoverNeonBranches'
                reply=rest_call(port,'POST',path,body,headers)
            else:
                reply=call(port,body,'',PATH,headers)
            assert sql(url,state)==old
            audit=snapshot(url)['audit']
            assert SECRET not in json.dumps([audit,reply])
            assert 'private-provider-message' not in json.dumps([audit,reply])
            assert reply['status']==expect,(label,i,reply)
            token=reply['body'].pop('nextPageToken','')
            if token:
                assert 'next /?' not in token
            out.append(token)
            for entry in audit or []:
                if 'response' in entry:
                    assert entry['response'].pop('nextPageToken','')==token
                if 'request' in entry and tokens:
                    assert entry['request'].pop('pageToken','')==tokens[1-i]
            replies.append(dict(reply=reply,audit=audit,more=bool(token)))
        if local:
            assert len(requests)==before,label
        else:
            assert len(requests)>=before+2,label
        assert replies[0]==replies[1],(label,replies)
        records.append(dict(name=label,**replies[0]))
        return out
    check('anonymous',subject='',expect=401,local=True)
    check('permission',subject=USER,parent=None,expect=403,local=True)
    check('violations',apiKey='',pageSize=-1,project='BAD',expect=400,local=True)
    check('newline',apiKey='bad\nkey',expect=400,local=True)
    check('default',parent='projects/default',expect=400,local=True)
    check('missing',parent='projects/missing',expect=404,local=True)
    check('archived',parent='projects/archived',expect=404,local=True)
    check('bad cursor',pageToken='invalid',expect=400,local=True)
    first=check('first',pageSize=1)
    assert all(first)
    check('wrong filter',tokens=first,project='other',expect=400,local=True)
    check('wrong destination',tokens=first,parent=None,expect=400,local=True)
    second=check('cross-server cursor',tokens=first,pageSize=1)
    assert all(second)
    assert not any(check('provider cursor',tokens=second,pageSize=3,rest=True))
    check('partial','partial',pageSize=500)
    branches=records[-1]['reply']['body']['branches']
    assert [b['branchId'] for b in branches]==['br1','br2','br3']
    assert 'discoveryError' not in branches[0]
    assert branches[1]['discoveryError']['details'][0]['reason']=='VENDOR_RESOURCE_NOT_FOUND'
    assert branches[2]['discoveryError']['details'][0]['reason']=='VENDOR_ENDPOINT_UNAVAILABLE'
    check('organizations','partial',project='',parent=None,rest=True)
    failures=records[-1]['reply']['body']['failures']
    assert [f['projectId'] for f in failures]==['paused','denied']
    assert [f['status']['code'] for f in failures]==[14,9]
    for case,status in [('401',400),('403',200),('404',200),('429',429),('503',503),
                        ('bad',500),('cycle',500),('302',200)]:
        check('provider '+case,case,expect=status)
    assert not any(path=='/forbidden' for _,path in requests)
    return records



def verify_import(urls,ports,hits):
    """Every valid resolver path stops before a database dial."""
    sentinel='synthetic-manual-password'
    def entry(branch='br1', **kwargs):
        item=dict(instanceId='import-'+branch, instance=dict(title='Import',environment='environments/not-present'),
                  username='owner',connectionDatabase='app',neonBranch=dict(projectId='project',branchId=branch))
        item.update(kwargs)
        return item
    records=[]
    def check(name,items,*,parent='projects/alpha',subject=OWNER,case='ok',status=200,rest=False,reasons=None):
        replies=[]
        paths=[]
        for url,port in zip(urls,ports):
            before=len(hits)
            sql(url,'DELETE FROM audit_log')
            state='SELECT json_agg(i ORDER BY resource_id) FROM instance i'
            old=sql(url,state)
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            body=dict(imports=items)
            if parent is not None:
                body['parent']=parent
            if case is not None:
                body['neonCredential']=dict(apiKey=SECRET+case)
            if rest:
                path='/v1/'+(parent+'/' if parent else '')+'instances:import'
                reply=rest_call(port,'POST',path,body,headers)
            else:
                reply=call(port,body,'','/bytebase.v1.InstanceService/ImportInstances',headers)
            assert old==sql(url,state),name
            audit=snapshot(url)['audit']
            for secret in (sentinel,SECRET,'private-provider-message'):
                assert secret not in json.dumps([audit,reply]),name
                assert secret not in sql(url,'SELECT payload FROM audit_log'),name
            assert reply['status']==status,(name,reply)
            if status!=200:
                assert len(hits)==before,name
            else:
                failures=[item['failure'] for item in reply['body']['results']]
                assert all(f['creationOutcome']=='NOT_CREATED' for f in failures)
                assert [f['status']['details'][0]['reason'] for f in failures]==reasons,(name,failures)
            paths.append(sorted(path for _,path in hits[before:]))
            replies.append(dict(reply=reply,audit=audit))
        assert paths[0]==paths[1],(name,paths)
        assert replies[0]==replies[1],(name,replies)
        records.append(dict(name=name,requests=len(paths[0]),**replies[0]))
    check('anonymous',[entry()],subject='',status=401)
    check('unauthorized',[entry()],subject=USER,parent=None,status=403)
    check('no credential',[entry()],case=None,status=400)
    check('no entries',[],status=400)
    check('batch cap',[entry()]*21,status=400)
    check('overlapping IDs and sources',[entry()]*3,status=400)
    check('field order',[{},entry(instanceId='INVALID',password='',username='',connectionDatabase='',
          instance=dict(title=' ',engine='POSTGRES',vendor='NEON',dataSources=[dict(password=sentinel)]))],status=400)
    check('credential newline',[entry()],case='bad\nkey',status=400)
    check('invalid source',[entry(neonBranch=dict(projectId='BAD'))],status=400)
    check('default destination',[entry()],parent='projects/default',status=400)
    check('missing destination',[entry()],parent='projects/missing',status=404)
    check('archived destination',[entry()],parent='projects/archived',status=404)
    check('REST workspace',[entry(connectionDatabase='missing')],parent=None,rest=True,reasons=['VENDOR_DATABASE_NOT_FOUND'])
    check('REST project',[entry(username='missing')],rest=True,reasons=['VENDOR_USER_NOT_FOUND'])
    check('manual password',[entry(password=sentinel)],reasons=['INSTANCE_SETTINGS_INVALID'])
    check('provider password',[entry()],reasons=['VENDOR_PASSWORD_REQUIRED'])
    check('ordered mixed results',[entry('br1',username='missing'),entry('br2'),entry('br3'),entry('br4',connectionDatabase='missing'),entry('br5',password=sentinel)],case='partial',
          reasons=['VENDOR_USER_NOT_FOUND','VENDOR_RESOURCE_NOT_FOUND','VENDOR_ENDPOINT_UNAVAILABLE','VENDOR_DATABASE_NOT_FOUND','INSTANCE_SETTINGS_INVALID'])
    for code,reason in [('401','CREDENTIAL_INVALID'),('403','ACCESS_DENIED'),('429','RATE_LIMITED'),('500','UNAVAILABLE')]:
        check('upstream '+code,[entry()],case=code,reasons=['VENDOR_'+reason])
    return records


def main():
    parser=argparse.ArgumentParser()
    for name in ('source','binary','go-binary'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    src=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=src,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=src,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-neon-') as tmp:
        root=Path(tmp)
        with provider(root) as (env,hits), servers(root,args.go_binary.resolve(),args.binary.resolve(),
                                                   prefix='neon',fixture_env=env) as (urls,go,rust):
            cases=verify(urls,[go,rust],hits)
            cases.extend(verify_import(urls,[go,rust],hits))
            desc=auth_descriptor(src,'go',root)
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/instance-create.mjs',
                f'http://127.0.0.1:{go}',f'http://127.0.0.1:{rust}',desc,'neon'],input=jwt(OWNER),text=True))
            assert len(web)==8
            for url in urls:
                assert SECRET not in sql(url,'SELECT payload FROM audit_log')
    for log in Path('benchmarks/results').glob('neon-*.log'):
        assert SECRET not in log.read_text()
    summary=dict(source=PIN,cases=len(cases),web_calls=len(web),status='passed',services_cleaned=True)
    Path('benchmarks/results/neon-cases.json').write_text(json.dumps(dict(summary=summary,cases=cases,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
