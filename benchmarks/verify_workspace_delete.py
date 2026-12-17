#!/usr/bin/env python3
"""Compare SaaS deletion, switching and session clearing on disposable servers."""
import argparse
import http.client
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import parse_qsl,urlsplit
from threading import Thread
from verify_project_delivery import binaries
from verify_workspace_leave import setup, state, TARGET, NAME
import json
from pathlib import Path
import subprocess
import tempfile
import time

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor
from verify_refresh import rows, normalized
from verify_switch import claims, HASH, OLD, ORIGIN, EXPIRY

METHOD='/bytebase.v1.WorkspaceService/DeleteWorkspace'


def reset(urls,other=True):
    setup(urls,other=other)
    for url in urls:
        sql(url,"UPDATE workspace SET deleted=false WHERE resource_id='ws-a'")


def delete(port,name,headers,rest):
    if not rest:
        return call(port,dict(name=name),ORIGIN,METHOD,headers)
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
    try:
        conn.request('DELETE','/v1/'+name,headers={'Origin':ORIGIN,**headers})
        r=conn.getresponse()
        return dict(status=r.status,body=json.loads(r.read()),cookies=r.headers.get_all('Set-Cookie',[]))
    finally:
        conn.close()


def verify(urls,ports,saas):
    for url in urls:
        sql(url,"""INSERT INTO workspace(resource_id) VALUES ('ws-b');
            INSERT INTO setting(workspace,name,value) VALUES ('ws-b','SYSTEM','{}'),('ws-b','WORKSPACE_PROFILE','{}');
            INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
              ('ws-b','WORKSPACE','workspaces/ws-b','IAM','{}');
            INSERT INTO user_group(id,workspace,name,payload) VALUES ('team','ws-a','source','{}'),('other','ws-b','target','{}')""")
    records=[]
    def compare(label,status,name=NAME,*,other=True,rest=False,owner='',subject='a@example.com',trigger=''):
        reset(urls,other)
        results=[]
        for url,port in zip(urls,ports):
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            if owner:
                headers['Cookie']='refresh-token='+OLD
                if owner!='missing':
                    sql(url,f"INSERT INTO web_refresh_token(token_hash,user_email,expires_at) VALUES ('{HASH}','{owner}',to_timestamp({EXPIRY}))")
            if trigger:
                sql(url,f'CREATE TRIGGER fail_leave BEFORE UPDATE ON {trigger} FOR EACH ROW EXECUTE FUNCTION reject_leave()')
            before_state=state(url)['members']
            before=time.time()
            reply=delete(port,name,headers,rest)
            after=time.time()
            if trigger:
                sql(url,'DROP TRIGGER fail_leave ON '+trigger)
            assert reply['status']==status,(label,reply['status'],reply['body'].get('message'))
            data=state(url)
            sessions=rows(url)
            if status==200 and name==NAME and other:
                assert reply['body']['user']['workspace']==TARGET
                if owner:
                    check=normalized(dict(reply,before=before,after=after),sessions,ORIGIN,EXPIRY)
                    reply,sessions=check['response'],check['state']
                    access=reply['claims']
                else:
                    access=claims(reply['body'].pop('token'),before,after)
                    reply['claims']=access
                assert access['workspace_id']=='ws-b'
            elif status==200 and name==NAME:
                assert len(reply['cookies'])==2 and not sessions
            for key in ['policies','groups']:
                assert data['members'][key]==before_state[key]
            deleted=sql(url,"SELECT deleted FROM workspace WHERE resource_id='ws-a'")
            assert deleted==('t' if status==200 or owner in ('missing','b@example.com') else 'f'),label
            assert sql(url,"SELECT deleted FROM workspace WHERE resource_id='ws-b'")=='f'
            results.append((reply,data,sessions))
        assert results[0]==results[1],(label,results)
        records.append(dict(label=label,status=status,saas=saas))
    compare('anonymous',401,subject='')
    compare('denied',403,subject='robot@service.bytebase.com')
    compare('foreign',403 if saas else 400,TARGET)
    compare('wildcard',403 if saas else 400,'workspaces/-')
    compare('missing',400,'')
    if not saas:
        compare('self hosted',400)
        compare('self hosted REST',400,rest=True)
        return records
    compare('bad prefix',400,'other/ws-a')
    compare('native switch',200)
    compare('REST',200,rest=True)
    compare('web switch',200,owner='a@example.com')
    compare('unknown session',401,owner='missing')
    compare('wrong session',401,owner='b@example.com')
    compare('no workspace left',200,other=False)
    compare('clear refresh',200,other=False,owner='a@example.com')
    for url in urls:
        sql(url,"""CREATE FUNCTION reject_leave() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'fixture failure'; END $$;
            INSERT INTO subscription(workspace,payload) VALUES ('ws-a','{"plan":"TEAM"}')""")
    compare('local subscription',200)
    compare('failed write',500,trigger='workspace')
    return records


class Stripe(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def respond(self):
        u=urlsplit(self.path)
        data=self.rfile.read(int(self.headers.get('Content-Length',0)))
        if self.headers.get('Transfer-Encoding')=='chunked':
            while length:=int(self.rfile.readline(),16):
                data+=self.rfile.read(length)
                assert self.rfile.readline()==b'\r\n'
            self.rfile.readline()
        params=dict(parse_qsl(u.query))
        params.update(parse_qsl(data.decode()))
        assert self.headers.get('Stripe-Version')=='2026-11-18.endive'
        assert self.headers.get('Authorization')=='Bearer synthetic-local'
        self.server.calls.append((self.command,u.path,params))
        case=self.server.case
        status=200
        if u.path=='/v1/subscriptions/sub_fixture':
            body=dict(id='sub_fixture',object='subscription',customer=dict(id='cus_fixture',object='customer'))
            if case=='cancel failure':status=400
        elif u.path=='/v1/invoices':
            amount=-99 if case=='small credit' else -350
            lines=[dict(amount=amount,period=dict(start=1,end=2)),dict(amount=30)]
            body=dict(object='list',has_more=False,data=[dict(id='in_fixture',object='invoice',lines=dict(data=lines))])
        elif u.path=='/v1/charges':
            more='starting_after' not in params
            items=[dict(id='ch_skip',paid=False,amount=999),dict(id='ch_one',paid=True,amount=200,amount_refunded=50)] if more else [
                dict(id='ch_two',paid=True,amount=500,amount_refunded=0)]
            body=dict(object='list',has_more=more,data=items,url='/v1/charges')
        elif u.path=='/v1/refunds':
            body=dict(id='re_fixture',object='refund',amount=int(params['amount']))
            if case=='partial failure' and params['charge']=='ch_one':status=400
            if case=='ambiguous':
                assert self.headers.get('Idempotency-Key')
                body={}
        else:
            raise AssertionError(u.path)
        if status!=200:
            body=dict(error=dict(type='invalid_request_error',message='fixture error'))
        data=json.dumps(body).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST=do_GET=do_DELETE=respond


def billing(root,source):
    go,rust=binaries(root,source,'stripe_transport.go')
    with ThreadingHTTPServer(('127.0.0.1',0),Stripe) as sink:
        thread=Thread(target=sink.serve_forever)
        thread.start()
        try:
            env=dict(BB_STRIPE_FIXTURE_PORT=str(sink.server_port),STRIPE_API_SECRET='synthetic-local',STRIPE_WEBHOOK_SECRET='fixture')
            data=root/'billing'
            data.mkdir()
            with servers(data,go,rust,saas=True,prefix='stripe',fixture_env=env) as (urls,p,q):
                for url in urls:
                    sql(url,"""INSERT INTO subscription(workspace,payload) VALUES
                        ('ws-a','{"stripeSubscriptionId":"sub_fixture","stripeCustomerId":"cus_fixture"}')""")
                results=[]
                for case,amounts in [('cancel failure',[]),('small credit',[]),('split refund',['150','200']),('partial failure',['150','350'])]:
                    reset(urls)
                    sink.case=case
                    both=[]
                    for url,port in zip(urls,[p,q]):
                        sink.calls=[]
                        reply=delete(port,NAME,{'Authorization':'Bearer '+jwt()},False)
                        assert reply['status']==200 and len(reply['cookies'])==2,case
                        assert sql(url,"SELECT deleted FROM workspace WHERE resource_id='ws-a'")=='t'
                        assert sink.calls and sink.calls[0][0]=='DELETE',(case,sink.calls)
                        assert [params['amount'] for method,_,params in sink.calls if method=='POST']==amounts,(case,sink.calls)
                        both.append((reply,sink.calls,state(url)))
                    assert both[0]==both[1],(case,both)
                    results.append(dict(label=case,calls=len(sink.calls),refund_attempts=amounts))
                # Rust stops if the first refund cannot be confirmed.
                reset(urls)
                sink.case='ambiguous'
                sink.calls=[]
                reply=delete(q,NAME,{'Authorization':'Bearer '+jwt()},False)
                assert reply['status']==200
                assert [params['amount'] for method,_,params in sink.calls if method=='POST']==['150']
                return results
        finally:
            sink.shutdown()
            thread.join()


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
    with tempfile.TemporaryDirectory(prefix='bb-delete-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)

        desc=auth_descriptor(source,args.go,root)
        records=[]
        web=[]
        for saas in [False,True]:
            data=root/str(saas)
            data.mkdir()
            with servers(data,go,args.binary.resolve(),prefix='workspace-delete-'+str(saas),saas=saas) as (urls,port,rust):
                records.extend(verify(urls,[port,rust],saas))
                if not saas:continue
                for codec in ['json','binary']:
                    reset(urls)
                    results=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/workspace-delete.mjs',
                        f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust}',desc,codec],input=jwt(),text=True))
                    assert state(urls[0])==state(urls[1])
                    web.extend(dict(saas=saas,**result) for result in results)
        fixture=root/'fixture'
        fixture.mkdir()
        stripe=billing(fixture,source)
    summary=dict(rust_ambiguous_refund_checks=1,stripe_cases=len(stripe),web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/workspace-delete-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web,stripe=stripe),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
