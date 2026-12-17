#!/usr/bin/env python3
"""Synthetic LDAP directory for comparing the real Login implementations."""
import io
import json
from pathlib import Path
from socketserver import BaseRequestHandler
import ssl
import tempfile
import time

from verify_auth_info import fixture_tls
from verify_login import call, observe, sql
from verify_oauth_login import run

SERVICE='cn=service,dc=fixture'
SECRET='fixture-bind-password'
PASSWORD='synthetic-user-password'
DN='cn=Alice,dc=fixture'


def tlv(tag,data):
    size=len(data)
    length=bytes([size]) if size<128 else b'\x82'+size.to_bytes(2,'big')
    return bytes([tag])+length+data


def octets(value):
    return tlv(4,value.encode())


def read(stream,expected=None):
    tag=stream.read(1)[0]
    assert expected is None or tag==expected,(tag,expected)
    size=stream.read(1)[0]
    if size>=128:size=int.from_bytes(stream.read(size-128),'big')
    data=stream.read(size)
    assert len(data)==size
    return tag,data


class Directory(BaseRequestHandler):
    def handle(self):
        server=self.server
        conn=self.request
        conn.settimeout(5)
        mode=server.mode
        def receive(op):
            outer=io.BytesIO(read(stream,0x30)[1])
            msg=read(outer,2)[1]
            return msg,io.BytesIO(read(outer,op)[1])
        def send(tag,payload):
            conn.sendall(tlv(0x30,tlv(2,msg)+tlv(tag,payload)))
        def result(tag,code=0):
            send(tag,tlv(10,bytes([code]))+octets('')+octets('fixture' if code else ''))
        try:
            if server.protocol=='START_TLS':
                stream=conn.makefile('rb')
                msg,data=receive(0x77)
                assert read(data,0x80)[1]==b'1.3.6.1.4.1.1466.20037'
                server.events.append('upgrade')
                result(0x78)
                stream.close()
            if server.protocol:
                server.events.append('tls')
                conn=server.tls.wrap_socket(conn,server_side=True)
            stream=conn.makefile('rb')
            msg,data=receive(0x60)
            assert read(data,2)[1]==b'\x03'
            assert read(data,4)[1]==SERVICE.encode() and read(data,0x80)[1]==SECRET.encode()
            server.events.append('service')
            if mode=='service-fault':
                result(0x61,49)
                return
            result(0x61)
            if mode=='connect-only':return
            msg,data=receive(0x63)
            assert read(data,4)[1]==b'dc=fixture'
            assert read(data,10)[1]==b'\x02'
            for tag in [10,2,2,1]:read(data,tag)
            assert read(data,0xa3)[1]==octets('uid')+octets(server.username)
            attrs=['dn','mail','cn','phone']
            if mode=='mapping':attrs.insert(0,'*')
            assert read(data,0x30)[1]==b''.join(map(octets,attrs))
            server.events.append('search')
            if mode=='search-fault':
                result(0x65,32)
                return
            count=0 if mode=='none' else 2 if mode=='many' else 1
            for i in range(count):
                email='b' if mode=='domain' else '' if mode=='missing' else 'A@EXAMPLE.COM'
                if mode.startswith('new-'):email=server.username+'@example.com'
                fields=[('mail',email),('cn','Alice'),('phone','local' if mode=='new-local' else '+14155552671')]
                attrs=b''.join(tlv(0x30,octets(k)+tlv(0x31,octets(v))) for k,v in fields)
                send(0x64,octets(DN)+tlv(0x30,attrs))
            result(0x65)
            if count!=1 or mode=='empty':return
            msg,data=receive(0x60)
            assert read(data,2)[1]==b'\x03' and read(data,4)[1]==DN.encode()
            assert read(data,0x80)[1]==PASSWORD.encode()
            server.events.append('user')
            result(0x61,49 if mode=='rejected' else 52 if mode=='unavailable' else 0)
        except ssl.SSLError:
            if mode!='untrusted':raise
        finally:
            conn.close()


def verify(urls,go_port,rust_port,server,saas):
    def mutate(statement):
        for url in urls:sql(url,statement)
    mutate("""UPDATE setting SET value='{"externalUrl":"https://workspace.example"}' WHERE name='WORKSPACE_PROFILE'""")
    records=[]
    attempts={}
    ids={'go':{},'rust':{}}
    def compare(mode,status,username='Alice',provider='corp',protocol=''):
        server.mode=mode
        server.username=username
        server.protocol=protocol
        config=dict(host='127.0.0.1',port=server.server_port,bindDn=SERVICE,bindPassword=SECRET,
                    baseDn='dc=fixture',userFilter='(uid=%s)',fieldMapping=dict(identifier='mail',displayName='cn',phone='phone'))
        if mode=='config':config.pop('bindDn')
        if protocol:config.update(securityProtocol=protocol,skipTlsVerify=mode!='untrusted')
        scope='NULL' if saas else "'ws-a'"
        mutate(f"""DELETE FROM audit_log; DELETE FROM web_refresh_token; DELETE FROM idp;
          UPDATE principal SET profile='{{}}';
          INSERT INTO idp(resource_id,workspace,name,domain,type,config)
          VALUES ('{provider}',{scope},'Fixture','login.example.com','LDAP','{json.dumps(config)}')""")
        request=dict(idpName='idps/'+provider,email=username,password='' if mode=='empty' else PASSWORD,web=True)
        identity=provider+':'+username
        events=[]
        if mode not in ['config','locked']:
            attempts[identity]=attempts.get(identity,0)+1
            if protocol=='START_TLS':events.append('upgrade')
            if protocol:events.append('tls')
            if mode!='untrusted':events.append('service')
            if mode not in ('service-fault','untrusted'):events.append('search')
            if mode not in ('untrusted','service-fault','search-fault','many','none','empty'):events.append('user')
            if status==200 or mode=='missing':del attempts[identity]
        values=[]
        record=dict(name=mode,protocol=protocol)
        for side,port,url in zip(['go','rust'],[go_port,rust_port],urls):
            server.events=[]
            start=time.time()
            response=call(port,request,'https://dashboard.example')
            end=time.time()
            assert response['status']==status,(side,mode,response['body'],server.events)
            assert server.events==events,(side,mode,server.events,events)
            ws='ws-a'
            if saas:
                ws=response['body']['user']['workspace'].split('/')[1]
                assert len(ws)==16 and ws not in ids[side]
                ids[side][ws]=mode
                user=response['body']['user']
                assert user['title']=='Alice' and user.get('phone','')==('' if mode=='new-local' else '+14155552671')
            raw,value=observe(url,response,request,'https://dashboard.example',start,end,workspace=ws)
            for actual,alias in ids[side].items():
                value=json.loads(json.dumps(value).replace(actual,alias))
            assert all(x not in json.dumps(raw['state']['audit']) for x in (SECRET,PASSWORD))
            assert sorted(raw['state']['attempts'] or [])==sorted([k,'PASSWORD',v] for k,v in attempts.items()),(mode,raw['state']['attempts'],attempts)
            if saas:assert value['claims']['sub']==username.lower()+'@example.com'
            elif status==200:assert value['claims']['sub']==('b@example.com' if mode=='domain' else 'a@example.com')
            else:assert not raw['sessions']
            record[side]=dict(events=server.events,observed=raw)
            if mode=='untrusted':
                message=value['response']['body']['message']
                assert ('certificate' if side=='go' else 'directory connection failed') in message,message
                audit=value['state']['audit'][0]['payload']['status']
                assert audit['message']==message
                audit['message']=mode
                value['response']['body']['message']=mode
            values.append(value)
        left,right=values
        assert left==right,(mode,{k:[left.get(k),right.get(k)] for k in left if left[k]!=right.get(k)})
        records.append(record)
    if saas:
        compare('new-global',200,'First',protocol='LDAPS')
        compare('new-local',200,'Second',protocol='START_TLS')
        return records
    compare('config',500)
    compare('success',200)
    compare('domain',200,'Bob')
    compare('special',200,'Team (A)*')
    compare('none',401)
    compare('many',500)
    compare('empty',500)
    compare('missing',400)
    compare('service-fault',500)
    compare('search-fault',500)
    compare('unavailable',500)
    compare('reset',200)
    for protocol in ['START_TLS','LDAPS']:
        compare('untrusted',500,protocol=protocol)
        compare('secure',200,protocol=protocol)
    for _ in range(5):compare('rejected',401)
    compare('locked',429)
    compare('case',200,'alice')
    compare('provider',200,provider='other')
    compare('locked',429)
    mutate("UPDATE login_attempt SET last_attempt_at=now()-interval '11 minutes'")
    compare('expired',200)
    return records


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        tls=fixture_tls(Path(tmp),'go')
        def cases(urls,go_port,rust_port,server,saas):
            server.tls=tls
            return verify(urls,go_port,rust_port,server,saas)
        run(Directory,cases,'ldap',[False,True])
