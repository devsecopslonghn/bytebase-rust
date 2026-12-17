#!/usr/bin/env python3
"""Compare Redis standalone discovery and schema projections on isolated loopback targets."""
import argparse
import base64
import hashlib
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from run_go_baseline import free_port
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import SECRET, auth_descriptor
from verify_org_read import OWNER, USER
from verify_database_catalog import seed
from verify_project_create import snapshot
from verify_roles import rest_call


@contextmanager
def target(root, prefix, *, tls=False):
    port = str(free_port())
    server = next(p for p in (prefix/'bin/redis-server',prefix/'bin/valkey-server') if p.is_file())
    cli = server.with_name(server.name.replace('server','cli'))
    env = dict(PATH=os.environ['PATH'], HOME=str(root), LD_LIBRARY_PATH=str(prefix/'lib/x86_64-linux-gnu'))
    tls_args=[]
    listen='port '+port
    if tls:
        subprocess.run(['go','run',Path(__file__).parent/'fixtures/pg-tls/main.go',root],check=True)
        tls_args=['--tls','--cacert',root/'ca.pem','--cert',root/'client.crt','--key',root/'client.key']
        listen=f'''port 0
tls-port {port}
tls-cert-file server.crt
tls-key-file server.key
tls-ca-cert-file ca.pem
tls-auth-clients yes'''
    config = root/'redis.conf'
    config.write_text(f'''bind 127.0.0.1
{listen}
databases 4
save ""
appendonly no
user default off
user preview on >synthetic-cache +ping +client|setname +info +config|get +select +get +mget +exists +strlen +hget +hmget +hlen +hexists +hstrlen +llen +lindex +scard +sismember +zcard +zscore +lrange +zrange +zrevrange +zrank +zrevrank +ttl +pttl +type ~fixture ~absent ~hash ~queue ~members ~scores
user limited on >synthetic-cache +ping +client|setname +info +select
user no_ping on >synthetic-cache +client|setname +info +select
user unnamed on >synthetic-cache +ping +info +select
user migration on >synthetic-cache +ping +multi +exec +discard +client|setname +info +config|get +select +get +set +hget +hset +incr +decr +exists +del +rpush +sadd ~fixture ~absent ~hash ~queue ~members
user seed on >synthetic-cache +ping +select +get +set +hset +hget +llen +scard +rpush +sadd +zadd ~fixture ~hash ~queue ~members ~scores
''')
    with (root/'target.log').open('w') as log:
        proc = subprocess.Popen([server,config],cwd=root,env=env,stdout=log,stderr=log)
        try:
            def run(*args):
                return subprocess.run([cli,*tls_args,'-h','127.0.0.1','-p',port,'--user','seed',*args],
                    env=dict(env,REDISCLI_AUTH='synthetic-cache'),stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,timeout=3,text=True).stdout.strip()
            for _ in range(100):
                assert proc.poll() is None, 'disposable Redis failed to start'
                if run('PING')=='PONG':
                    break
                time.sleep(.05)
            else:
                raise TimeoutError('Redis startup')
            yield port,run
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise


def verify(root, source, urls, ports, number, run):
    seed(urls)
    records=[]
    local='projects/alpha/instances/local'
    shared='instances/shared'
    admin=dict(id='admin',type='ADMIN',host='127.0.0.1',port=number,username='preview')
    secret=base64.b64encode(bytes(b^SECRET.encode()[i%len(SECRET)] for i,b in enumerate(b'synthetic-cache'))).decode()
    stored=dict(engine='REDIS',dataSources=[dict(admin,authenticationType='PASSWORD',obfuscatedPassword=secret)])
    for url in urls:
        sql(url,"UPDATE instance SET metadata=$v$"+json.dumps(stored)+"$v$ WHERE resource_id IN ('local','shared')")
    def compare(label,name=local,actor=OWNER,inline=None,rest=False,method='InstanceService/ListInstanceDatabase',expect=None):
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            headers={'Authorization':'Bearer '+jwt(actor)} if actor else {}
            req=dict(name=name)
            if inline:
                req['instance']=dict(engine='REDIS',dataSources=[dict(admin,password='synthetic-cache',username=inline)])
            if rest:
                reply=rest_call(port,'POST','/v1/'+name+':databases',dict(instance=req['instance']),headers)
            else:
                reply=call(port,req,'','/bytebase.v1.'+method,headers)
            state=json.loads(sql(url,"""SELECT json_build_object(
                'version',(SELECT metadata->>'version' FROM instance WHERE resource_id='local'),
                'rows',(SELECT json_agg(json_build_array(name,deleted,project) ORDER BY name) FROM db WHERE instance='local'),
                'changes',(SELECT count(*) FROM changelog),
                'history',(SELECT count(*) FROM sync_history))"""))
            assert json.loads(sql(url,"SELECT metadata->'dataSources' FROM instance WHERE resource_id='local'"))==stored['dataSources']
            answers.append(dict(reply=reply,state=state,audit=snapshot(url)['audit']))
        assert 'synthetic-cache' not in json.dumps(answers) and secret not in json.dumps(answers)
        assert answers[0]==answers[1],(label,answers)
        result=answers[0]
        if expect is not None:
            assert result['reply']['status']==200 and result['reply']['body']['databases']==expect,result
        records.append(dict(label=label,**json.loads(json.dumps(result).replace('"'+number+'"','"<port>"'))))
        return result
    all_dbs=list('0123')
    assert compare('anonymous',actor=None)['reply']['status']==401
    assert compare('outside','instances/foreign')['reply']['status']!=200
    assert compare('denied',shared,USER,inline='preview')['reply']['status']==403
    assert compare('client name denied',inline='unnamed')['reply']['status']==500
    compare('stored',expect=all_dbs)
    compare('shared',shared,expect=all_dbs)
    compare('inline',inline='preview',expect=all_dbs)
    compare('REST',inline='preview',rest=True,expect=all_dbs)
    compare('empty keyspace',inline='limited',expect=['0'])
    for n in ['1','3']:
        assert run('-n',n,'SET','fixture','synthetic')=='OK'
    compare('keyspace',inline='limited',expect=['1','3'])
    desc=auth_descriptor(source,'go',root)
    web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/pg-preview.mjs',
        f'http://127.0.0.1:{ports[0]}',f'http://127.0.0.1:{ports[1]}',desc,'REDIS'],input=jwt(OWNER),text=True))
    for url in urls:
        sql(url,"""UPDATE instance SET metadata=metadata||'{"syncDatabases":{"databases":["1","3"]}}' WHERE resource_id='local'""")
    for label in ('discover','repeat'):
        result=compare(label,method='InstanceService/SyncInstance')
        assert result['reply']['status']==200 and result['state']['version'],result
        assert result['state']['rows']==[['1',False,'alpha'],['3',False,'alpha'],['demo',True,'alpha']],result
    for n in ['1','3']:
        result=compare('sync '+n,local+'/databases/'+n,method='DatabaseService/SyncDatabase')
        assert result['reply']['status']==200,result
        projected=[json.loads(sql(url,f"""SELECT json_build_array(metadata,raw_dump,synced_at IS NOT NULL)
                    FROM db_schema WHERE instance='local' AND db_name='{n}'""")) for url in urls]
        assert projected[0]==projected[1]==[dict(name=n),'',True],projected
        records[-1]['schema']=projected[0]
    query_cases,query_web=editor(ports,urls,desc,run)
    records.extend(query_cases)
    web.extend(query_web)
    records.extend(connection_changes(urls,ports,number))
    return records,web



def export_grants(urls,ports,name):
    from verify_sql_query import compare_export
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    statement='HGET hash city'
    payload=dict(query=statement,queryHash=hashlib.sha256(statement.encode()).hexdigest(),
                 targets=[name+'1'],export=False)
    mutate("""UPDATE policy SET payload=jsonb_set(payload,'{bindings,0,role}','"roles/projectViewer"')
                 WHERE resource='projects/alpha' AND type='IAM';
              UPDATE project SET setting=jsonb_set(setting,'{allowJustInTimeAccess}','true')
                 WHERE resource_id='alpha' AND workspace='ws-a'""")
    mutate(f"""INSERT INTO access_grant(id,project,creator,status,expire_time,created_at,payload)
               VALUES ('redis-viewer','alpha','{USER}','ACTIVE','2099-01-01','2025-01-01',
                       $g${json.dumps(payload)}$g$)""")
    records=[]
    def check(label,n='1',query=statement,allowed=False):
        obs=compare_export(label,urls,ports,name=name+n,statement=query,subject=USER)
        assert len(obs['audit'])==len(obs['history'])==1,obs
        if allowed:
            assert obs['reply']['status']==200,obs
            grant='projects/alpha/accessGrants/redis-viewer'
            assert obs['reply']['body']['appliedAccessGrant']==grant
            assert obs['audit'][0]['response']['appliedAccessGrant']==grant
        else:
            assert obs['reply']['status']==403 and obs['audit'][0]['severity']=='WARNING',obs
        records.append(obs)
    check('read-only grant')
    mutate("""UPDATE access_grant SET payload=jsonb_set(payload,'{export}','true')
              WHERE id='redis-viewer'""")
    check('export enabled',allowed=True)
    check('other database',n='3')
    check('other field',query='HGET hash empty')
    mutate("UPDATE access_grant SET status='REVOKED' WHERE id='redis-viewer'")
    check('revoked')
    window='LRANGE queue 0 1'
    payload.update(query=window,queryHash=hashlib.sha256(window.encode()).hexdigest(),export=True)
    mutate("UPDATE access_grant SET status='ACTIVE',payload=$g$"+json.dumps(payload)+"$g$ WHERE id='redis-viewer'")
    check('list window grant',query=window,allowed=True)
    check('different window',query='LRANGE queue 0 2')
    check('different window database',n='3',query=window)
    mutate("UPDATE access_grant SET status='REVOKED' WHERE id='redis-viewer'")
    check('window revoked',query=window)
    mutate("""UPDATE policy SET payload=jsonb_set(payload,'{bindings,0,role}','"roles/projectOwner"')
                 WHERE resource='projects/alpha' AND type='IAM';
              UPDATE project SET setting=setting-'allowJustInTimeAccess'
                 WHERE resource_id='alpha' AND workspace='ws-a'""")
    return records


def editor(ports,urls,desc,run):
    from verify_sql_query import checked, invoke, compare_export
    assert run('-n','3','SET','fixture','database-three')=='OK'
    assert run('-n','1','HSET','hash','city','Đà Nẵng','empty','')=='2'
    assert run('-n','1','HSET','hash','họ tên','Nguyễn An','two words','space','','blank')=='3'
    assert run('-n','1','RPUSH','queue','one','two')=='2'
    assert run('-n','1','SADD','members','one','two')=='2'
    assert run('-n','1','ZADD','scores','1.25','one','2','two')=='2'
    name='projects/alpha/instances/local/databases/'
    records=[]
    for label,n,statement,count,options in [
        ('quoted hash','1',"HMGET hash 'họ tên' \"two words\" ''",3,{}),
        ('hex field','1',r'HGET hash "two\x20words"',1,dict(rest=True)),
        ('escaped field','1',r'HGET hash two\ words',1,dict(subject=USER)),
        ('quoted key','1',"get 'fixture'",1,{}),
        ('quoted batch','1',"HGET hash 'họ tên'\nGET \"fixture\"",1,{}),
        ('quoted anonymous','1',"GET 'fixture'",0,dict(subject=None)),
        ('single','1','GET fixture',1,{}),
        ('REST other database','3','GET fixture',1,dict(rest=True)),
        ('missing','1','GET absent',1,{}),
        ('integer','1','STRLEN fixture',1,{}),
        ('array','1','MGET fixture absent',2,{}),
        ('Redis limit','1','MGET fixture absent',2,dict(limit=1)),
        ('batch','1','EXISTS absent\nGET fixture',1,{}),
        ('hash fields','1','HMGET hash city absent empty city',4,dict(limit=1)),
        ('hash on another database','3','HGET hash city',1,dict(rest=True)),
        ('hash lengths','1','HLEN hash\nHSTRLEN hash city\nHEXISTS hash empty',1,{}),
        ('list','1','LLEN queue\nLINDEX queue -1\nLINDEX queue 3',1,{}),
        ('set','1','SCARD members\nSISMEMBER members one\nSISMEMBER members nobody',1,{}),
        ('list window','1','LRANGE queue 0 15',2,dict(limit=1)),
        ('list tail','1','LRANGE queue -1 -1',1,dict(rest=True)),
        ('sorted window','1','ZRANGE scores -2 -1',2,{}),
        ('sorted descending','1','ZREVRANGE scores 0 1',2,dict(subject=USER)),
        ('rank','1','ZRANK scores one\nZREVRANK scores one\nZRANK scores absent',1,{}),
        ('expiry','1','TTL fixture\nPTTL absent',1,{}),
        ('key types','1','TYPE fixture\nTYPE queue\nTYPE absent\nTYPE scores',1,{}),
        ('window anonymous','1','LRANGE queue 0 1',0,dict(subject=None)),
        ('scores','1','ZCARD scores\nZSCORE scores one\nZSCORE scores absent',1,{}),
        ('field member','1','HGET hash city',1,dict(subject=USER)),
        ('hash anonymous','1','HGET hash city',0,dict(subject=None)),
        ('member','1','GET fixture',1,dict(subject=USER)),
        ('anonymous','1','GET fixture',0,dict(subject=None)),
        ('unavailable source','1','GET fixture',0,dict(dataSourceId='unknown')),
    ]:
        pair=[invoke(url,port,name=name+n,statement=statement,**options)
              for url,port in zip(urls,ports)]
        assert pair[0]['reply']['status']==pair[1]['reply']['status'],(label,pair)
        if count:
            assert all(len(o['reply']['body']['results'][0].get('rows',[]))==count for o in pair),(label,pair)
        pair=[checked(obs,count) for obs in pair]
        assert pair[0]==pair[1],(label,pair)
        assert (pair[0]['reply']['status']==200)==bool(count),(label,pair)
        if label=='quoted hash':
            values=[row['values'][1]['stringValue'] for row in pair[0]['reply']['body']['results'][0]['rows']]
            assert values==['Nguyễn An','space','blank'],pair
        if label=='REST other database':
            assert pair[0]['reply']['body']['results'][0]['rows'][0]['values'][1]==dict(stringValue='database-three')
        records.append(dict(name=label,**pair[0]))
    for stmt in ('LRANGE queue 4 5','ZRANGE absent 0 1','ZREVRANGE scores -9 -8'):
        pair=[checked(invoke(url,port,name=name+'1',statement=stmt),0) for url,port in zip(urls,ports)]
        assert pair[0]==pair[1] and pair[0]['reply']['status']==200,(stmt,pair)
        records.append(dict(name='empty '+stmt,**pair[0]))
    for label,n,statement,fmt,status,options in [
        ('quoted fields','1',"HMGET hash 'họ tên' 'two words' ''",'JSON',200,dict(rest=True)),
        ('escaped field','1',r'HGET hash two\ words','CSV',200,dict(subject=USER)),
        ('descending','1','ZREVRANGE scores 0 1','JSON',200,dict(rest=True)),
        ('tail','1','LRANGE queue -2 -1','CSV',200,{}),
        ('score workbook','1','ZRANGE scores 0 2','XLSX',200,{}),
        ('fields','1','HMGET hash city absent empty city','JSON',200,dict(limit=1)),
        ('batch','1','GET fixture\nLINDEX queue -1\nZSCORE scores one','CSV',200,{}),
        ('workbook','1','HMGET hash city absent empty','XLSX',200,{}),
        ('REST','3','GET fixture','CSV',200,dict(rest=True)),
        ('anonymous','1','GET fixture','CSV',401,dict(subject=None)),
        ('member','1','HGET hash city','JSON',200,dict(subject=USER)),
        ('wrong type','1','GET fixture\nGET hash','CSV',500,dict(password='fixture-only')),
        ('SQL unsupported','1','GET fixture\nGET hash','SQL',500,{}),
        ('command before format','1','GET hash','SQL',500,{}),
    ]:
        obs=compare_export(label,urls,ports,name=name+n,statement=statement,format=fmt,**options)
        assert obs['reply']['status']==status,obs
        if status==200:
            files=obs['reply']['body']['files']
            assert len(files)==2*len(statement.splitlines())
            assert all(path.startswith('local/'+n+'/') for path,_ in files)
            if label=='descending':
                assert [row['Value'] for row in json.loads(files[1][1])]==['two','one']
            if label=='fields':
                values=json.loads(files[1][1])
                assert [row['Value'] for row in values]==['Đà Nẵng',None,'','Đà Nẵng']
            if label=='REST':
                assert 'database-three' in files[1][1]
        records.append(obs)
    records.extend(export_grants(urls,ports,name))
    denied=invoke(urls[1],ports[1],name=name+'1',statement='GET fixture\nSET fixture changed',
                  export=True,format='CSV')
    assert denied['reply']['status']==501 and not denied['history'],denied
    assert run('-n','1','GET','fixture')=='synthetic'
    for statement in ["GET 'fixture'\n'SET' fixture changed", 'GET fixture\n"SELECT" 3',
                      "HGET hash 'unterminated",r'MGET "a\x00b"', 'HGET hash city\nHSET hash city changed','HMGET hash','LINDEX queue 01',
                      'LRANGE queue 0 -1','ZRANGE scores 0 16','LRANGE queue 0 9\nZRANGE scores 0 9',
                      'ZREVRANGE scores 0 2 WITHSCORES','TTL fixture\nEXPIRE fixture 1',
                      'SMEMBERS members','GET fixture\nSET fixture changed','SELECT 3\nGET fixture','GET fixture; GET absent']:
        denied=invoke(urls[1],ports[1],name=name+'1',statement=statement)
        assert denied['reply']['status']==501 and not denied['history'],denied
    for command in ['GET hash','HMGET fixture city empty','LRANGE hash 0 1','ZRANK fixture item']:
        statement='GET fixture\n'+command+'\nGET absent'
        pair=[invoke(url,port,name=name+'1',statement=statement) for url,port in zip(urls,ports)]
        for observation in pair:
            reply=observation['reply']
            assert reply['status']==200,observation
            first,wrong=reply['body']['results']
            assert first['rows'][0]['values'][1]==dict(stringValue='synthetic'),observation
            assert wrong['statement']==command and wrong['error'].startswith('WRONGTYPE ') and not wrong.get('rows'),observation
            history,=observation['history']
            audit,=observation['audit']
            assert history[-1].pop('duration').endswith('s')
            logged=audit['response']['results']
            assert len(logged)==2 and logged[1]['error']==wrong['error']
            for entry,result in zip(logged,[first,wrong],strict=True):
                assert 'rows' not in entry and entry.pop('latency')==result.pop('latency')
        assert pair[0]==pair[1],pair
        records.append(dict(name=command+' stops batch',**pair[0]))
    web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/sql-query.mjs',
        f'http://127.0.0.1:{ports[0]}',f'http://127.0.0.1:{ports[1]}',desc,'REDIS'],input=jwt(OWNER),text=True))
    return records,web


def connection_changes(urls, ports, number):
    from verify_instance_sources import state
    from verify_pg_tls import request as connect_request

    records = []
    admin = dict(id='admin',type='ADMIN',host='127.0.0.1',port=number,
                 username='preview',password='synthetic-cache',redisType='STANDALONE')
    name = 'instances/cache'
    def compare(label, method, request, status=200, actor=OWNER, *, changes=True, category=None):
        answers = []
        for url, port in zip(urls, ports):
            sql(url,'DELETE FROM audit_log')
            before = state(url)
            reply = connect_request(port,method,request,
                         {'Authorization':'Bearer '+jwt(actor)})
            after = state(url)
            assert reply['status']==status, (label,reply)
            assert reply['category']==category,(label,reply)
            assert (before!=after)==changes,label
            # A successful creation synchronizes the live catalog immediately.
            # Compare each clock to UTC before comparing persisted metadata.
            from datetime import datetime, timezone
            audit = snapshot(url)['audit']
            for row in after:
                if row[0]=='cache':
                    stamp = row[-1]['lastSyncTime']
                    assert stamp.endswith('Z') and abs((datetime.now(timezone.utc)-datetime.fromisoformat(stamp)).total_seconds()) < 120
                    row[-1]['lastSyncTime']='recent'
                    for payload in [reply['body'], *((a.get('response') or {}) for a in audit or [])]:
                        if 'lastSyncTime' in payload:
                            assert payload['lastSyncTime']==stamp
                            payload['lastSyncTime']='recent'
            assert [r for r in before if r[0]!='cache']==[r for r in after if r[0]!='cache']
            answers.append((reply,audit,[r for r in after if r[0]=='cache']))
        assert all(password not in json.dumps(answers) for password in ('synthetic-cache','synthetic-wrong'))
        assert answers[0]==answers[1], (label,[(r,a) for r,a,_ in answers])
        reply,audit,_ = answers[0]
        assert 'obfuscatedPassword' not in json.dumps([reply,audit])
        records.append(dict(name=label,status=status,changed=changes,audits=len(audit or [])))
        return reply['body']

    create = dict(instanceId='cache',instance=dict(engine='REDIS',title='Cache',dataSources=[admin]))
    compare('create denied','CreateInstance',create,403,USER,changes=False)
    compare('validate only','CreateInstance',dict(create,validateOnly=True),changes=False)
    for username in ['no_ping','unnamed']:
        denied = dict(create,instance=dict(create['instance'],dataSources=[dict(admin,username=username)]),validateOnly=True)
        compare('ACL denied '+username,'CreateInstance',denied,400,changes=False,category='unknown')
    compare('create saved connection','CreateInstance',create)
    compare('duplicate connection','CreateInstance',create,409,changes=False)
    source = dict(name=name,dataSource=dict(id='admin',username='limited'),updateMask='username')
    compare('edit denied','UpdateDataSource',source,403,USER,changes=False)
    compare('validate edit','UpdateDataSource',dict(source,validateOnly=True),changes=False)
    bad = dict(name=name,dataSource=dict(id='admin',password='synthetic-wrong'),updateMask='password',validateOnly=True)
    compare('invalid credential','UpdateDataSource',bad,400,changes=False,category='auth_failed')
    for url, port in zip(urls, ports):
        sql(url,"""CREATE FUNCTION reject_source() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'fixture rollback'; END $$;
            CREATE TRIGGER reject_write AFTER UPDATE ON instance FOR EACH ROW
            WHEN (NEW.resource_id='cache') EXECUTE FUNCTION reject_source()""")
        try:
            before = state(url)
            result = call(port,source,'','/bytebase.v1.InstanceService/UpdateDataSource',
                          {'Authorization':'Bearer '+jwt(OWNER)})
            assert result['status']==500 and 'fixture rollback' in result['body']['message'],result
            assert state(url)==before
        finally:
            sql(url,"DROP TRIGGER reject_write ON instance; DROP FUNCTION reject_source()")
    records.append(dict(name='source rollback',status=500,changed=False))
    compare('preserve credential','UpdateDataSource',source)
    listed = compare('preview saved connection','ListInstanceDatabase',dict(name=name),changes=False)
    assert listed['databases']==['1','3']
    replace = dict(instance=dict(name=name,dataSources=[admin]),updateMask='dataSources')
    compare('replace admin','UpdateInstance',replace)
    for url in urls:
        stored = json.loads(sql(url,"SELECT metadata->'dataSources'->0 FROM instance WHERE resource_id='cache'"))
        assert stored['redisType']=='STANDALONE' and stored['obfuscatedPassword']
    compare('delete','DeleteInstance',dict(name=name))
    compare('restore','UndeleteInstance',dict(name=name))
    listed = compare('restored connection','ListInstanceDatabase',dict(name=name),changes=False)
    assert listed['databases']==list('0123')
    return records


def tls_changes(root,urls,ports,number):
    from verify_instance_sources import state
    from verify_pg_tls import request
    headers={'Authorization':'Bearer '+jwt(OWNER)}
    admin=dict(id='admin',type='ADMIN',host='127.0.0.1',port=number,username='preview',
               password='synthetic-cache',redisType='STANDALONE',useSsl=True,verifyTlsCertificate=True,
               sslCa=(root/'ca.pem').read_text(),sslCert=(root/'client.crt').read_text(),
               sslKey=(root/'client.key').read_text())
    name='instances/cache'
    source=dict(engine='REDIS',dataSources=[admin])
    other=root/'other'
    other.mkdir()
    subprocess.run(['go','run',Path(__file__).parent/'fixtures/pg-tls/main.go',other],check=True)
    wrong=dict(source,dataSources=[dict(admin,sslCa=(other/'ca.pem').read_text())])
    records=[]
    for label,method,req in [
        ('wrong CA','CreateInstance',dict(instanceId='verify-tls',instance=wrong,validateOnly=True)),
        ('mutual TLS','CreateInstance',dict(instanceId='verify-tls',instance=source,validateOnly=True)),
        ('save TLS','UpdateInstance',dict(instance=dict(source,name=name),updateMask='dataSources')),
        ('stored TLS','ListInstanceDatabase',dict(name=name)),
    ]:
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            reply=request(port,method,req,headers)
            audit=snapshot(url)['audit']
            after=state(url)
            assert (after!=before)==(label=='save TLS'),label
            assert '-----BEGIN' not in json.dumps([reply,audit,after])
            assert 'synthetic-cache' not in json.dumps([reply,audit,after])
            if label=='wrong CA':
                assert reply['status']==400 and reply['category']=='ssl_tls_failed',reply
                assert reply['body']['code']=='invalid_argument' and audit[0]['status']['code']==3
                assert 'failed to connect to database' in reply['body']['message']
                # X.509 implementations report different diagnostic text.
                reply['body']['message']=audit[0]['status']['message']='<TLS verification failed>'
            else:
                assert reply['status']==200 and reply['category'] is None,reply
            if label=='stored TLS':
                assert reply['body']['databases']==list('0123')
            if label=='save TLS':
                stored=next(row[-1]['dataSources'][0] for row in after if row[0]=='cache')
                assert all(stored['obfuscatedSsl'+key] for key in ('Cert','Key','Ca'))
                assert 'obfuscated' not in json.dumps([reply,audit])
                stamp=next(row[-1]['lastSyncTime'] for row in after if row[0]=='cache')
                assert reply['body'].pop('lastSyncTime')==stamp
                for row in audit or []:
                    if row.get('response'):
                        assert row['response'].pop('lastSyncTime')==stamp
            answers.append((reply,audit))
        assert answers[0]==answers[1],label
        records.append(dict(name=label,status=reply['status'],category=reply['category']))
    return records


def main():
    parser=argparse.ArgumentParser()
    for flag in ('source','binary','go-binary','prefix'):
        parser.add_argument('--'+flag,type=Path,required=True)
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-redis-') as tmp:
        root=Path(tmp)
        with target(root,args.prefix.resolve()) as (number,run), servers(root,args.go_binary.resolve(),
                args.binary.resolve(),prefix='redis-discovery') as (urls,go,rust):
            cases,web=verify(root,source,urls,[go,rust],number,run)
            secure=root/'tls'
            secure.mkdir()
            with target(secure,args.prefix.resolve(),tls=True) as (tls_port,secure_run):
                cases.extend(tls_changes(secure,urls,[go,rust],tls_port))
                from verify_sql_query import invoke,checked
                assert secure_run('-n','1','HSET','hash','city','secure')=='1'
                pair=[]
                for url,port in zip(urls,[go,rust],strict=True):
                    # Shared instances discover databases under the workspace default project.
                    sql(url,"""INSERT INTO project(workspace,resource_id,name)
                        VALUES ('ws-a','default-ws-a','Default') ON CONFLICT DO NOTHING""")
                    synced=call(port,dict(name='instances/cache'),'','/bytebase.v1.InstanceService/SyncInstance',
                                {'Authorization':'Bearer '+jwt(OWNER)})
                    assert synced['status']==200,synced
                    assert sql(url,"""UPDATE db SET project='alpha' WHERE instance='cache' AND name='1' AND NOT deleted RETURNING 1""")=='1'
                    observation=checked(invoke(url,port,name='instances/cache/databases/1',statement='HGET hash city'))
                    assert observation['reply']['body']['results'][0]['rows'][0]['values'][1]==dict(stringValue='secure')
                    assert '-----BEGIN' not in json.dumps(observation) and 'synthetic-cache' not in json.dumps(observation)
                    pair.append(observation)
                assert pair[0]==pair[1]
                cases.append(dict(name='mutual TLS hash',**pair[0]))
    summary=dict(source=PIN,cases=len(cases),web_calls=len(web),rust_guards=17,status='passed',services_cleaned=True)
    Path('benchmarks/results/redis-discovery-cases.json').write_text(json.dumps(dict(summary=summary,cases=cases,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
