#!/usr/bin/env python3
"""Compare PostgreSQL database previews and connection validation on disposable metadata databases."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_roles import rest_call
from verify_org_read import OWNER,USER
from verify_database_catalog import seed

from verify_project_create import snapshot

from verify_login import pg_tool
from contextlib import contextmanager
import socket
@contextmanager
def target(root,tls=False,client_cert=False,*,log_statements=False):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        number=str(sock.getsockname()[1])
    pg=root/'target'
    key=root/'key'
    key.write_text('synthetic-pg-fixture')
    key.chmod(0o600)
    subprocess.run([pg_tool('initdb'),'-D',pg,'-U','preview','--pwfile',key,'--auth-local=trust','--auth-host=scram-sha-256','--no-locale','-E','UTF8'],check=True,stdout=subprocess.DEVNULL)
    if tls:
        subprocess.run(['go','run',Path(__file__).parent/'fixtures/pg-tls/main.go',pg],check=True)
        policy=" clientcert=verify-full" if client_cert else ""
        (pg/'pg_hba.conf').write_text(f"local all all trust\nhostssl all all 127.0.0.1/32 scram-sha-256{policy}\n")
        with (pg/'postgresql.conf').open('a') as config:
            config.write("\nssl=on\n")
            if client_cert:
                config.write("ssl_ca_file='ca.pem'\n")
    if log_statements:
        # Capture only the disposable target, consistently across distributions.
        with (pg/'postgresql.conf').open('a') as config:
            config.write("\nlogging_collector=off\nlog_destination='stderr'\nlog_statement='all'\n")
    subprocess.run([pg_tool('pg_ctl'),'-D',pg,'-l',root/'target.log','-o',f'-h 127.0.0.1 -k {root} -p {number}','-w','start'],check=True,stdout=subprocess.DEVNULL)
    try:
        for db in ['zulu','alpha','team db','rdsadmin','cloudsqladmin','alloydbmetadata']:
            subprocess.run([pg_tool('createdb'),'-h',root,'-p',number,'-U','preview',db],check=True)
        yield number
    finally:
        subprocess.run([pg_tool('pg_ctl'),'-D',pg,'-m','fast','-w','stop'],check=True,stdout=subprocess.DEVNULL)
def verify(urls,ports,number,engine='POSTGRES'):
    assert engine in ('POSTGRES','MYSQL','MARIADB')
    expected=['alpha','team db','zulu']
    if engine=='POSTGRES':
        expected.insert(1,'postgres')
    seed(urls)
    records=[]
    admin=dict(id='admin',type='ADMIN',host='127.0.0.1',port=number,username='preview',password='synthetic-pg-fixture')
    def config(**fields):return dict(engine=engine,dataSources=[dict(admin,**fields)])
    shared='instances/shared'
    local='projects/alpha/instances/local'
    def check(label,name=shared,instance=None,subject=OWNER,rest=False,validate=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        req=dict(name=name)
        if instance is not None:req['instance']=instance
        if validate:req=dict(instanceId='preview',instance=instance,validateOnly=True)
        method='CreateInstance' if validate else 'ListInstanceDatabase'
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            if rest:reply=rest_call(port,'POST','/v1/'+name+':databases',dict(instance=instance),headers)
            else:reply=call(port,req,'','/bytebase.v1.InstanceService/'+method,headers)
            answers.append((reply,snapshot(url)['audit']))
        assert 'synthetic-pg-fixture' not in json.dumps(answers)
        assert answers[0]==answers[1],(label,answers)
        if label in ('inline','validate','database','stored','stored local','REST','project'):
            assert answers[0][0]['status']==200,(label,answers)
        if answers[0][0]['status']==200 and not validate:
            assert answers[0][0]['body']==dict(databases=expected)
        for url in urls:
            assert sql(url,"SELECT count(*) FROM instance WHERE resource_id='preview'")=='0'
        answers=json.loads(json.dumps(answers).replace('"'+number+'"','"<port>"'))
        records.append(dict(name=label,reply=answers[0][0],audit=answers[0][1]))
    check('anonymous',subject='')
    check('missing','instances/none')
    check('bad','bad',config())
    check('no admin',instance=dict(engine=engine))
    check('empty stored')
    check('denied',instance=config(),subject=USER)
    check('inline','instances/candidate',config())
    check('project',local,config(),USER)
    check('REST',local,config(),USER,True)
    check('missing project','projects/none/instances/new',config())
    check('archived','projects/archived/instances/new',config())
    check('default','projects/default-ws-a/instances/new',config())
    check('validate',instance=config(),validate=True)
    check('database',instance=config(database='team db'),validate=True)
    check('inline invalid env',instance=dict(config(),environment='bad'))
    import base64
    from verify_logout import SECRET
    stored=dict(admin,authenticationType='PASSWORD')
    pwd=stored.pop('password')
    stored['obfuscatedPassword']=base64.b64encode(bytes(b^SECRET.encode()[i%len(SECRET)] for i,b in enumerate(pwd.encode()))).decode()
    for url in urls:
        sql(url,"UPDATE instance SET metadata=$v$"+json.dumps(dict(engine=engine,dataSources=[stored]))+"$v$::jsonb WHERE resource_id IN ('shared','retired','local')")
    check('stored')
    check('retired','instances/retired')
    check('stored local',local,subject=USER)
    # A masked validation must use the stored password and leave the original database unchanged.
    for database in ['team db','alpha']:
        results=[]
        req=dict(name=shared,dataSource=dict(id='admin',database=database),updateMask='database',validateOnly=True)
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=sql(url,"SELECT metadata FROM instance WHERE resource_id='shared'")
            reply=call(port,req,'','/bytebase.v1.InstanceService/UpdateDataSource',{'Authorization':'Bearer '+jwt(OWNER)})
            assert reply['status']==200 and reply['body']['dataSources'][0]['database']==database,reply
            assert not snapshot(url)['audit']
            assert sql(url,"SELECT metadata FROM instance WHERE resource_id='shared'")==before
            results.append(reply)
        assert results[0]==results[1]
        records.append(dict(name='validate source '+database,status=200,persisted=False))
    check('validation error',instance=dict(engine=engine,dataSources=[]),validate=True)
    # Rust rejects configurations whose transport it cannot yet preserve.
    for candidate in [config(useSsl=True),config(host='192.0.2.1')]:
        req=dict(name='instances/candidate',instance=candidate)
        result=call(ports[1],req,'','/bytebase.v1.InstanceService/ListInstanceDatabase',{'Authorization':'Bearer '+jwt(OWNER)})
        assert result['body']['code']=='unimplemented',result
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
    with tempfile.TemporaryDirectory(prefix='bb-pg-preview-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with target(root) as number,servers(root,go,args.binary.resolve(),prefix='pg-preview') as (urls,port,rust):
            records=verify(urls,[port,rust],number)
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/pg-preview.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


    summary=dict(rust_transport_guards=2,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/pg-preview-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
