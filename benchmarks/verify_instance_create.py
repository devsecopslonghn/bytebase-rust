#!/usr/bin/env python3
"""Compare direct and implicit instance creation, persisted rows and audits on disposable metadata databases."""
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

def state(url):
    return json.loads(sql(url,"SELECT json_agg(json_build_array(resource_id,project,deleted,environment,metadata) ORDER BY resource_id) FROM instance"))

def sample_admission(urls,ports,saas=False):
    records=[]
    def check(label,parent,subject=OWNER,rest=False):
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            setup="SELECT COALESCE(json_agg(s ORDER BY workspace)::text,'[]') FROM sample_instance_setup s"
            old=sql(url,setup)
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            if rest:
                reply=rest_call(port,'POST',f'/v1/{parent}/instances:prepareSampleProjectInstance',
                                {'parent':'projects/archived'},headers)
            else:
                reply=call(port,dict(parent=parent),'','/bytebase.v1.InstanceService/PrepareSampleProjectInstance',headers)
            assert before==state(url) and old==sql(url,setup),label
            answers.append(dict(reply=reply,audit=snapshot(url)['audit']))
        assert answers[0]==answers[1],(label,answers)
        reply=answers[0]['reply']
        assert reply['status'] in (400,401,403,404), (label,reply)
        if label in ('valid parent','REST'):
            reason='Sample Project Instance is not configured' if saas else 'self-host sample requires embedded PostgreSQL'
            assert reason in json.dumps(reply),reply
            assert len(answers[0]['audit'])==1
        records.append(dict(name='sample '+label,saas=saas,**answers[0]))
    check('anonymous','projects/alpha','')
    check('member','projects/alpha',USER)
    check('valid parent','projects/alpha')
    check('REST','projects/alpha',rest=True)
    for parent in ('','malformed','projects/-','projects/none','projects/default','projects/default-ws-a',
                   'projects/archived','projects/outside'):
        check('parent '+parent,parent)
    for url in urls:
        sql(url,"""INSERT INTO sample_instance_setup(workspace,replica_id,activated_at,deleted_at,payload)
            VALUES ('ws-a','fixture',now(),now(),'{"instances":[{"projectId":"archived","instanceId":"example",
                "title":"Example","roleName":"reader","databaseName":"demo"}]}')""")
    for parent in ('projects/archived','projects/none','projects/alpha','projects/default'):
        check('consumed '+parent,parent)
    for url in urls:
        sql(url,"DELETE FROM sample_instance_setup WHERE workspace='ws-a'")
    return records


def verify(urls,ports):
    seed(urls)
    records=sample_admission(urls,ports)
    def create(ident='test',**fields):
        instance=dict(title='Test',engine='POSTGRES',dataSources=[dict(id='admin',type='ADMIN',username='test',host='127.0.0.1',port='1',password='hidden-fixture')])
        instance.update(fields)
        return dict(instanceId=ident,instance=instance)
    def check(label,req,subject=OWNER,rest=False,implicit=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                parent=req.get('parent','')
                reply=rest_call(port,'POST','/v1/'+(parent+'/' if parent else '')+'instances?instanceId='+req['instanceId'],req['instance'],headers)
            elif implicit:
                parent=req.get('parent','')
                name=(parent+'/' if parent else '')+'instances/'+req['instanceId']
                patch=dict(instance=dict(req['instance'],name=name),allowMissing=True,updateMask='title')
                reply=call(port,patch,'','/bytebase.v1.InstanceService/UpdateInstance',headers)
            else:reply=call(port,req,'','/bytebase.v1.InstanceService/CreateInstance',headers)
            after=state(url)
            answers.append((reply,snapshot(url)['audit'],before!=after,after))
        a,audit,changed,_=answers[0]
        assert answers[0]==answers[1],(label,answers[0][:3],answers[1][:3])
        assert 'hidden-fixture' not in json.dumps(answers)
        assert changed==(a['status']==200),label
        if label=='quota':assert a['status']==429,label
        records.append(dict(name=label,reply=a,audit=audit,changed=changed))
    check('anonymous',create(),'')
    check('denied',create(),USER)
    check('missing',{})
    check('bad id',create('A'))
    check('short id',create('x'))
    for parent in ['','bad','projects/-','projects/none','projects/default','projects/default-ws-a','projects/archived']:
        check('parent '+parent,dict(create(),parent=parent))
    check('labels',create(labels={'A':'B'}))
    check('env missing',create(environment='environments/missing'))
    check('bad env',create(environment='bad'))
    check('data missing',create(dataSources=[]))
    check('invalid type',create(dataSources=[dict(id='abc')]))
    check('neon',create(vendor='NEON'))
    check('activation',create(activation=True))
    check('duplicate',create('shared'))
    check('foreign',create('foreign'))
    check('archived',create('retired'))
    check('new',create('test',environment='environments/prod',labels={'team':'test'},syncInterval='30s',syncDatabases=dict(databases=['demo']),externalLink='https://example.invalid'))
    check('local',dict(create('test-local'),parent='projects/alpha'),USER)
    check('REST',create('test-rest'),rest=True)
    check('REST local',dict(create('test-proj'),parent='projects/alpha'),rest=True)
    check('implicit',create('test-implicit'),implicit=True)
    check('implicit local',dict(create('test-implicit-local'),parent='projects/alpha'),USER,implicit=True)
    check('quota',create('test-limit'))
    return records
def race(url,port):
    from verify_instance_lifecycle import race_for_last_slot
    count=int(sql(url,"SELECT count(*) FROM instance WHERE workspace='ws-a' AND NOT deleted"))
    assert count<9
    sql(url,f"""INSERT INTO instance(resource_id,workspace,metadata)
        SELECT 'race-'||n,'ws-a','{{}}' FROM generate_series(1,9-{count}) n""")
    instance=dict(engine='POSTGRES',dataSources=[dict(id='admin',type='ADMIN',host='127.0.0.1',port='1')])
    return race_for_last_slot(url,port,[
        ('CreateInstance',dict(instance=instance,instanceId='race-direct')),
        ('UpdateInstance',dict(instance=dict(instance,name='instances/race-implicit'),updateMask='title',allowMissing=True))])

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
    with tempfile.TemporaryDirectory(prefix='bb-instance-create-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='instance-create') as (urls,port,rust):
            records=verify(urls,[port,rust])
            for url in urls:
                sql(url,"DELETE FROM instance WHERE workspace='ws-a' AND resource_id LIKE 'test%'")
            races=[race(url,p) for url,p in zip(urls,[port,rust])]
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/instance-create.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))


        saas=root/'saas'
        saas.mkdir()
        with servers(saas,go,args.binary.resolve(),saas=True,prefix='sample-saas') as (urls,port,rust):
            seed(urls)
            records.extend(sample_admission(urls,[port,rust],True))
    summary=dict(quota_races=races,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/instance-create-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
