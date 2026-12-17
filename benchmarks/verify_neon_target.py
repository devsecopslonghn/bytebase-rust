#!/usr/bin/env python3
"""Real TLS database import. Linux with private user and mount namespaces only."""
import argparse
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import getpass
import json
from pathlib import Path
import shlex
import subprocess
import tempfile

from verify_login import PIN,call,jwt,servers,sql,pg_tool
from verify_neon import SECRET,provider
from verify_org_read import seed,OWNER
from verify_project_create import snapshot

PASSWORD='synthetic-pg-fixture'
RPC='/bytebase.v1.InstanceService/ImportInstances'


def isolated(root,binary,name):
    # The bind mount exists only in the child namespace. Never fall back to DNS.
    hosts=root/'hosts'
    hosts.write_text('127.0.0.1 localhost\n127.0.0.2 ep.neon.tech\n')
    wrapper=root/name
    user=shlex.quote('&user='+getpass.getuser())
    command="""set -eu
mount --bind "$1" /etc/hosts
test "$(getent ahostsv4 ep.neon.tech | awk '{print $1}' | sort -u)" = 127.0.0.2
shift
exec "$@"
"""
    wrapper.write_text('#!/bin/sh\nset -eu\n'
        +f'if [ -n "${{PG_URL:-}}" ]; then export PG_URL="$PG_URL"{user}; fi\n'
        +f'if [ -n "${{BYTEBASE_METADATA_URL:-}}" ]; then export BYTEBASE_METADATA_URL="$BYTEBASE_METADATA_URL"{user}; fi\n'
        +'exec unshare --user --map-root-user --mount --propagation private sh -c '
        +shlex.quote(command)+' sh '+shlex.join([str(hosts),str(binary)])+' "$@"\n')
    wrapper.chmod(0o700)
    return wrapper


@contextmanager
def target(root):
    pg=root/'target'
    password=root/'password'
    password.write_text(PASSWORD)
    password.chmod(0o600)
    subprocess.run([pg_tool('initdb'),'-D',pg,'-U','preview','--pwfile',password,
                    '--auth-local=trust','--auth-host=scram-sha-256','--no-locale','-E','UTF8'],
                   check=True,stdout=subprocess.DEVNULL)
    subprocess.run(['go','run',Path(__file__).parent/'fixtures/pg-tls/main.go',pg,'ep.neon.tech'],check=True)
    (pg/'pg_hba.conf').write_text('hostssl postgres preview 127.0.0.0/8 scram-sha-256\n')
    with (root/'ca.pem').open('ab') as out:
        out.write((pg/'ca.pem').read_bytes())
    subprocess.run([pg_tool('pg_ctl'),'-D',pg,'-l',root/'target.log','-o',
                    f'-h 127.0.0.2 -k {pg} -p 5432 -c ssl=on','-w','start'],check=True,stdout=subprocess.DEVNULL)
    try:
        yield
    finally:
        subprocess.run([pg_tool('pg_ctl'),'-D',pg,'-m','fast','-w','stop'],check=True,stdout=subprocess.DEVNULL)


def verify(urls,ports):
    seed(urls)
    records=[]
    def entry(branch,name,**kwargs):
        return dict(instanceId=name,instance=dict(title=name),username='preview',connectionDatabase='postgres',
                    neonBranch=dict(projectId='project',branchId=branch),**kwargs)
    def check(name,items,expected):
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            request=dict(parent='projects/alpha',neonCredential=dict(apiKey=SECRET+'target'),imports=items)
            reply=call(port,request,'',RPC,{'Authorization':'Bearer '+jwt(OWNER)})
            audit=snapshot(url)['audit']
            rows=json.loads(sql(url,"""SELECT coalesce(json_agg(json_build_array(resource_id,project,metadata) ORDER BY resource_id),'[]')
                FROM instance WHERE resource_id LIKE 'import-%'"""))
            answer=dict(reply=reply,audit=audit,rows=rows)
            assert all(secret not in json.dumps(answer) for secret in (SECRET,PASSWORD,'synthetic-wrong-password'))
            assert reply['status']==200,(name,reply)
            results=reply['body']['results']
            kinds=['imported' if 'imported' in item else item['failure']['status']['details'][0]['reason'] for item in results]
            assert kinds==expected,(name,kinds,results)
            for kind,item in zip(kinds,results):
                if 'failure' in item:
                    expected_state='UNKNOWN' if kind=='INSTANCE_CREATION_FAILED' else 'NOT_CREATED'
                    assert item['failure']['creationOutcome']==expected_state
            for _,project,metadata in rows:
                source,=metadata['dataSources']
                assert project=='alpha' and metadata['vendor']=='NEON'
                assert source['useSsl'] and source['verifyTlsCertificate'] and source['obfuscatedPassword']
            answers.append(answer)
        assert answers[0]==answers[1],(name,answers)
        records.append(dict(name=name,outcomes=expected,stored=len(answers[0]['rows'])))
    first=entry('br1','import-auto')
    check('mixed credentials',[first,entry('br2','import-denied',password='synthetic-wrong-password')],
          ['imported','INSTANCE_CONNECTION_FAILED'])
    for url in urls:
        sql(url,"""CREATE FUNCTION reject_test_import() RETURNS trigger LANGUAGE plpgsql AS $$
          BEGIN RAISE EXCEPTION 'synthetic insertion failure'; END $$;
          CREATE TRIGGER rejected_import AFTER INSERT ON instance
          FOR EACH ROW WHEN (NEW.resource_id='import-rollback') EXECUTE FUNCTION reject_test_import()""")
    check('rollback',[entry('br2','import-rollback')],['INSTANCE_CREATION_FAILED'])
    check('duplicate and manual',[first,entry('br3','import-manual',password=PASSWORD)],
          ['INSTANCE_ID_EXISTS','imported'])
    assert [r['stored'] for r in records]==[1,1,2]
    races=[]
    for url,port in zip(urls,ports):
        sql(url,"DELETE FROM audit_log")
        request=dict(parent='projects/alpha',neonCredential=dict(apiKey=SECRET+'target'),
                     imports=[entry('br1','import-race')])
        def submit(_):
            reply=call(port,request,'',RPC,{'Authorization':'Bearer '+jwt(OWNER)})
            assert reply['status']==200,reply
            return reply['body']['results'][0]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=sorted(pool.map(submit,range(2)),key=lambda r:'imported' in r)
        assert results[0]['failure']['status']['details'][0]['reason']=='INSTANCE_ID_EXISTS',results
        assert results[0]['failure']['creationOutcome']=='NOT_CREATED'
        assert results[1]['imported']['name']=='projects/alpha/instances/import-race'
        audit=snapshot(url)['audit']
        assert len(audit)==2
        rows=sql(url,"SELECT metadata FROM instance WHERE resource_id='import-race'")
        assert rows and SECRET not in json.dumps([audit,results,rows])
        races.append((results,sorted(audit,key=lambda a:json.dumps(a,sort_keys=True)),json.loads(rows)))
    assert races[0]==races[1],races
    records.append(dict(name='concurrent registration',outcomes=['INSTANCE_ID_EXISTS','imported'],stored=3))
    return records


def main():
    parser=argparse.ArgumentParser()
    for name in ('source','binary','go-binary'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip()==PIN
    with tempfile.TemporaryDirectory(prefix='bb-import-') as tmp:
        root=Path(tmp)
        go=isolated(root,args.go_binary.resolve(),'go-app')
        rust=isolated(root,args.binary.resolve(),'rust-app')
        with provider(root) as (env,_), target(root), servers(root,go,rust,prefix='neon-target',fixture_env=env) as (urls,a,b):
            cases=verify(urls,[a,b])
    for log in Path('benchmarks/results').glob('neon-target-*.log'):
        assert all(value not in log.read_text() for value in (PASSWORD,SECRET,'synthetic-wrong-password'))
    print(dict(source=PIN,cases=len(cases),records=cases,status='passed',services_cleaned=True))


if __name__=='__main__':
    main()
