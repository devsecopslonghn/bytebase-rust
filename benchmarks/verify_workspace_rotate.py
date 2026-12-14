#!/usr/bin/env python3
"""Verify SCIM rotation using fresh PostgreSQL databases and ephemeral test keys."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import uuid

from verify_login import PIN, call, jwt, servers, sql, pg_tool
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_project_delivery import test_server
from verify_session_policy import go_reference

METHOD='/bytebase.v1.WorkspaceService/RotateDirectorySyncToken'
NAME='workspaces/ws-a'
ADMIN={'Authorization':'Bearer '+jwt()}
PROFILE="workspace='ws-a' AND name='WORKSPACE_PROFILE'"


def fixture_digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def build_fixture(source, root):
    oracle = go_reference(source, 'go', root)
    fixtures = json.loads(subprocess.check_output([oracle, root]))
    key = root/'fixture.pub.pem'
    overlay = root/'key.json'
    overlay.write_text(json.dumps({'Replace': {str(source/'backend/enterprise/keys/dev.pub.pem'): str(key)}}))
    go = root/'go'
    subprocess.run(['go', 'build', '-p=4', '-overlay', overlay, '-ldflags=-w -s', '-o', go,
                    './backend/bin/server/main.go'], cwd=source, check=True)
    return go, key, fixtures


def shared_fixture(source, directory):
    # One private, sequential batch only. The synthetic key pair changes
    # with every cold build, invalidating Go's embedded key and importers.
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    stat = directory.lstat()
    if stat.st_uid != os.getuid() or stat.st_mode & 0o077 or directory.is_symlink():
        raise ValueError('fixture directory must be private')
    inputs = dict(pin=PIN, source=str(source), generator=fixture_digest(Path(__file__)),
                  oracle=fixture_digest(Path(__file__).with_name('verify_session_policy.py')),
                  module=fixture_digest(source/'go.mod'), sums=fixture_digest(source/'go.sum'),
                  toolchain=json.loads(subprocess.check_output(
                      ['go','env','-json','GOVERSION','GOARCH','GOOS','GOFLAGS','GOWORK','CGO_ENABLED'],
                      cwd=source)))
    manifest = directory/'manifest.json'
    go, key = directory/'go', directory/'fixture.pub.pem'
    if manifest.exists():
        state = json.loads(manifest.read_text())
        if inputs != state['inputs'] or time.time() - state['created'] >= 2700:
            raise ValueError('stale licensed fixture: start a fresh batch')
        if fixture_digest(go) != state['binary'] or fixture_digest(key) != state['public_key']:
            raise ValueError('damaged licensed fixture')
        return go, key, state['cases']
    # Keep only this batch's binary, public test key and synthetic cases.
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        started = time.time()
        binary, public_key, cases = build_fixture(source, Path(tmp))
        binary.replace(go)
        public_key.replace(key)
        data = dict(inputs=inputs, created=started, binary=fixture_digest(go),
                    public_key=fixture_digest(key), cases=cases)
        pending = Path(tmp)/'manifest.json'
        pending.write_text(json.dumps(data))
        pending.replace(manifest)
    return go, key, cases


def licensed_pair(source, root, *, plans=False):
    cache = os.environ.get('BB_LICENSE_FIXTURE_DIR')
    if cache:
        go, key, fixtures = shared_fixture(source, Path(cache).absolute())
    else:
        go, key, fixtures = build_fixture(source, root)
    license = ({case['name'][5:]: case['license'] for case in fixtures if case['name'].startswith('plan-')}
               if plans else fixtures[0]['license'])
    return go, test_server(root), key, license


def profile(url):
    return json.loads(sql(url,"SELECT value FROM setting WHERE "+PROFILE) or 'null')


def issue(port,name=NAME,headers=ADMIN,path=METHOD):
    reply=call(port,dict(name=name),'',path,headers)
    digest=None
    if reply['status']==200:
        value=reply['body'].pop('token')
        parsed=uuid.UUID(value)
        assert parsed.version==4 and str(parsed)==value
        digest=hashlib.sha256(value.encode()).hexdigest()
        assert reply['body']=={} and not reply['cookies']
    return reply,digest


def verify(urls,ports,license=None):
    records=[]
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    if license:
        mutate(f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
    mutate("""INSERT INTO workspace(resource_id) VALUES ('ws-b');
        INSERT INTO setting(workspace,name,value) VALUES ('ws-b','WORKSPACE_PROFILE','{"directorySyncTokenHash":"other"}');
        UPDATE setting SET value='{"externalUrl":"https://old.example.com","directorySyncTokenHash":"previous"}'
        WHERE """+PROFILE)

    def compare(label,status,**kwargs):
        mutate('DELETE FROM audit_log')
        results=[]
        for url,port in zip(urls,ports):
            before=profile(url)
            reply,digest=issue(port,**kwargs)
            assert reply['status']==status,(label,reply)
            after=profile(url)
            audit=snapshot(url)['audit']
            if digest:
                assert digest!=before['directorySyncTokenHash']
                assert after==dict(before,directorySyncTokenHash=digest)
                assert len(audit)==1 and audit[0]['response']=={}
            else:
                assert before==after
            results.append((reply,audit))
        assert results[0]==results[1],(label,[r[0] for r in results])
        records.append(dict(label=label,status=status,audited=bool(results[0][1])))

    if not license:
        compare('free',403)
        compare('anonymous',401,headers={})
        compare('no permission',403,headers={'Authorization':'Bearer '+jwt('robot@service.bytebase.com')})
        compare('foreign',403,name='workspaces/ws-b')
        compare('wildcard',403,name='workspaces/-')
        compare('missing',400,name='')
        compare('empty id',400,name='workspaces/')
        compare('no prefix',400,name='bad')
        compare('wrong prefix',400,name='other/ws-a')
        compare('trailing',400,name=NAME+'/extra')
        compare('foreign REST path',403,path='/v1/workspaces/ws-b:rotateDirectorySyncToken')
        return records

    compare('licensed denied',403,headers={'Authorization':'Bearer '+jwt('robot@service.bytebase.com')})
    compare('licensed foreign',403,name='workspaces/ws-b')
    compare('replace',200)
    compare('REST path wins',200,name='workspaces/ws-b',path='/v1/'+NAME+':rotateDirectorySyncToken')
    compare('licensed malformed',400,name='invalid')
    mutate('DELETE FROM audit_log')
    logos=[call(port,dict(workspace=dict(name=NAME,logo='synthetic'),updateMask='logo'),'',
                '/bytebase.v1.WorkspaceService/UpdateWorkspace',ADMIN) for port in ports]
    assert logos[0]==logos[1] and logos[0]['body']['logo']=='synthetic'
    assert snapshot(urls[0])==snapshot(urls[1])
    records.append(dict(label='licensed logo',status=200))
    mutate('DELETE FROM audit_log')
    for url,port in zip(urls,ports):
        # Hold a concurrent profile edit until both requests queue for a row lock.
        with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as editor:
            editor.stdin.write("""BEGIN; UPDATE setting SET value=value || '{"externalUrl":"https://edited.example.com"}'
                WHERE """+PROFILE+"; SELECT 1;\n")
            editor.stdin.flush()
            assert editor.stdout.readline().strip()=='1'
            with ThreadPoolExecutor(2) as pool:
                tasks=[pool.submit(issue,port) for _ in range(2)]
                try:
                    for _ in range(100):
                        if int(sql(url,"""SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()
                            AND wait_event_type='Lock' AND query ILIKE '%setting%FOR UPDATE%'"""))>=2:
                            break
                        time.sleep(.025)
                    else:
                        raise AssertionError('rotations did not queue')
                finally:
                    editor.communicate('COMMIT;\n')
                digests={task.result()[1] for task in tasks}
        row=profile(url)
        assert None not in digests and len(digests)==2 and row['directorySyncTokenHash'] in digests
        assert row['externalUrl']=='https://edited.example.com'
        assert sql(url,"SELECT value->>'directorySyncTokenHash' FROM setting WHERE workspace='ws-b' AND name='WORKSPACE_PROFILE'")=='other'
        audit=snapshot(url)['audit']
        assert len(audit)==2 and all(entry['response']=={} for entry in audit)
    assert snapshot(urls[0])==snapshot(urls[1])
    records.append(dict(label='locked concurrent rotations',status=200))
    mutate("""CREATE FUNCTION fail_rotation() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'fixture failure'; END $$;
        CREATE TRIGGER fail_rotation BEFORE UPDATE ON setting FOR EACH ROW EXECUTE FUNCTION fail_rotation()""")
    compare('rollback',500)
    mutate("DROP TRIGGER fail_rotation ON setting; DELETE FROM setting WHERE "+PROFILE)
    compare('missing row',500)
    mutate("INSERT INTO setting(workspace,name,value) VALUES ('ws-a','WORKSPACE_PROFILE','{}'); DELETE FROM audit_log")
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go-binary',type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/bytebase-rust'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-rotate-') as tmp:
        root=Path(tmp)
        go,rust,key,license=licensed_pair(source,root)
        desc=auth_descriptor(source,'go',root)
        paid=root/'paid'
        paid.mkdir()
        with servers(paid,go,rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='paid') as (urls,p,q):
            records=verify(urls,[p,q],license)
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/workspace-rotate.mjs',
                f'http://127.0.0.1:{p}',f'http://127.0.0.1:{q}',desc],input=jwt(),text=True))
            assert len(web)==4 and len({r['digest'] for r in web})==4
            for url,result in zip(urls,web[-2:]):
                assert profile(url)['directorySyncTokenHash']==result['digest']
                audit=snapshot(url)['audit']
                assert len(audit)==2 and all(entry['response']=={} for entry in audit)
            assert snapshot(urls[0])==snapshot(urls[1])
        free=root/'free'
        free.mkdir()
        original=args.go_binary or root/'original'
        if not args.go_binary:
            subprocess.run(['go','build','-p=4','-ldflags=-w -s','-o',original,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(free,original.resolve(),args.binary.resolve(),prefix='free') as (urls,p,q):
            records.extend(verify(urls,[p,q]))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/workspace-rotate-cases.json').write_text(json.dumps(dict(summary=summary,cases=records),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
