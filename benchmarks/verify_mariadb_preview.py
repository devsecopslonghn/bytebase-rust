#!/usr/bin/env python3
"""Run MariaDB database previews against a disposable, loopback-only target."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from run_go_baseline import free_port
from verify_login import PIN, jwt, servers, call, sql
from verify_logout import auth_descriptor
from verify_org_read import OWNER
from verify_pg_preview import verify
from verify_mysql_preview import sync_catalog


@contextmanager
def target(root, prefix):

    daemon = next(path for path in (prefix/'libexec/mariadbd', prefix/'sbin/mariadbd') if path.is_file())
    share = next(path for path in (prefix/'share/mariadb',prefix/'share/mysql') if (path/'english/errmsg.sys').is_file())
    env = dict(PATH=str(prefix/'bin')+os.pathsep+os.environ['PATH'], HOME=str(root), LD_LIBRARY_PATH=str(prefix/'lib64'))
    config = ['--no-defaults', f'--basedir={prefix}', f'--datadir={root}/data']
    with (root/'target.log').open('w') as log:
        subprocess.run([prefix/'bin/mariadb-install-db', *config, '--skip-test-db',
                        '--auth-root-authentication-method=socket'], env=env, cwd=root,
                       stdout=log, stderr=log, timeout=90, check=True)
        number = str(free_port())
        init = root/'init.sql'
        init.write_text("""CREATE USER 'preview'@'127.0.0.1' IDENTIFIED BY 'synthetic-pg-fixture';
CREATE DATABASE zulu;
CREATE DATABASE alpha;
CREATE DATABASE `team db`;
CREATE DATABASE oceanbase;
CREATE DATABASE __public;
GRANT SHOW DATABASES ON *.* TO 'preview'@'127.0.0.1';
GRANT SELECT ON `team db`.* TO 'preview'@'127.0.0.1';
GRANT SELECT, CREATE ON alpha.* TO 'preview'@'127.0.0.1';
""")
        cmd = [daemon, *config, '--bind-address=127.0.0.1', '--port='+number, f'--init-file={init}',
               f'--tmpdir={root}', f'--socket={root}/m.sock', f'--pid-file={root}/target.pid',
               f'--lc-messages-dir={share}', '--skip-name-resolve', '--skip-log-bin',
               '--innodb-buffer-pool-size=32M', '--max-connections=16']
        process = subprocess.Popen(cmd, env=env, cwd=root, stdout=log, stderr=log)
        try:
            for _ in range(300):
                assert process.poll() is None, 'MariaDB fixture exited'
                if (root/'m.sock').exists():
                    test = subprocess.run([prefix/'bin/mariadb','--no-defaults','--protocol=TCP',
                                           '-h127.0.0.1','-P'+number,'-upreview','--batch','-e','SELECT 1'],
                                          env=dict(env, MYSQL_PWD='synthetic-pg-fixture'), cwd=root,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                    if test.returncode == 0:
                        break
                time.sleep(.1)
            else:
                raise TimeoutError('MariaDB startup')
            init.unlink()
            yield number
        finally:
            process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
        assert process.returncode == 0



def main():
    parser = argparse.ArgumentParser()
    for arg in ('--source', '--go-binary', '--binary', '--prefix'):
        parser.add_argument(arg, type=Path, required=True)
    args = parser.parse_args()
    source = args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-maria-') as tmp:
        root = Path(tmp)
        with target(root,args.prefix.resolve()) as number, servers(
                root,args.go_binary.resolve(),args.binary.resolve(),prefix='mariadb-preview') as (urls,go,rust):
            records=verify(urls,[go,rust],number,'MARIADB')
            desc=auth_descriptor(source,'go',root)
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/pg-preview.mjs',
                f'http://127.0.0.1:{go}',f'http://127.0.0.1:{rust}',desc,'MARIADB'],input=jwt(OWNER),text=True))
            records.extend(sync_catalog(urls,[go,rust],number,args.prefix.resolve(),None,empty_only=True))

            # An unsupported table must leave the previous snapshot intact.
            prefix = args.prefix.resolve()
            subprocess.run([prefix/'bin/mariadb','--no-defaults','--protocol=TCP',
                            '-h127.0.0.1','-P'+number,'-upreview','alpha',
                            '-e','CREATE TABLE sample (id INT PRIMARY KEY)'],
                           env=dict(LD_LIBRARY_PATH=str(prefix/'lib64'),MYSQL_PWD='synthetic-pg-fixture'),
                           check=True,timeout=10)
            snapshot = "SELECT json_build_array(metadata,raw_dump,config) FROM db_schema WHERE instance='local' AND db_name='alpha'"
            before = sql(urls[1],snapshot)
            result = call(rust,dict(name='projects/alpha/instances/local/databases/alpha'),'',
                          '/bytebase.v1.DatabaseService/SyncDatabase',{'Authorization':'Bearer '+jwt(OWNER)})
            assert result['body']['code']=='unimplemented',result
            assert before and sql(urls[1],snapshot)==before

    summary = dict(rust_guards=3,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    output = Path('benchmarks/results/mariadb-preview-cases.json')
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
