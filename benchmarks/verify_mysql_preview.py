#!/usr/bin/env python3
"""Run MySQL database previews against a disposable, loopback-only target."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

from run_go_baseline import free_port
from verify_login import PIN, jwt, servers
from verify_logout import auth_descriptor
from verify_org_read import OWNER
from verify_pg_preview import verify


@contextmanager
def target(root, prefix):
    daemon = next(path for path in (prefix/'libexec/mysqld', prefix/'sbin/mysqld') if path.is_file())
    config = [daemon, '--no-defaults', f'--basedir={prefix}', f'--datadir={root}/data',
              f'--tmpdir={root}', f'--pid-file={root}/target.pid', f'--socket={root}/m.sock',
              '--secure-file-priv=NULL', '--mysqlx=OFF', '--skip-log-bin', '--skip-name-resolve',
              '--performance-schema=OFF', '--innodb-buffer-pool-size=32M', '--max-connections=16']
    env = dict(PATH=os.environ['PATH'], HOME=str(root), LD_LIBRARY_PATH=str(prefix/'lib64'))
    with (root/'target.log').open('w') as log:
        subprocess.run(config + ['--initialize-insecure', '--skip-networking'], check=True,
                       env=env, cwd=root, timeout=90, stdout=log, stderr=log)
        number = str(free_port())
        init = root/'init.sql'
        init.write_text(f"""ALTER USER 'root'@'localhost' IDENTIFIED BY '{secrets.token_hex(24)}';
CREATE USER 'preview'@'127.0.0.1' IDENTIFIED BY 'synthetic-pg-fixture';
CREATE DATABASE zulu;
CREATE DATABASE alpha;
CREATE DATABASE `team db`;
CREATE DATABASE oceanbase;
CREATE DATABASE __public;
GRANT SHOW DATABASES ON *.* TO 'preview'@'127.0.0.1';
GRANT SELECT ON `team db`.* TO 'preview'@'127.0.0.1';
GRANT SELECT ON alpha.* TO 'preview'@'127.0.0.1';
""")
        cmd = config + ['--bind-address=127.0.0.1', '--port='+number, f'--init-file={init}']
        process = subprocess.Popen(cmd, env=env, cwd=root, stdout=log, stderr=log)
        try:
            for _ in range(300):
                assert process.poll() is None, 'MySQL fixture exited'
                if (root/'m.sock').exists():
                    test = subprocess.run([prefix/'bin/mysql','--no-defaults','--protocol=TCP',
                                           '-h127.0.0.1','-P'+number,'-upreview','--batch','-e','SELECT 1'],
                                          env=dict(env, MYSQL_PWD='synthetic-pg-fixture'), cwd=root,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                    if test.returncode == 0:
                        break
                time.sleep(.1)
            else:
                raise TimeoutError('MySQL startup')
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
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key,required=True,type=Path)
    parser.add_argument('--prefix',type=Path,default=Path('/usr'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-mysql-preview-') as tmp:
        root=Path(tmp)
        with target(root,args.prefix.resolve()) as number, servers(
                root,args.go_binary.resolve(),args.binary.resolve(),prefix='mysql-preview') as (urls,go,rust):
            records=verify(urls,[go,rust],number,'MYSQL')
            desc=auth_descriptor(source,'go',root)
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/pg-preview.mjs',
                f'http://127.0.0.1:{go}',f'http://127.0.0.1:{rust}',desc,'MYSQL'],input=jwt(OWNER),text=True))
    summary=dict(rust_guards=2,web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/mysql-preview-cases.json').write_text(
        json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
