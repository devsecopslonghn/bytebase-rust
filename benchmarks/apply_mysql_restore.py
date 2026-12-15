"""Apply paired rollback previews to a private, socket-only MySQL 8.4 fixture."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def exercise(query, cases):
    query("""
        CREATE DATABASE demo;
        CREATE DATABASE archive;
        CREATE TABLE demo.users(
          id INT PRIMARY KEY, balance DECIMAL(10,2), memo VARCHAR(64),
          modified TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
          twice DECIMAL(12,2) GENERATED ALWAYS AS (balance*2) STORED);
        CREATE TABLE archive.copied LIKE demo.users;
        INSERT INTO demo.users(id,balance,memo,modified) VALUES
            (1,100,'initial','2020-01-02 03:04:05');
        INSERT INTO archive.copied(id,balance,memo,modified)
            SELECT id,balance,memo,modified FROM demo.users;
    """)
    select = 'SELECT id,balance,memo,modified,twice FROM demo.users ORDER BY id;'
    original = query(select)
    assert original == '1\t100.00\tinitial\t2020-01-02 03:04:05\t200.00', original
    results = {}
    for label, mutation, expected in [
        ('mysql delete', 'DELETE FROM demo.users WHERE id=1;', original),
        ('mysql grouped updates', "UPDATE demo.users SET balance=1,memo='changed';", original),
        ('mysql unique', "UPDATE demo.users SET balance=1,memo='newer';", original.replace('initial', 'newer')),
        ('mysql start column', "UPDATE demo.users SET balance=2.50,memo='paid, ok';", original),
    ]:
        sql = cases[label]
        if label == 'mysql unique':
            query('ALTER TABLE demo.users DROP PRIMARY KEY, ADD UNIQUE KEY stable_id(id);')
        query(mutation)
        changed = query(select)
        assert changed != expected
        rolled = query('START TRANSACTION;\n' + sql + '\nROLLBACK;\n' + select)
        assert rolled == changed, (label, rolled, changed)
        actual = query('START TRANSACTION;\n' + sql + '\nCOMMIT;\n' + select)
        assert actual == expected, (label, actual, expected)
        results[label] = dict(restored=actual.split('\t'), rollback=True,
                              sha256=hashlib.sha256(sql.encode()).hexdigest())
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--prefix', type=Path, required=True)
    parser.add_argument('--cases', type=Path, required=True)
    args = parser.parse_args()
    source = json.loads(args.cases.read_text())
    assert source['summary']['status'] == 'passed'
    cases = {row['name']: row['reply']['body']['statement'] for row in source['cases']
             if row['name'].startswith('mysql ') and row['reply']['status'] == 200}
    prefix = args.prefix.resolve()
    env = dict(PATH=os.environ['PATH'], LD_LIBRARY_PATH=str(prefix/'lib64'))
    with tempfile.TemporaryDirectory(prefix='bb-mysql-') as root:
        env['HOME'] = root
        socket = f'--socket={root}/m.sock'
        command = [prefix/'libexec/mysqld', '--no-defaults', f'--basedir={prefix}',
                   f'--datadir={root}/data', f'--tmpdir={root}', f'--pid-file={root}/m.pid',
                   f'--lc-messages-dir={prefix}/share/mysql', '--secure-file-priv=NULL',
                   '--skip-networking', '--mysqlx=OFF', '--skip-log-bin', '--performance-schema=OFF',
                   '--innodb-buffer-pool-size=32M', '--innodb-redo-log-capacity=16M',
                   '--max-connections=10', '--default-time-zone=+00:00', socket]
        subprocess.run(command + ['--initialize-insecure'], check=True, env=env, cwd=root, timeout=90)
        server = subprocess.Popen(command, env=env, cwd=root)

        def query(sql):
            return subprocess.check_output(
                [prefix/'bin/mysql', '--no-defaults', '--protocol=SOCKET', socket, '-uroot',
                 '--batch', '--skip-column-names'], input=sql, text=True, env=env, cwd=root,
                stderr=subprocess.PIPE, timeout=15).rstrip('\n')

        try:
            for _ in range(300):
                assert server.poll() is None
                if Path(root, 'm.sock').exists():
                    try:
                        version = query('SELECT VERSION(),@@skip_networking;')
                        break
                    except subprocess.CalledProcessError:
                        pass
                time.sleep(.1)
            else:
                raise TimeoutError('MySQL startup')
            assert version.endswith('\t1'), version
            results = exercise(query, cases)
        finally:
            server.terminate()
            try:
                server.wait(timeout=30)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
                raise
        assert server.returncode == 0
    print(json.dumps(dict(source=source['summary']['source'], version=version.split()[0],
                          socket_only=True, services_cleaned=True, results=results), indent=2))


if __name__ == '__main__':
    main()
