#!/usr/bin/env python3
"""Start the full built Go backend with an isolated, disposable metadata cluster."""
import argparse
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', required=True, type=Path)
    args = parser.parse_args()
    results = Path('benchmarks/results').resolve()
    with tempfile.TemporaryDirectory(prefix='bytebase-baseline-') as folder:
        root = Path(folder)
        pg = root / 'pg'
        pgport, appport = free_port(), free_port()
        subprocess.run(['initdb', '-D', str(pg), '-A', 'trust', '--no-locale', '-E', 'UTF8'], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(['pg_ctl', '-D', str(pg), '-l', str(root / 'pg.log'), '-o', f'-h 127.0.0.1 -p {pgport} -k {root}', '-w', 'start'], check=True, stdout=subprocess.DEVNULL)
        proc = None
        try:
            subprocess.run(['createdb', '-h', '127.0.0.1', '-p', str(pgport), 'bytebase_migration'], check=True)
            env = {k: v for k, v in os.environ.items() if k in ('PATH', 'HOME', 'LANG')}
            env['PG_URL'] = f'postgresql://127.0.0.1:{pgport}/bytebase_migration?sslmode=disable'
            with (results / 'go-startup.log').open('w') as log:
                proc = subprocess.Popen([str(args.binary.resolve()), '--port', str(appport), '--data', str(root)], env=env, stdout=log, stderr=subprocess.STDOUT)
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        raise RuntimeError(f'Go server exited: {proc.returncode}')
                    try:
                        conn = http.client.HTTPConnection('127.0.0.1', appport, timeout=2)
                        conn.request('GET', '/healthz')
                        response = conn.getresponse()
                        body = response.read().decode()
                        assert response.status == 200 and body == 'OK'
                        payload = dict(status=response.status, body=body, headers=dict(response.getheaders()), postgres=subprocess.check_output(['postgres', '--version'], text=True).strip(), scope='Full Go application, fresh isolated metadata, health smoke only; no performance measurement')
                        (results / 'go-baseline.json').write_text(json.dumps(payload, indent=2) + '\n')
                        conn.close()
                        print(json.dumps(payload, indent=2))
                        return
                    except (OSError, http.client.HTTPException):
                        time.sleep(0.25)
                raise TimeoutError('Go health did not become ready within 60 seconds')
        finally:
            if proc is not None and proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            subprocess.run(['pg_ctl', '-D', str(pg), '-m', 'immediate', '-w', 'stop'], check=True, stdout=subprocess.DEVNULL)


if __name__ == '__main__':
    main()
