#!/usr/bin/env python3
"""Linux paired SQL editor pilot on isolated PostgreSQL targets, one client."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import statistics
import subprocess
import tempfile
import time

from measure_task_read import memory, summarize, ticks
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import app
from verify_org_read import OWNER
from verify_pg_preview import target
from verify_sql_query import METHOD, NAME, SCALED, prepare, seed_policy

COUNT = 200
WARMUP = 20
PAIRS = 5


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def persisted(url):
    # Every call must leave one matching history row and one audit record
    # without result rows. Check the entire batch outside the timed region.
    counts = json.loads(sql(url, """SELECT json_build_array(
        (SELECT count(*) FROM query_history),
        (SELECT count(*) FROM query_history WHERE type='QUERY' AND creator='a@example.com'
         AND statement=$q$""" + SCALED + """$q$ AND payload ? 'duration'),
        (SELECT count(*) FROM audit_log),
        (SELECT count(*) FROM audit_log WHERE workspace='ws-a'
         AND payload->>'method'='/bytebase.v1.SQLService/Query' AND payload->>'user'='users/a@example.com'
         AND (payload->>'response')::jsonb #> '{results,0,latency}' IS NOT NULL
         AND (payload->>'response')::jsonb #> '{results,0,rows}' IS NULL))"""))
    assert counts == [COUNT + WARMUP] * 4, counts
    return dict(history=counts[0], audit=counts[2])


def trial(port, pid, expected):
    headers = {'Authorization': 'Bearer ' + jwt(OWNER)}
    request = dict(name=NAME, statement=SCALED)
    time.sleep(1)
    idle = memory(pid)
    samples, latencies = [], []
    for i in range(-WARMUP, COUNT):
        if i == 0:
            before = ticks(pid)
            begin = time.perf_counter_ns()
        start = time.perf_counter_ns()
        response = call(port, request, '', METHOD, headers)
        elapsed = time.perf_counter_ns() - start
        assert response['status'] == 200 and not response['cookies'], response
        result, = response['body']['results']
        assert result.pop('latency') and len(result['rows']) == 2
        if not expected:
            expected.update(response)
        assert response == expected, response
        if i >= 0:
            latencies.append(round(elapsed / 1000))
            if (i + 1) % 10 == 0:
                samples.append(memory(pid))
    seconds = (time.perf_counter_ns() - begin) / 1e9
    cpu = (ticks(pid) - before) / os.sysconf('SC_CLK_TCK')
    metrics = dict(requests_per_second=COUNT / seconds, cpu_ms_per_request=cpu * 1000 / COUNT)
    for metric in ('pss_kib', 'rss_kib'):
        values = [s[metric] for s in samples]
        metrics['idle_' + metric] = idle[metric]
        metrics['median_' + metric] = statistics.median(values)
        metrics['sampled_peak_' + metric] = max(values)
    for q in (50, 95, 99):
        metrics[f'p{q}_us'] = sorted(latencies)[math.ceil(q * COUNT / 100) - 1]
    return dict(metrics=metrics, elapsed_seconds=seconds, idle=idle, samples=samples,
                latency_us=latencies, failures=0)


def main():
    parser = argparse.ArgumentParser()
    for flag in ('source', 'binary', 'go-binary'):
        parser.add_argument('--' + flag, required=True, type=Path)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=args.source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=args.source, check=True)
    subprocess.run(['git', 'diff', '--exit-code', 'HEAD', '--', 'src', 'crates', 'proto',
                    'Cargo.toml', 'Cargo.lock'], cwd=repo, check=True)
    binaries = [args.go_binary.resolve(), args.binary.resolve()]
    hashes = [digest(path) for path in binaries]
    runs, metadata, expected = [], [], {}
    with tempfile.TemporaryDirectory(prefix='bb-query-') as tmp, ExitStack() as stack:
        root = Path(tmp)
        numbers = []
        for side in ('reference', 'candidate'):
            path = root / side
            path.mkdir()
            numbers.append(stack.enter_context(target(path)))
            sql(f'postgresql://preview@/alpha?host={path}&port={numbers[-1]}',
                "ALTER DATABASE alpha SET timezone='America/New_York'")

        def measure(urls):
            prepare(urls, numbers)
            for url in urls:
                seed_policy(url, 'FREE')
                metadata.append(dict(version=sql(url, 'SHOW server_version'),
                                     database_bytes=int(sql(url, 'SELECT pg_database_size(current_database())'))))
            for pair in range(PAIRS):
                for i in ([0, 1] if pair % 2 == 0 else [1, 0]):
                    url = urls[i]
                    sql(url, 'TRUNCATE audit_log, query_history; DELETE FROM replica_heartbeat')
                    with app(binaries[i], url, root, go=i == 0, go_args=['--ha'],
                             prefix='query-pilot', logsuffix=f'-{pair}', with_process=True) as (port, proc):
                        run = trial(port, proc.pid, expected)
                        run.update(persisted(url))
                    runs.append(dict(backend=['go', 'rust'][i], pair=pair + 1, **run))

        with servers(root, *binaries, prefix='query-pilot-init', after_stop=measure):
            pass
    assert hashes == [digest(path) for path in binaries]
    result = dict(source=PIN, rust_commit=subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip(),
        script_sha256=digest(Path(__file__)), binaries_sha256=dict(zip(('go', 'rust'), hashes)),
        kernel=platform.release(), arch=platform.machine(), os=platform.freedesktop_os_release()['PRETTY_NAME'],
        cpu=next(line.split(':', 1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines()
                 if line.startswith('model name')), memory=Path('/proc/meminfo').read_text().splitlines()[0],
        metadata=metadata, concurrency=1, warmup=WARMUP, requests=COUNT, statement=SCALED,
        clock_ticks_per_second=os.sysconf('SC_CLK_TCK'), response=expected, metrics=summarize(runs),
        runs=runs, services_cleaned=True)
    Path('benchmarks/results/sql-query-pilot.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result['metrics'], indent=2))


if __name__ == '__main__':
    main()
