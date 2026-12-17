#!/usr/bin/env python3
"""Hold earlier findings past the worker scan deadline on both isolated backends."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile
import time

from verify_login import PIN,servers,sql
from verify_review_start import verify
from verify_sessions import pg_tool


def comparison(urls,ports):
    verify(urls,ports)
    with ExitStack() as stack:
        writers=[]
        for url in urls:
            sql(url,"""INSERT INTO issue_comment(project,issue_id,resource_id,thread_state,payload)
                       VALUES ('alpha',301,'held','OPEN','{"reviewMetadata":{"fingerprint":"old"}}')""")
            proc=stack.enter_context(subprocess.Popen(
                [pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True))
            proc.stdin.write("BEGIN; SELECT pg_backend_pid(); SELECT resource_id FROM issue_comment WHERE resource_id='held' FOR UPDATE;\n")
            proc.stdin.flush()
            pid=int(proc.stdout.readline())
            assert proc.stdout.readline().strip()=='held'
            writers.append((proc,pid))
            sql(url,'DROP TRIGGER hold_review ON review_run')
        for url,(_,pid) in zip(urls,writers):
            deadline=time.monotonic()+15
            while sql(url,f"SELECT count(*) FROM pg_stat_activity WHERE {pid}=ANY(pg_blocking_pids(pid))")=='0':
                assert time.monotonic()<deadline,'worker did not reach the held finding'
                time.sleep(.1)
        # The other issue must finish during the hold. The first remains
        # owned and cannot publish a partial result at the scan deadline.
        time.sleep(22)
        for url in urls:
            assert sql(url,"SELECT status FROM review_run WHERE project='alpha' AND issue_id=309")=='DONE'
            assert sql(url,"SELECT status FROM review_run WHERE project='alpha' AND issue_id=301")=='RUNNING'
            assert sql(url,"SELECT count(*) FROM issue_comment WHERE project='alpha' AND issue_id=301")=='1'
        for proc,_ in writers:
            proc.communicate('COMMIT;\n',timeout=5)
            assert proc.returncode==0
    results=[]
    for url in urls:
        deadline=time.monotonic()+10
        while sql(url,"SELECT status FROM review_run WHERE project='alpha' AND issue_id=301")!='DONE':
            assert time.monotonic()<deadline,sql(url,"SELECT issue_id,status,attempt FROM review_run")
            time.sleep(.1)
        results.append(json.loads(sql(url,"""SELECT json_build_array(r.status,r.attempt,r.payload,
            EXISTS(SELECT FROM replica_heartbeat WHERE replica_id=r.replica_id),
            (SELECT json_agg(json_build_array(thread_state,payload) ORDER BY created_at)
             FROM issue_comment WHERE issue_id=301 AND project='alpha'))
            FROM review_run r WHERE project='alpha' AND issue_id=301""")))
    assert results[0]==results[1],results
    status,attempt,_,live,events=results[0]
    assert status=='DONE' and live and len(events)==2 and events[0][0]=='RESOLVED'
    assert events[1][1]['reviewRunCompletion']['supersededCount']==1
    return attempt


def main():
    parser=argparse.ArgumentParser()
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key,type=Path,required=True)
    args=parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip()==PIN
    with tempfile.TemporaryDirectory(prefix='bb-review-hold-') as tmp:
        with servers(Path(tmp),args.go_binary.resolve(),args.binary.resolve(),prefix='review-hold') as (urls,g,r):
            attempt=comparison(urls,[g,r])
    print(dict(source=PIN,cases=1,attempt=attempt,hold_seconds=22,status='passed',services_cleaned=True))


if __name__=='__main__':
    main()
