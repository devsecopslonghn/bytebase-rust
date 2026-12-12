#!/usr/bin/env python3
"""Compare audit exports and decoded spreadsheet cells against pinned Go."""
import argparse
import base64
from datetime import datetime, timezone, timedelta
import io
import json
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as xml
import zipfile

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor
from verify_workspace_rotate import licensed_pair
from verify_roles import rest_call

METHOD='/bytebase.v1.AuditLogService/ExportAuditLogs'
ROBOT='robot@service.bytebase.com'


def cells(content):
    ns='{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
    with zipfile.ZipFile(io.BytesIO(content)) as book:
        workbook=xml.fromstring(book.read('xl/workbook.xml'))
        assert [s.get('name') for s in workbook.iter(ns+'sheet')]==['Sheet1']
        strings=xml.fromstring(book.read('xl/sharedStrings.xml'))
        shared=[''.join(v.itertext()) for v in strings.iter(ns+'si')]
        page=xml.fromstring(book.read('xl/worksheets/sheet1.xml'))
        assert not list(page.iter(ns+'f'))
        result=[]
        for row in page.iter(ns+'row'):
            values=['']*8
            for cell in row.iter(ns+'c'):
                value=cell.findtext(ns+'v','')
                if cell.get('t')=='s':
                    value=shared[int(value)]
                values[ord(cell.get('r')[0])-65]=value
            result.append(values)
        return result


def verify(urls,ports,plan,license):
    records=[]
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    if plan!='FREE':
        mutate(f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
    mutate("""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','alpha','Alpha'),('old','foreign','Other')""")
    parent='projects/alpha'
    recent=(datetime.now(timezone.utc)-timedelta(days=1)).replace(microsecond=123456).isoformat()
    for key,fields in [('a',dict(request='{"x":"<script>&"}',response='=1+2',severity='WARNING')),
                       ('b',dict(status=dict(code=3,message='bad "value"'),severity='ERROR')),
                       ('c',dict(parent='workspaces/ws-a',request='é,comma\nnext')),
                       ('d',dict(parent='projects/foreign')),('e',dict(method='expired'))]:
        payload=dict(parent=parent,method='fixture',user='users/a@example.com',resource='projects/alpha')
        payload.update(fields)
        ws='old' if key=='d' else 'ws-a'
        created="2020-01-01T12:30:00Z" if key=="e" else recent
        mutate(f"""INSERT INTO audit_log(resource_id,workspace,created_at,payload) VALUES
           ('{key}','{ws}','{created}','{json.dumps(payload)}')""")
    def compare(label,fmt='CSV',status=200,subject='a@example.com',rest=None,**changes):
        req=dict(parent=parent,format=fmt,filter='method == "fixture"')
        req.update(changes)
        results=[]
        mutate("DELETE FROM audit_log WHERE length(resource_id)>1")
        for url,port in zip(urls,ports):
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            reply=rest_call(port,'POST',rest,req,headers) if rest else call(port,req,'',METHOD,headers)
            logs=json.loads(sql(url,"""SELECT coalesce(json_agg(payload-'latency'-'requestMetadata'),'[]')
                FROM audit_log WHERE length(resource_id)>1"""))
            for entry in logs:
                for field in ['request','response']:
                    if field in entry:
                        entry[field]=json.loads(entry[field])
                assert 'content' not in entry.get('response',{})
            if reply['status']==200:
                body=reply['body']
                content=base64.b64decode(body.pop('content'))
                body['decoded']=cells(content) if fmt=='XLSX' else content.decode()
                # Go prototext varies spacing between code and message by binary.
                if fmt=='XLSX':
                    for row in body['decoded']:
                        row[7]=row[7].replace('code:3  message:', 'code:3 message:')
                else:
                    body['decoded']=body['decoded'].replace('code:3  message:', 'code:3 message:')
            results.append((reply,logs))
        (a,l),(b,r)=results
        assert a==b and a['status']==status,(plan,label,a,b)
        assert l==r,(plan,label,l,r)
        records.append(dict(plan=plan,name=label,status=status,response=a['body'],audit=l))
        return a['body']
    compare('anonymous',status=401,subject='')
    compare('denied',status=403,subject=ROBOT)
    compare('outside',parent='projects/foreign',status=404)
    if plan=='FREE':
        compare('feature',status=403)
        compare('feature first',status=403,filter='')
        return records
    expired=compare('retention','JSON',filter='method == "expired"')
    assert len(json.loads(expired['decoded']))==(0 if plan=='TEAM' else 1)
    compare('missing filter',status=400,filter='')
    compare('invalid filter',status=400,filter='unknown == 1')
    compare('unsupported','SQL',400)
    compare('invalid page',status=400,pageToken='?')
    for fmt in ('CSV','JSON','XLSX'):
        compare('project '+fmt,fmt)
        compare('workspace '+fmt,fmt,parent='projects/-',rest='/v1/auditLogs:export')
        compare('empty '+fmt,fmt,filter='method == "nothing"')
    compare('project REST',rest='/v1/projects/alpha/auditLogs:export')
    for i,origin in enumerate(['go','rust']):
        hdr={'Authorization':'Bearer '+jwt()}
        req=dict(parent=parent,format='JSON',pageSize=1,filter='method == "fixture"')
        first=call(ports[i],req,'',METHOD,hdr)
        assert first['status']==200
        second=call(ports[1-i],dict(req,pageToken=first['body']['nextPageToken']),'',METHOD,hdr)
        assert second['status']==200 and 'nextPageToken' not in second['body']
        assert json.loads(base64.b64decode(second['body']['content']))[0]['response']=='=1+2'
        records.append(dict(plan=plan,name='continue '+origin+' token'))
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
    with tempfile.TemporaryDirectory(prefix='bb-audit-export-') as tmp:
        root=Path(tmp)
        original=args.go_binary or root/'original'
        if not args.go_binary:
            subprocess.run(['go','build','-p=4','-ldflags=-w -s','-o',original,'./backend/bin/server/main.go'],cwd=source,check=True)
        free=root/'free'
        free.mkdir()
        with servers(free,original.resolve(),args.binary.resolve(),prefix='audit-export-free') as (urls,p,q):
            records=verify(urls,[p,q],"FREE",None)
        go,rust,key,plans=licensed_pair(source,root,plans=True)
        desc=auth_descriptor(source,'go',root)
        web=[]
        for plan in ["TEAM","ENTERPRISE"]:
            paid=root/plan
            paid.mkdir()
            with servers(paid,go,rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='audit-export-'+plan) as (urls,p,q):
                records.extend(verify(urls,[p,q],plan,plans[plan]))
                web.extend(json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/audit-export.mjs',
                    f'http://127.0.0.1:{p}',f'http://127.0.0.1:{q}',desc],input=jwt(),text=True)))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/audit-export-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
