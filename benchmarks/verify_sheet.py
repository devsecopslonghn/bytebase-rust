#!/usr/bin/env python3
"""Exercise project sheets on isolated Go and Rust metadata, including audit records."""
import argparse
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
import base64
import hashlib
from verify_project_create import snapshot
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor

ROBOT = 'robot@service.bytebase.com'



def verify(urls,ports):
    records=[]
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    mutate("""INSERT INTO workspace(resource_id) VALUES ('ws-b');
        INSERT INTO project(resource_id,name,workspace,deleted) VALUES
        ('alpha','Title','ws-a',false),('archive','Archived','ws-a',true),
        ('outside','Other','ws-b',false),('beta','Other','ws-a',false)""")
    parent='projects/alpha'
    def sheet(text):
        return dict(content=base64.b64encode(text.encode()).decode())
    text='SELECT élève;'
    digest=hashlib.sha256(text.encode()).hexdigest()
    name=parent+'/sheets/'+digest
    create=dict(parent=parent,sheet=sheet(text))
    batch=dict(parent=parent,requests=[create,dict(sheet=sheet("SELECT 2")),create])
    def state(url):
        return sql(url,"""SELECT json_build_array(
          (SELECT json_agg(json_build_array(encode(sha256,'hex'),md5(content)) ORDER BY sha256) FROM sheet_blob),
          (SELECT json_agg(json_build_array(project,encode(sha256,'hex')) ORDER BY project,sha256) FROM sheet_blob_ref))""")
    def check(label,method='CreateSheet',req=create,status=200,subject='a@example.com',rest=None):
        mutate('DELETE FROM audit_log')
        answers=[]
        for url,port in zip(urls,ports):
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            before=state(url)
            if rest:
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=15)
                try:
                    get=method=='GetSheet'
                    conn.request('GET' if get else 'POST','/v1/'+rest,
                        body=None if get else json.dumps(req['sheet'] if method=='CreateSheet' else req),
                        headers={**headers,'Content-Type':'application/json'})
                    res=conn.getresponse()
                    reply=dict(status=res.status,body=json.loads(res.read()),cookies=res.headers.get_all('Set-Cookie',[]))
                finally:
                    conn.close()
            else:
                reply=call(port,req,'','/bytebase.v1.SheetService/'+method,headers)
            audit=snapshot(url)['audit']
            if audit:
                audit.sort(key=lambda entry: entry['parent'])
            after=state(url)
            if reply['status']!=200 or method=='GetSheet':
                assert before==after,label
            body=reply['body']
            if len(body.get('content',''))>500:
                raw=base64.b64decode(body.pop('content'))
                body.update(length=len(raw),digest=hashlib.sha256(raw).hexdigest())
            answers.append((reply,audit,after))
        (a,logs,rows),(b,other,stored)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert logs==other,(label,logs,other)
        assert rows==stored,label
        assert '"content"' not in json.dumps(logs)
        records.append(dict(name=label,status=status,response=a['body'],audit=logs))
        return a['body']
    check('anonymous',subject='',status=401)
    check('denied',subject=ROBOT,status=403)
    for project in ['missing','outside','archive']:
        check(project,req=dict(create,parent='projects/'+project),status=404)
    check('missing sheet',req=dict(parent=parent),status=400)
    assert check('unicode')['name']==name
    check('duplicate',rest=parent+'/sheets')
    check('read','GetSheet',dict(name=name))
    check('uppercase','GetSheet',dict(name=parent+'/sheets/'+digest.upper()))
    check('unreferenced','GetSheet',dict(name=name.replace('alpha','beta')),404)
    check('shared blob',req=dict(create,parent='projects/beta'))
    check('rest read','GetSheet',{},rest=name.replace('alpha','beta')+'?raw=true')
    check('malformed hash','GetSheet',dict(name=parent+'/sheets/no'),404)
    check('invalid path','GetSheet',dict(name=parent),400)
    check('empty batch','BatchCreateSheets',dict(parent=parent),400)
    check('mismatch','BatchCreateSheets',dict(parent=parent,requests=[dict(sheet=sheet('partial')),dict(create,parent='projects/beta')]),400)
    check('ordered duplicates','BatchCreateSheets',batch)
    check('rest batch','BatchCreateSheets',batch,rest=parent+'/sheets:batchCreate')
    check('empty content',req=dict(parent=parent,sheet={}))
    check('invalid raw','GetSheet',{},400,rest=name+'?raw=no')
    check('repeated raw','GetSheet',{},400,rest=name+'?raw=1&raw=0')
    check('ignore output fields',req=dict(parent=parent,sheet=dict(sheet('SELECT 3'),name='projects/beta/sheets/fake',contentSize='999')))
    mutate("""INSERT INTO policy(workspace,resource_type,resource,type,payload) VALUES
       ('ws-a','PROJECT','projects/alpha','IAM','{"bindings":[{"role":"roles/projectOwner","members":["serviceAccounts/robot@service.bytebase.com"]}]}')""")
    check('project owner',subject=ROBOT)
    check('project owner read','GetSheet',dict(name=name),subject=ROBOT)
    check('other project denied','GetSheet',dict(name=name.replace('alpha','beta')),403,subject=ROBOT)
    check('project owner batch','BatchCreateSheets',dict(parent=parent,requests=[create]),subject=ROBOT)
    check('implicit child parent','BatchCreateSheets',batch,403,subject=ROBOT)
    mutate("""CREATE FUNCTION fail_ref() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture'; END$$;
        CREATE TRIGGER fail_ref BEFORE INSERT ON sheet_blob_ref FOR EACH ROW EXECUTE FUNCTION fail_ref()""")
    check('rollback',req=dict(parent=parent,sheet=sheet('rollback')),status=500)
    mutate("DROP TRIGGER fail_ref ON sheet_blob_ref")
    large=('é'+'x'*2097152).encode()
    key=hashlib.sha256(large).hexdigest()
    mutate(f"""INSERT INTO sheet_blob(sha256,content) VALUES(decode('{key}','hex'),'é'||repeat('x',2097152));
         INSERT INTO sheet_blob_ref(project,sha256) VALUES('alpha',decode('{key}','hex'))""")
    for raw in [False,True]:
        body=check('large raw='+str(raw),'GetSheet',dict(name=parent+'/sheets/'+key,raw=raw))
        assert body['length']==len(large)-(not raw) and int(body['contentSize'])==len(large)
    from concurrent.futures import ThreadPoolExecutor
    content='SELECT 77'
    key=hashlib.sha256(content.encode()).hexdigest()
    for url,port in zip(urls,ports):
        access_token=jwt()
        def concurrent_write(i):
            project='alpha' if i%2 else 'beta'
            result=call(port,dict(parent='projects/'+project,sheet=sheet(content)),'',
                        '/bytebase.v1.SheetService/CreateSheet',{'Authorization':'Bearer '+access_token})
            assert result['status']==200 and result['body']['name']==f'projects/{project}/sheets/{key}'
        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(concurrent_write,range(6)))
        assert sql(url,f"SELECT count(*) FROM sheet_blob WHERE sha256=decode('{key}','hex')")=='1'
        assert sql(url,f"SELECT count(*) FROM sheet_blob_ref WHERE sha256=decode('{key}','hex')")=='2'
    assert state(urls[0])==state(urls[1])
    records.append(dict(name='concurrent shared content',writes_per_backend=6,blobs=1,refs=2))
    return records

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
    with tempfile.TemporaryDirectory(prefix='bb-sheet-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='sheet') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/sheet.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(), text=True))
            for url in urls:
                sql(url,"DELETE FROM audit_log")
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=len(web)*3,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/sheet-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
