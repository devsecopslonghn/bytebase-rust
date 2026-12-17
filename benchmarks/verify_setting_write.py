#!/usr/bin/env python3
"""Compare masked setting updates, permissions, previews and redacted audits."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_workspace_rotate import licensed_pair
from verify_roles import rest_call
from verify_org_read import OWNER,USER,seed


def verify(urls,ports,plan='FREE',license=None):
    seed(urls)
    if license:
        for url in urls:
            sql(url,f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
    records=[]
    def check(label,key,value,mask,status=200,*,allow=False,preview=False,subject=OWNER,rest=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        name='settings/'+key
        setting=dict(name=name,value=value)
        req=dict(setting=setting,allowMissing=allow,validateOnly=preview)
        if mask is not None:req['updateMask']=mask
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            before=state(url)
            if rest:
                from urllib.parse import urlencode
                reply=rest_call(port,'PATCH','/v1/'+name+'?'+urlencode({k:v for k,v in req.items() if k!='setting'}),setting,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.SettingService/UpdateSetting',headers)
            after=state(url)
            audit=snapshot(url)['audit']
            if preview or status!=200:assert before==after,label
            assert 'fixture-private' not in json.dumps(audit),label
            answers.append((reply,audit,after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert one==two,label
        records.append(dict(plan=plan,name=label,status=status,body=a['body'],audit=left))
    mcp=dict(mcp=dict(capability='READ_ONLY'))
    cap='value.mcp.capability'
    check('anonymous','MCP',mcp,cap,401,subject='')
    check('denied','MCP',mcp,cap,403,subject=USER)
    check('missing','MCP',mcp,cap,404)
    check('mask','MCP',mcp,None,400,allow=True)
    check('empty','MCP',dict(mcp={}),cap,400,allow=True)
    check('invalid','MCP',mcp,'value.mcp.bad',400,allow=True)
    check('preview','MCP',mcp,cap,allow=True,preview=True)
    check('create','MCP',mcp,cap,allow=True)
    check('update','MCP',dict(mcp=dict(capability='DISABLED')),cap,rest=True)
    check('AI missing','AI',dict(ai=dict(enabled=True)),'value.ai.enabled',400,allow=True)
    ai=dict(enabled=True,endpoint='https://fixture.invalid',model='test',provider='OPEN_AI')
    mask='value.ai.enabled,value.ai.endpoint,value.ai.provider,value.ai.model'
    check('AI key','AI',dict(ai=ai),mask,400,allow=True)
    check('AI create','AI',dict(ai=dict(ai,apiKey='fixture-private')),mask+',value.ai.apiKey',allow=True)
    check('AI invalid','AI',dict(ai=ai),'value.ai.version',400)
    check('AI preview','AI',dict(ai=dict(model='test2')),'value.ai.model',preview=True)
    check('AI model','AI',dict(ai=dict(model='test2')),'value.ai.model',rest=True)
    check('AI review','AI',dict(ai=dict(sqlReviewEnabled=True)),'value.ai.sqlReviewEnabled',403 if plan=='FREE' else 200)
    smtp=dict(host='example.invalid',port=25,username='fixture')
    email={'from':'a@example.com','fromName':'A','type':'SMTP','smtp':dict(smtp,password='fixture-private')}
    check('email missing','EMAIL',dict(email={}), 'value.email.from',400,allow=True)
    check('email create','EMAIL',dict(email=email),'value.email.from,value.email.fromName,value.email.type,value.email.smtp',allow=True)
    check('email port','EMAIL',dict(email=dict(smtp=dict(smtp,port=0))),'value.email.smtp',400)
    check('email password','EMAIL',dict(email=dict(smtp=dict(smtp,port=26))),'value.email.smtp')
    sp=dict(tenantId='tenant',clientId='client')
    fields='value.export.sharepoint.tenantId,value.export.sharepoint.clientId,value.export.sharepoint.clientSecret'
    check('export','EXPORT',dict(export=dict(sharepoint=dict(sp,clientSecret='fixture-private'))),fields,403 if plan=='FREE' else 200,allow=True)
    if plan=='ENTERPRISE':
        check('export preview','EXPORT',dict(export=dict(sharepoint=sp)),fields,preview=True)
        check('export clear','EXPORT',dict(export=dict(sharepoint={})),fields)
    # With two masked edits, the second audit must see the first response.
    from concurrent.futures import ThreadPoolExecutor
    for url,port in zip(urls,ports):
        sql(url,"DELETE FROM audit_log")
        def patch(pair):
            k,v=pair
            req=dict(setting=dict(name='settings/AI',value=dict(ai={k:v})),updateMask='value.ai.'+k)
            return call(port,req,'','/bytebase.v1.SettingService/UpdateSetting',{'Authorization':'Bearer '+jwt(OWNER)})
        with ThreadPoolExecutor(max_workers=2) as pool:
            replies=list(pool.map(patch,[('model','latest'),('endpoint','https://new.invalid')]))
        assert all(r['status']==200 for r in replies),replies
        audits=snapshot(url)['audit']
        assert len(audits)==2 and 'fixture-private' not in json.dumps(audits)
        pair=[(a['serviceData']['value']['ai'],a['response']['value']['ai']) for a in audits]
        assert pair[0][0]==pair[1][1] or pair[1][0]==pair[0][1],pair
        stored=json.loads(sql(url,"SELECT value FROM setting WHERE workspace='ws-a' AND name='AI'"))
        assert stored['model']=='latest' and stored['endpoint']=='https://new.invalid'
        assert stored['apiKey']=='fixture-private'
    assert state(urls[0])==state(urls[1])
    records.append(dict(plan=plan,name='concurrent masked AI edits',writes=2,audits=2))
    if plan=='ENTERPRISE':
        from verify_audit_search import METHOD
        for port in ports:
            reply=call(port,{},'',METHOD,{'Authorization':'Bearer '+jwt(OWNER)})
            assert reply['status']==200,reply['status']
            logs=reply['body']['auditLogs']
            assert len(logs)==2 and 'fixture-private' not in json.dumps(logs)
            for log in logs:
                before=log['serviceData']
                assert before['@type']=='type.googleapis.com/bytebase.v1.Setting'
                assert before['name']=='settings/AI' and before['value']['ai']['enabled']
        records.append(dict(plan=plan,name='typed setting history via SearchAuditLogs',entries=2))
    return records

def state(url):
    return sql(url,"SELECT json_agg(s ORDER BY workspace,name) FROM setting s WHERE name!='SYSTEM'")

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
    with tempfile.TemporaryDirectory(prefix='bb-setting-write-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='setting-write') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/setting-write.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert state(urls[0])==state(urls[1])


        licensed=root/'licensed'
        licensed.mkdir()
        paid_go,paid_rust,key,plans=licensed_pair(source,licensed,plans=True)
        for plan in ('ENTERPRISE',):
            data=root/plan
            data.mkdir()
            with servers(data,paid_go,paid_rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='setting-write-'+plan) as (urls,p,q):
                records.extend(verify(urls,[p,q],plan,plans[plan]))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/setting-write-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
