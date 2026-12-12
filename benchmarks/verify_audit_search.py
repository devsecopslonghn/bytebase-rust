#!/usr/bin/env python3
"""Compare audit log projection, retention and bounded traversal using isolated metadata."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor
from verify_workspace_rotate import licensed_pair
from verify_roles import rest_call
from datetime import datetime, timezone, timedelta

METHOD='/bytebase.v1.AuditLogService/SearchAuditLogs'
ROBOT='robot@service.bytebase.com'


def verify(urls,ports,plan,license):
    records=[]
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    if plan!='FREE':
        mutate(f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
    mutate("""INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','alpha','Alpha'),('old','foreign','Other')""")
    now=datetime.now(timezone.utc).replace(microsecond=0)
    parent='projects/alpha'
    for key,age,fields in [
        ('a',1,dict(method='first',request='{}',severity='INFO',requestMetadata=dict(callerIp='127.0.0.1'),
                    serviceData={'@type':'type.googleapis.com/bytebase.v1.AuditData','policyDelta':{'bindingDeltas':[{'role':'roles/projectOwner','action':'ADD','member':'users/a@example.com'}]}})),
        ('b',2,dict(method='second',severity='WARNING',status={'code':3,'message':'fixture'},latency='0.500s',
                    mcpDelegation=dict(scope='read',resource='projects/alpha',clientId='client',correlationId='trace'))),
        ('c',2,dict(method='third',severity='ERROR',federatedIdentity=dict(issuer='local',subject='synthetic'))),
        ('d',9,dict(method='old',severity='NOTICE')),
        ('e',3,dict(method='workspace',parent='workspaces/ws-a')),
        ('f',2,dict(method='foreign',parent='projects/foreign'))]:
        payload=dict(parent=parent,user='users/a@example.com',resource='projects/alpha')
        payload.update(fields)
        ws='old' if key=='f' else 'ws-a'
        mutate(f"""INSERT INTO audit_log(resource_id,workspace,created_at,payload) VALUES
           ('{key}','{ws}','{(now-timedelta(days=age)).isoformat()}','{json.dumps(payload)}')""")
    def clear():
        mutate("DELETE FROM audit_log WHERE length(resource_id)>1")
    def compare(label,req,status=200,subject='a@example.com',rest=None):
        clear()
        results=[]
        for url,port in zip(urls,ports):
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            reply=rest_call(port,'POST',rest,req,headers) if rest else call(port,req,'',METHOD,headers)
            logs=json.loads(sql(url,"""SELECT coalesce(json_agg(payload-'latency'-'requestMetadata'),'[]')
                FROM audit_log WHERE length(resource_id)>1"""))
            for entry in logs:
                for field in ('request','response'):
                    if field in entry:
                        entry[field]=json.loads(entry[field])
                assert 'auditLogs' not in entry.get('response',{})
            results.append((reply,logs))
        (a,l),(b,r)=results
        assert a==b and a['status']==status,(plan,label,a,b)
        assert l==r,(plan,label,l,r)
        records.append(dict(plan=plan,name=label,status=status,response=a['body'],audit=l))
        return a['body'].get('auditLogs',[])
    compare('anonymous',{},401,'')
    compare('denied',dict(parent=parent),403,ROBOT)
    compare('outside',dict(parent='projects/foreign'),404)
    if plan=='FREE':
        compare('feature',dict(parent=parent),403)
        compare('feature before filter',dict(filter='unknown == "x"'),403)
        return records
    project=compare('project',dict(parent=parent))
    assert [x['method'] for x in project]==['first','third','second']+(['old'] if plan=='ENTERPRISE' else [])
    compare('workspace',{})
    compare('wildcard',dict(parent='projects/-'))
    compare('rest project',dict(orderBy='create_time asc'),rest='/v1/projects/alpha/auditLogs:search')
    compare('rest workspace',dict(orderBy='create_time desc'),rest='/v1/auditLogs:search')
    for f in ['method == "second"','actor == "users/a@example.com"','resource == "projects/alpha"',
              'severity == "INFO" || severity == "WARNING"','mcp == true','mcp == false',
              'mcp_correlation_id == "trace"','federated_subject == "synthetic"',
              'create_time >= "2020-01-01T00:00:00Z" && create_time <= "2030-01-01T00:00:00Z"']:
        compare(f,dict(filter=f))
    for f in ['mcp == "no"','unknown == 1','actor == 1','method != "x"','actor >= "x"']:
        compare(f,dict(filter=f),400)
    compare('invalid order',dict(orderBy='actor desc'),400)
    compare('invalid token',dict(pageToken='?'),400)
    for order in ['asc','desc']:
        clear()
        expected=[x['name'] for x in project]
        if order=='asc':
            expected=[x['name'] for x in sorted(project,key=lambda x:x['createTime'])]
        for url,port in zip(urls,ports):
            names=[]
            token=''
            for i in range(len(expected)):
                req=dict(parent=parent,pageSize=1,orderBy='create_time '+order,pageToken=token)
                reply=call(port,req,'',METHOD,{'Authorization':'Bearer '+jwt()})
                assert reply['status']==200,reply
                names.append(reply['body']['auditLogs'][0]['name'])
                token=reply['body'].get('nextPageToken','')
                assert bool(token)==(i<len(expected)-1),(plan,order,i,token)
            assert names==expected,names
            assert sql(url,"SELECT count(*) FROM audit_log WHERE length(resource_id)>1")==str(len(expected))
        records.append(dict(plan=plan,name='bounded traversal '+order,pages=len(expected)))
    for i,origin in enumerate(['go','rust']):
        clear()
        req=dict(parent=parent,pageSize=1)
        headers={'Authorization':'Bearer '+jwt()}
        first=call(ports[i],req,'',METHOD,headers)
        token=first['body']['nextPageToken']
        second=call(ports[1-i],dict(req,pageToken=token),'',METHOD,headers)
        assert second['status']==200 and second['body']['auditLogs']==project[1:2],second
        records.append(dict(plan=plan,name='continue '+origin+' token on other backend'))
    detail={'@type':'bytebase.v1.PermissionDeniedDetail',
            'method':'/bytebase.v1.OrgPolicyService/DeletePolicy',
            'requiredPermissions':['bb.policies.delete']}
    mutate(f"""UPDATE audit_log SET payload=jsonb_set(payload,'{{status,details}}',
        '{json.dumps([detail])}') WHERE resource_id='b'""")
    entries=compare('policy denial detail',dict(parent=parent))
    assert next(e for e in entries if e['method']=='second')['status']['details']==[detail]
    mutate("UPDATE audit_log SET payload=payload #- '{status,details}' WHERE resource_id='b'")
    clear()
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
    with tempfile.TemporaryDirectory(prefix='bb-audit-search-') as tmp:
        root=Path(tmp)
        original=args.go_binary or root/'original'
        if not args.go_binary:
            subprocess.run(['go','build','-p=4','-ldflags=-w -s','-o',original,'./backend/bin/server/main.go'],cwd=source,check=True)
        free=root/'free'
        free.mkdir()
        with servers(free,original.resolve(),args.binary.resolve(),prefix='audit-search-free') as (urls,p,q):
            records=verify(urls,[p,q],"FREE",None)
        go,rust,key,plans=licensed_pair(source,root,plans=True)
        desc=auth_descriptor(source,'go',root)
        web=[]
        for plan in ['TEAM','ENTERPRISE']:
            paid=root/plan
            paid.mkdir()
            with servers(paid,go,rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='audit-search-'+plan) as (urls,p,q):
                records.extend(verify(urls,[p,q],plan,plans[plan]))
                web.extend(json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/audit-search.mjs',
                    f'http://127.0.0.1:{p}',f'http://127.0.0.1:{q}',desc],input=jwt(),text=True)))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/audit-search-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
