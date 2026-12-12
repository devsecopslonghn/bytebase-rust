#!/usr/bin/env python3
"""Role RPCs against pinned Go metadata and a separate Rust clone."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import subprocess
import tempfile

from verify_login import PIN, call, jwt, servers, sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_workspace_rotate import licensed_pair

ROBOT='robot@service.bytebase.com'
ADMIN='a@example.com'


def state(url):
    result=snapshot(url)
    result['roles']=json.loads(sql(url,"""SELECT json_agg(json_build_array(workspace,resource_id,name,description,permissions)
        ORDER BY resource_id) FROM role"""))
    for row in result['roles'] or []:
        row[-1].get('permissions',[]).sort()
    return result


def rest_call(port,method,path,body,headers):
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
    try:
        conn.request(method,path,body=json.dumps(body) if body is not None else None,
                     headers={'Content-Type':'application/json',**headers})
        r=conn.getresponse()
        return dict(status=r.status,body=json.loads(r.read()),cookies=r.headers.get_all('Set-Cookie',[]))
    finally:
        conn.close()


def verify(urls,ports,license=None):
    records=[]
    def mutate(stmt):
        for url in urls:sql(url,stmt)
    if license:
        mutate(f"""UPDATE setting SET value='{{"license":"{license}"}}' WHERE workspace='ws-a' AND name='SYSTEM'""")
    mutate("""INSERT INTO workspace(resource_id) VALUES ('ws-b');
        INSERT INTO role(resource_id,workspace,name,description,permissions) VALUES
        ('local','ws-a','Local','Test','{"permissions":["bb.roles.get","bb.projects.get","bb.roles.get"]}'),
        ('foreign','ws-b','Elsewhere','','{}'),
        ('updater','ws-a','Updater','','{"permissions":["bb.roles.update"]}');
        UPDATE policy SET payload=jsonb_set(payload,'{bindings,1}',
            '{"role":"roles/updater","members":["serviceAccounts/robot@service.bytebase.com"]}')
            WHERE type='IAM' AND workspace='ws-a'""")
    def compare(label,method,req,status=200,*,subject=ADMIN,rest=None,race=False):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        def request(port):
            if rest:return rest_call(port,*rest,headers)
            return call(port,req,'','/bytebase.v1.RoleService/'+method,headers)
        mutate('DELETE FROM audit_log')
        results=[]
        for url,port in zip(urls,ports):
            before=state(url)
            if race:
                with ThreadPoolExecutor(2) as pool:
                    replies=sorted(pool.map(request,[port,port]),key=lambda r:r['status'])
                assert [r['status'] for r in replies]==[200,409],replies
            else:
                replies=[request(port)]
            after=state(url)
            if status!=200 or method in ('ListRoles','GetRole'):
                assert before['roles']==after['roles']
            if race:after['audit'].sort(key=lambda a:'status' in a)
            results.append((replies,after))
        (a,left),(b,right)=results
        assert a==b and a[0]['status']==status,(label,str(a)[:900],str(b)[:900])
        assert left==right,(label,left,right)
        records.append(dict(label=label,method=method,licensed=bool(license),status=status,audits=len(left['audit'] or [])))
        return a[0]['body']

    def create(label,id,status=200,role=None,**kw):
        return compare(label,'CreateRole',dict(roleId=id,role=sample if role is None else role),status,**kw)
    def update(label,id,status=200,mask='title',allow=False,**kw):
        req=dict(role=dict(sample,name='roles/'+id),allowMissing=allow)
        if mask is not None:req['updateMask']=mask
        return compare(label,'UpdateRole',req,status,**kw)
    def remove(label,id,status=200,**kw):
        return compare(label,'DeleteRole',dict(name='roles/'+id),status,**kw)
    sample=dict(title='Test',description='Custom role',permissions=['bb.projects.list','bb.projects.get','bb.projects.list'])
    compare('anonymous','ListRoles',{},401,subject='')
    compare('forbidden','ListRoles',{},403,subject=ROBOT)
    roles=compare('ordered list','ListRoles',{})['roles']
    assert not any(r['name']=='roles/foreign' for r in roles)
    compare('REST list','ListRoles',{},rest=('GET','/v1/roles',None))
    for role in roles:
        name=role['name']
        assert compare(name,'GetRole',dict(name=name))==role
    compare('REST built-in','GetRole',{},rest=('GET','/v1/roles/workspaceAdmin',None))
    compare('unknown','GetRole',dict(name='roles/absent'),404)
    compare('other workspace','GetRole',dict(name='roles/foreign'),404)
    for name in ('','roles/','wrong/id','roles/id/extra'):
        compare('malformed '+name,'GetRole',dict(name=name),400)
    update('upsert permission','local',403,subject=ROBOT,allow=True)
    create('validation title','demo',400,dict(title='界'*201))
    compare('validation description','UpdateRole',dict(role={'name':'roles/local','description':'x'*1001},updateMask='description'),400)
    remove('built-in','workspaceAdmin',400)
    remove('in use','updater',400)
    remove('unknown delete','missing',404)
    remove('foreign delete','foreign',404)
    remove('REST delete','local',rest=('DELETE','/v1/roles/local',None))
    if not license:
        create('free create','demo',403)
        update('free update','demo',403)
        return records
    compare('grant list','UpdateRole',dict(role=dict(name='roles/updater',permissions=['bb.roles.list','bb.roles.update']),updateMask='permissions'))
    compare('permission effective','ListRoles',{},subject=ROBOT)
    compare('revoke list','UpdateRole',dict(role=dict(name='roles/updater',permissions=['bb.roles.update']),updateMask='permissions'))
    compare('revoke effective','ListRoles',{},403,subject=ROBOT)
    create('built-in','workspaceAdmin',400)
    create('id uppercase','Upper',400)
    create('invalid permissions','demo',400,dict(permissions=['bb.invalid','bb.other']))
    create('duplicate foreign id','foreign',409)
    create('duplicate race','demo',race=True)
    create('REST create','local',rest=('POST','/v1/roles?roleId=local',sample))
    update('missing mask','demo',400,None)
    update('built-in','workspaceAdmin',400)
    update('absent','missing',404)
    update('invalid path','demo',400,'name')
    update('upsert','upsert',allow=True)
    update('title patch','upsert',subject=ROBOT)
    compare('invalid grants','UpdateRole',dict(role=dict(name='roles/demo',permissions=['unknown']),updateMask='permissions'),400)
    compare('clear grants','UpdateRole',dict(role=dict(name='roles/demo'),updateMask='permissions'))
    compare('REST inferred mask','UpdateRole',{},rest=('PATCH','/v1/roles/demo',dict(title='Renamed')))
    compare('REST explicit mask','UpdateRole',{},rest=('PATCH','/v1/roles/demo?updateMask=description',dict(description='Changed')))
    mutate("""CREATE FUNCTION fail_role() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'fixture error'; END $$;
        CREATE TRIGGER fail_role BEFORE INSERT OR UPDATE OR DELETE ON role FOR EACH ROW EXECUTE FUNCTION fail_role()""")
    create('insert failure','fault',500)
    update('update failure','demo',500)
    remove('delete failure','demo',500)
    mutate('DROP TRIGGER fail_role ON role')
    remove('delete','demo')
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
    with tempfile.TemporaryDirectory(prefix='bb-roles-') as tmp:
        root=Path(tmp)
        original=args.go_binary or root/'original'
        if not args.go_binary:
            subprocess.run(['go','build','-p=4','-ldflags=-w -s','-o',original,'./backend/bin/server/main.go'],cwd=source,check=True)
        free=root/'free'
        free.mkdir()
        with servers(free,original.resolve(),args.binary.resolve(),prefix='roles-free') as (urls,p,q):
            records=verify(urls,[p,q])
        go,rust,key,license=licensed_pair(source,root)
        desc=auth_descriptor(source,'go',root)
        paid=root/'paid'
        paid.mkdir()
        with servers(paid,go,rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='roles-paid') as (urls,p,q):
            records.extend(verify(urls,[p,q],license))
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/roles.mjs',
                f'http://127.0.0.1:{p}',f'http://127.0.0.1:{q}',desc],input=jwt(),text=True))
            assert state(urls[0])==state(urls[1])
    summary=dict(web_calls=len(web)*4,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/role-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
