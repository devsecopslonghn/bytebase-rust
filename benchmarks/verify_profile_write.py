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
    for url in urls:
        sql(url,"""UPDATE setting SET value='{"directorySyncTokenHash":"fixture-private"}' WHERE name='WORKSPACE_PROFILE' AND workspace='ws-a';
            DELETE FROM setting WHERE name='EMAIL' AND workspace='ws-a'""")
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
        assert one==two,(label,one,two)
        records.append(dict(plan=plan,name=label,status=status,body=a['body'],audit=left))
    def edit(label,fields,status=200,**kw):
        mask=','.join('value.workspaceProfile.'+k for k in fields)
        check(label,'WORKSPACE_PROFILE',dict(workspaceProfile=fields),mask,status,**kw)
    edit('anonymous',dict(enableMetricCollection=True),401,subject='')
    edit('member',dict(enableMetricCollection=True),403,subject=USER)
    check('missing mask','WORKSPACE_PROFILE',dict(workspaceProfile={}),None,400)
    check('bad path','WORKSPACE_PROFILE',dict(workspaceProfile={}),'value.workspaceProfile.unknown',400)
    edit('preview',dict(sqlEditorThemeId='dark'),preview=True)
    edit('save',dict(sqlEditorThemeId='dark',queryTimeout='90s',enableMetricCollection=True))
    edit('editor',dict(databaseChangeMode='EDITOR',sqlResultSize='4096',enableDebug=True))
    edit('debug off',dict(enableDebug=False))
    check('clear','WORKSPACE_PROFILE',dict(workspaceProfile=dict(sqlEditorThemeId='')),'value.workspace_profile.sql_editor_theme_id',rest=True)
    edit('expirations',dict(maximumRequestExpiration='90s',maximumRoleExpiration='120s'))
    edit('remove limits',dict(maximumRequestExpiration='-1s',maximumRoleExpiration='0s'))
    edit('domain syntax',dict(domains=['localhost']),400)
    edit('public domain',dict(domains=['gmail.com']),400)
    edit('invalid theme',dict(sqlEditorCustomTheme=dict(id='x')),400)
    theme=dict(id='dark',name='Dark',monacoBase='vs-dark',tokens={'main':dict(red=0.2)})
    edit('theme',dict(sqlEditorCustomTheme=theme))
    edit('email missing',dict(allowEmailCodeSignin=True),400)
    edit('url scheme',dict(externalUrl='ftp://example.test'),400)
    edit('url query',dict(externalUrl='https://example.test?x'),400)
    edit('url',dict(externalUrl=' HTTPS://EXAMPLE.test:443/bb/ '))
    paid=plan=='ENTERPRISE'
    for k,v in dict(disallowSignup=True,requireMfa=True,enableAuditLogStdout=True,watermark=True,passwordRestriction=dict(minLength=12),accessTokenDuration='120s',refreshTokenDuration='7200s',inactiveSessionTimeout='3600s',announcement=dict(text='hello')).items():
        edit(k,{k:v},200 if paid else 403)
    edit('password signin',dict(disallowPasswordSignin=True),400 if paid else 403)
    edit('enforcement only',dict(enforceIdentityDomain=True),400 if paid else 403)
    if paid:
        edit('access minimum',dict(accessTokenDuration='59s'),400)
        edit('refresh minimum',dict(refreshTokenDuration='3599s'),400)
        edit('password minimum',dict(passwordRestriction=dict(minLength=7)),400)
        edit('domains',dict(domains=['team.example.test'],enforceIdentityDomain=True))
        edit('invalid clear',dict(domains=[]),400)
        edit('disable enforcement',dict(domains=[],enforceIdentityDomain=False))
    from concurrent.futures import ThreadPoolExecutor
    from verify_workspace_rotate import pg_tool,PROFILE,profile
    import time
    for url,port in zip(urls,ports):
        sql(url,'DELETE FROM audit_log')
        with subprocess.Popen([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as editor:
            editor.stdin.write("""BEGIN; UPDATE setting SET value=value || '{"externalUrl":"https://edited.example.com"}'
                WHERE """+PROFILE+"; SELECT 1;\n")
            editor.stdin.flush()
            assert editor.stdout.readline().strip()=='1'
            def save(key,value):
                req=dict(setting=dict(name='settings/WORKSPACE_PROFILE',value=dict(workspaceProfile={key:value})),
                    updateMask='value.workspaceProfile.'+key)
                return call(port,req,'','/bytebase.v1.SettingService/UpdateSetting',{'Authorization':'Bearer '+jwt(OWNER)})
            with ThreadPoolExecutor(2) as pool:
                tasks=[pool.submit(save,'sqlEditorThemeId','light'),pool.submit(save,'queryTimeout','300s')]
                try:
                    for _ in range(150):
                        if int(sql(url,"""SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()
                            AND wait_event_type='Lock' AND query ILIKE '%setting%FOR UPDATE%'"""))>=2:
                            break
                        time.sleep(.025)
                    else:
                        raise AssertionError('profile edits did not queue')
                finally:
                    editor.communicate('COMMIT;\n')
                assert all(task.result()['status']==200 for task in tasks)
        row=profile(url)
        assert row['sqlEditorThemeId']=='light' and row['queryTimeout']=='300s'
        assert row['externalUrl']=='https://edited.example.com' and row['directorySyncTokenHash']=='fixture-private'
        audits=snapshot(url)['audit']
        assert len(audits)==2 and 'fixture-private' not in json.dumps(audits)
        images=[r['serviceData']['value']['workspaceProfile'] for r in audits]
        assert all(v['externalUrl']==row['externalUrl'] for v in images)
        assert sum(v.get('sqlEditorThemeId')=='light' or v.get('queryTimeout')=='300s' for v in images)==1
    assert state(urls[0])==state(urls[1])
    records.append(dict(plan=plan,name='concurrent masked edits',status=200))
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
    with tempfile.TemporaryDirectory(prefix='bb-profile-write-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='profile-write') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/profile-write.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert state(urls[0])==state(urls[1])


        licensed=root/'licensed'
        licensed.mkdir()
        paid_go,paid_rust,key,plans=licensed_pair(source,licensed,plans=True)
        for plan in ('ENTERPRISE',):
            data=root/plan
            data.mkdir()
            with servers(data,paid_go,paid_rust,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},prefix='profile-write-'+plan) as (urls,p,q):
                records.extend(verify(urls,[p,q],plan,plans[plan]))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/profile-write-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
