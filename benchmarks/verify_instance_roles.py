#!/usr/bin/env python3
"""Compare instance role listing, scope and grant redaction."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_org_read import seed,policy_state,OWNER,USER


def verify(urls,ports):
    seed(urls)
    roles=[dict(name='reader',attribute='can_login',connectionLimit=4,validUntil='2030'),
           dict(name='simple'),dict(name='empty',attribute=''),
           dict(name='team user',attribute="GRANT SELECT ON *.* TO 'reader' IDENTIFIED BY PASSWORD 'SYNTHETIC_MARKER' WITH GRANT OPTION"),
           dict(name='plugin',attribute="GRANT SELECT ON *.* TO 'service' IDENTIFIED VIA plugin USING 'SYNTHETIC_MARKER'\nGRANT SHOW VIEW ON *.* TO 'service'")]
    for url in urls:
        sql(url,"""INSERT INTO instance(resource_id,workspace,project,deleted,metadata) VALUES
            ('shared','ws-a',NULL,false,'{}'),('local','ws-a','alpha',false,'{}'),
            ('empty','ws-a',NULL,false,'{}'),('gone','ws-a',NULL,true,'{}'),
            ('oldproject','ws-a','archived',false,'{}'),('foreign','old',NULL,false,'{}');
            INSERT INTO db(instance,name,project) VALUES ('shared','demo','alpha');
            UPDATE instance SET metadata='"""+json.dumps(dict(roles=roles)).replace("'","''")+"""' WHERE resource_id IN ('local','shared')""")
    records=[]
    def check(label,status=200,*,parent='instances/shared',subject=OWNER,rest=False,**opts):
        headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,'DELETE FROM audit_log')
            if rest:
                from urllib.parse import urlencode
                reply=rest_call(port,'GET','/v1/'+parent+'/roles?'+urlencode(opts),None,headers)
            else:
                reply=call(port,dict(parent=parent,**opts),'','/bytebase.v1.InstanceRoleService/ListInstanceRoles',headers)
            assert 'SYNTHETIC_MARKER' not in str(reply)
            assert not snapshot(url)['audit']
            answers.append(reply)
        a,b=answers
        assert a==b and a['status']==status,(label,a,b)
        records.append(dict(name=label,status=status,body=a['body']))
    local='projects/alpha/instances/local'
    check('anonymous',401,subject='')
    check('workspace')
    check('project',parent=local)
    check('rest',rest=True)
    check('project rest',parent=local,rest=True)
    check('ignored paging',pageSize=1,pageToken='unused',refresh=True)
    check('refresh rest',rest=True,pageSize=1,pageToken='ignored',refresh='true')
    check('invalid refresh',400,rest=True,refresh='yes')
    check('invalid page',400,rest=True,pageSize='abc')
    check('empty',parent='instances/empty')
    check('workspace member',subject=USER)
    check('project owner',parent=local,subject=USER)
    check('foreign',404,parent='instances/foreign')
    check('missing',404,parent='instances/missing')
    check('archived project',404,parent='projects/archived/instances/oldproject')
    check('deleted instance',parent='instances/gone')
    check('missing prefix',404,parent='instances/local')
    check('wrong prefix',404,parent='projects/alpha/instances/shared')
    check('wrong project',404,parent='projects/archived/instances/local')
    check('malformed',400,parent='bad')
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
    with tempfile.TemporaryDirectory(prefix='bb-instance-roles-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='instance-roles') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/instance-roles.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert policy_state(urls[0])==policy_state(urls[1])

    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/instance-roles-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
