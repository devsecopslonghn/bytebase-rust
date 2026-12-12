#!/usr/bin/env python3
"""Compare SQL review rule validation, storage, audit and TAG cleanup."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_review_read import seed, OWNER, USER


def verify(urls,ports):
    seed(urls)
    records=[]
    def mutate(stmt):
        for url in urls:
            sql(url,stmt)
    def state(url):
        return json.loads(sql(url,"""SELECT json_build_array(
          (SELECT json_agg(r ORDER BY id) FROM review_config r),
          (SELECT json_agg(json_build_array(workspace,resource,enforce,payload) ORDER BY workspace,resource) FROM policy WHERE type='TAG'))"""))
    def rule(kind='STATEMENT_SELECT_NO_SELECT_ALL',level='ERROR',engine='MYSQL',**payload):
        return dict(type=kind,level=level,engine=engine,**payload)
    def check(label,status=200,*,key='new-review',subject=OWNER,method='Create',rest=False,mask=None,allow=False,rules=None,title='Created',enabled=False):
        name='reviewConfigs/'+key
        config=dict(name=name,title=title,enabled=enabled,rules=[rule()] if rules is None else rules)
        req=dict(name=name) if method=='Delete' else dict(reviewConfig=config)
        if method=='Update':
            if mask is not None:
                req['updateMask']=mask
            if allow:
                req['allowMissing']=True
        mutate('DELETE FROM audit_log')
        answers=[]
        for url,port in zip(urls,ports):
            before=state(url)
            headers={'Authorization':'Bearer '+jwt(subject)} if subject else {}
            if rest:
                verb=dict(Create='POST',Update='PATCH',Delete='DELETE')[method]
                path='/v1/'+('reviewConfigs' if method=='Create' else name)
                if mask is not None:
                    path+='?updateMask='+mask
                body=config.copy()
                if method=='Update' and mask is None and label!='inferred name':
                    body.pop('name')
                reply=rest_call(port,verb,path,None if verb=='DELETE' else body,headers)
            else:
                reply=call(port,req,'','/bytebase.v1.ReviewConfigService/'+method+'ReviewConfig',headers)
            after=state(url)
            if status!=200 and reply['status']==status:
                assert before==after,label
            answers.append((reply,snapshot(url)['audit'],after))
        (a,left,one),(b,right,two)=answers
        assert a==b and a['status']==status,(label,a,b)
        assert left==right,(label,left,right)
        assert one==two,(label,one,two)
        records.append(dict(name=label,status=status,body=a['body'],audit=left))
        return a['body']
    check('anonymous',401,subject='')
    check('denied',403,subject=USER)
    check('empty',400,rules=[])
    check('title length',400,title='é'*201)
    check('invalid id',400,key='Bad Key')
    check('duplicate',409,key='sample')
    check('foreign duplicate',409,key='foreign')
    for label,bad in [
        ('level',rule(level='LEVEL_UNSPECIFIED')),('type',rule('TYPE_UNSPECIFIED')),
        ('engine',rule(engine='ENGINE_UNSPECIFIED')),('unknown',rule(999)),
        ('unexpected payload',rule(numberPayload=dict(number=1))),
        ('no naming',rule('NAMING_TABLE')),('empty naming',rule('NAMING_COLUMN',namingPayload={})),
        ('bad regexp',rule('NAMING_TABLE',namingPayload=dict(format='['))),
        ('negative',rule('NAMING_COLUMN',namingPayload=dict(format='column',maxLength=-1))),
        ('bad token',rule('NAMING_INDEX_FK',namingPayload=dict(format='fk_{{table}}'))),
        ('no number',rule('STATEMENT_INSERT_ROW_LIMIT')),
        ('nonpositive',rule('TABLE_LIMIT_SIZE',numberPayload=dict(number=0))),
        ('no strings',rule('COLUMN_REQUIRED')),('empty array',rule('COLUMN_REQUIRED',stringArrayPayload=dict(list=[]))),
        ('no comment',rule('COLUMN_COMMENT')),('invalid comment',rule('TABLE_COMMENT',commentConventionPayload=dict(maxLength=-1))),
        ('no case',rule('NAMING_IDENTIFIER_CASE'))]:
        check(label,400,rules=[bad])
    valid=[rule(),rule('NAMING_TABLE',namingPayload=dict(format='^[a-z]+$')),
           rule('NAMING_INDEX_UK',namingPayload=dict(format='uk_{{table}}_{{column_list}}')),
           rule('NAMING_INDEX_FK',namingPayload=dict(format='fk_{{referencing_column}}')),
           rule('TABLE_COMMENT',commentConventionPayload=dict(maxLength=30,required=True)),
           rule('COLUMN_REQUIRED',stringArrayPayload=dict(list=['id'])),
           rule('NAMING_IDENTIFIER_CASE',namingCasePayload=dict(upper=True)),
           rule('TABLE_LIMIT_SIZE',level='WARNING',numberPayload=dict(number=12))]
    assert check('default enabled',rules=valid)['enabled']
    check('REST create',key='rest',rest=True)
    def update(label,status=200,**kw):
        return check(label,status,method='Update',**kw)
    update('update denied',403,mask='title',subject=USER)
    update('unknown path',400,mask='name')
    update('empty patch',500,mask='')
    update('no such config',404,key='unknown',mask='title')
    update('allow missing',key='upsert',allow=True,mask='title')
    update('patch rules',mask='rules')
    update('invalid rules',400,mask='rules',rules=[])
    update('unmasked rules',mask='title',title='changed',rules=[])
    update('REST patch',rest=True,mask='title,enabled',title='disabled')
    update('inferred name',400,rest=True,title='again',enabled=True)
    update('REST inferred',rest=True,title='again',enabled=True)
    mutate("""INSERT INTO role(workspace,resource_id,name,description,permissions) VALUES
        ('ws-a','updater','Updater','','{"permissions":["bb.reviewConfigs.update"]}');
        UPDATE policy SET payload=jsonb_set(payload,'{bindings,1}','{"role":"roles/updater","members":["users/b@example.com"]}') WHERE type='IAM' AND workspace='ws-a'""")
    update('allow missing needs create',403,key='new-config',allow=True,subject=USER,mask='title')
    check('delete denied',403,key='sample',method='Delete',subject=USER)
    check('delete tagged',key='sample',method='Delete',rest=True)
    check('repeat delete',key='sample',method='Delete')
    check('foreign delete',key='foreign',method='Delete')
    for url in urls:
        configs,tags=state(url)
        assert any(r['id']=='foreign' for r in configs)
        for ws,resource,enforce,payload in tags:
            assert payload['tags']['keep']=='value'
            assert ('bb.tag.review_config' in payload['tags'])==(ws!='ws-a' or not enforce)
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
    with tempfile.TemporaryDirectory(prefix='bb-review-write-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='review-write') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/review-write.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            for url in urls:
                sql(url,"DELETE FROM audit_log")
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=len(web)*3,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/review-write-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
