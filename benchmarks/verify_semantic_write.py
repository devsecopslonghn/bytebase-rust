#!/usr/bin/env python3
"""Compare semantic type updates, permissions, previews and redacted audits."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_org_read import OWNER,USER,seed


def verify(urls,ports,plan="FREE"):
    seed(urls)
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
        if label=='md5':
            mask=a['body']['value']['semanticType']['types'][0]['algorithm']['md5Mask']
            assert mask.pop('salt')=='fixture-private'
        records.append(dict(plan=plan,name=label,status=status,body=a['body'],audit=left))
    def save(label,items,status=200,**opts):
        check(label,'SEMANTIC_TYPES',dict(semanticType=dict(types=items)),None,status,allow=True,**opts)
    item=dict(id='custom',title='Private',description='Test',icon='lock')
    save('anonymous',[item],401,subject='')
    save('member',[item],403,subject=USER)
    save('missing id',[dict(title='Custom')],400)
    save('missing title',[dict(id='custom')],400)
    save('builtin',[dict(item,id='bb.email')],400)
    save('legacy builtin',[dict(item,id='bb.default-partial')],400)
    save('duplicate',[item,item],400)
    save('preview',[item],preview=True)
    save('empty algorithm',[dict(item,algorithm={})])
    def masked(label,kind,mask,status=400):
        save(label,[dict(item,algorithm={kind:mask})],status)
    masked('long bytes','fullMask',dict(substitution='é'*9))
    masked('limit','fullMask',dict(substitution='é'*8),200)
    masked('empty slices','rangeMask',{})
    for start,end,code in [(2,2,400),(-1,-2,400),(-1,1,400),(1,-1,200),(-4,-1,200)]:
        masked(f'range {start} {end}','rangeMask',dict(slices=[dict(start=start,end=end,substitution='?')]),code)
    io=dict(type='OUTER',substitution='*',prefixLen=1)
    for label,options in [('no type',{}),('negative',dict(io,suffixLen=-1)),('zero',dict(io,prefixLen=0)),('empty',dict(io,substitution='')),('long',dict(io,substitution='x'*17))]:
        masked(label,'innerOuterMask',options)
    masked('outer','innerOuterMask',io,200)
    masked('inner','innerOuterMask',dict(io,type='INNER'),200)
    masked('sha','sha256Mask',{},200)
    masked('md5','md5Mask',dict(salt='fixture-private'),200)
    save('clear',[],rest=True)
    legacy=dict(item,algorithm=dict(rangeMask={}))
    for url in urls:
        sql(url,"UPDATE setting SET value='"+json.dumps(dict(types=[legacy]))+"' WHERE workspace='ws-a' AND name='SEMANTIC_TYPES'")
    save('legacy unchanged',[dict(legacy,title='Updated')])
    save('legacy edited',[dict(legacy,algorithm=dict(rangeMask=dict(slices=[dict(start=3,end=1)])))],400)
    save('remove legacy',[])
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
    with tempfile.TemporaryDirectory(prefix='bb-semantic-write-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='semantic-write') as (urls,port,rust):
            records=verify(urls,[port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/semantic-write.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt(OWNER), text=True))
            assert state(urls[0])==state(urls[1])


    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/semantic-write-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
