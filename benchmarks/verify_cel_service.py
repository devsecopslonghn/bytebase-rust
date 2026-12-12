#!/usr/bin/env python3
"""Compare CEL parse trees and normalized expression strings."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_logout import auth_descriptor
from verify_project_create import snapshot
from verify_roles import rest_call
def verify(ports):
    records=[]
    def check(label,values,status=200,deparse=False,rest=False,auth=True):
        headers={'Authorization':'Bearer '+jwt('a@example.com')} if auth else {}
        method='BatchDeparse' if deparse else 'BatchParse'
        def request(port):
            req=dict(expressions=values)
            if rest:
                return rest_call(port,'POST','/v1/cel/'+method[0].lower()+method[1:],req,headers)
            return call(port,req,'','/bytebase.v1.CelService/'+method,headers)
        a,b=map(request,ports)
        assert a==b and a['status']==status,(label,str(a)[:800],str(b)[:800])
        records.append(dict(name=label,status=status,method=method,body=a['body']))
        return a['body'].get('expressions',[])
    for deparse in [True,False]:
        check('anonymous',[],401,deparse,auth=False)
        check('empty',[],deparse=deparse)
        check('REST empty',[],deparse=deparse,rest=True)
    for i,expr in enumerate([
        'resource.database == "instances/i/databases/d"',
        'request.time < timestamp("2030-01-01T00:00:00Z")',
        'a == 1 && b > 2 && c.contains("foo")',
        'a || b && c','(a || b) && c','a ? b : c','a[0]',
        '[1,2,3]','{"k":true}', 'has(a.b)', 'null','-5','foo(bar)','a + 5 * 7',
        'a in ["a", "b"]','foo.bar.startsWith("abc")',
        '1u','1.25','false','"日本語"', 'b"abc"', '!flag', 'x - (y - z)',
        'resource.labels["team"] == "example"','title.contains("é")',
        '!(a == 2 || b != 3)', '42 % 5', 'now()', '[]','{}',
        'a.b.c >= 10 && size(items) <= 20', 'Foo{bar:1}', '1.0', '-1.5','a[0].b',
        'a != null','-amount', 'a && (b && c)', 'a || b || c || d || e', 'a && b && c && d',
        'a && (b && c && d) && e', 'a || (b || c) || (d || e)',
    ]):
        trees=check('parse '+expr,[expr],rest=i%2==0)
        check('deparse '+expr,trees,deparse=True,rest=i%2==1)
    for macro in ['a.all(x,x>0)','[1,2].exists(x,x==1)','a.exists_one(x,x>0)',
                  'a.map(x,x+1)','a.filter(x,x>0)','a.map(x,x>0,x+1)']:
        check('expand '+macro,[macro])
    expressions=['a + b','1 == 1','x.contains("hello")', 'true']
    trees=check('batch',expressions)
    assert check('batch text',trees,deparse=True)==expressions
    for invalid in ['', 'a &&','a ==','(']:
        check('invalid '+invalid,['valid',invalid],400)
    check('empty tree',[{}],400,True)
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
    with tempfile.TemporaryDirectory(prefix='bb-cel-service-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        with servers(root,go,args.binary.resolve(),prefix='cel-service') as (urls,port,rust):
            records=verify([port,rust])
            desc = auth_descriptor(source, args.go, root)
            web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/cel-service.mjs',
                f'http://127.0.0.1:{port}', f'http://127.0.0.1:{rust}', desc], input=jwt('a@example.com'), text=True))
            for url in urls:
                sql(url,"DELETE FROM audit_log")
            assert snapshot(urls[0])==snapshot(urls[1])

    summary=dict(web_calls=len(web)*2,source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/cel-service-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
