#!/usr/bin/env python3
"""ExchangeToken admission and audit against HA servers on isolated metadata."""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import tempfile
import time

from verify_login import PIN, call, jwt, observe, servers, sql

METHOD='/bytebase.v1.AuthService/ExchangeToken'
REST='/v1/auth:exchangeToken'
EMAIL='job@workload.bytebase.com'
ORIGIN='https://example.com'


def compact(alg):
    header=json.dumps(dict(alg=alg,kid='fixture')).encode()
    return base64.urlsafe_b64encode(header).decode().rstrip('=')+'.e30.AA'


def verify(urls,go_port,rust_port,saas):
    records=[]
    def mutate(statement):
        for url in urls:sql(url,statement)
    mutate("""INSERT INTO workload_identity(name,email,workspace,config) VALUES
      ('Job','job@workload.bytebase.com','ws-a','{"issuerUrl":"http://issuer.example.invalid"}')""")
    def compare(name,status,email=EMAIL,token='synthetic-malformed-token',rest=False,authorization='',audit=False):
        mutate("DELETE FROM audit_log")
        req=dict(email=email,token=token)
        headers={'Authorization':authorization} if authorization else {}
        values=[]
        for side,port,url in zip(['go','rust'],[go_port,rust_port],urls):
            start=time.time()
            result=call(port,req,ORIGIN,REST if rest else METHOD,headers)
            end=time.time()
            assert result['status']==status,(side,name,result['body'])
            assert not result['cookies']
            _,value=observe(url,result,req,ORIGIN,start,end,audit_path=METHOD)
            rows=value['state']['audit'] or []
            assert len(rows)==int(audit),(side,name,rows)
            if token:assert token not in json.dumps(rows)
            for row in rows:
                if rest:
                    agent=row['payload']['requestMetadata'].pop('callerSuppliedUserAgent')
                    assert agent==('grpc-go/1.85.1' if side=='go' else 'migration-fixture')
            values.append(dict(result=result,audit=rows))
        assert values[0]==values[1],(name,values)
        records.append(dict(name=name,saas=saas,rest=rest,matched=values[0]))
    for rest in [False,True]:
        compare('missing-token',400,token='',rest=rest)
        compare('missing-email',400,email='',rest=rest)
        compare('invalid',400,email='bad',rest=rest)
        compare('end-user',400,email='a@example.com',rest=rest)
        compare('unknown',404,email='missing@workload.bytebase.com',rest=rest)
        compare('oversize-email',400,email='x'*255,rest=rest)
        compare('oversize-token',400,token='x'*65537,rest=rest)
        compare('blocked-issuer',401,token=compact('RS256'),rest=rest,audit=True)
        compare('malformed',401,rest=rest,audit=True)
        compare('unsupported',401,token=compact('HS256'),rest=rest,audit=True)
        mutate("UPDATE workload_identity SET deleted=true")
        compare('uppercase',400,email='Job@workload.bytebase.com',rest=rest)
        compare('disabled',401,email=EMAIL,rest=rest,audit=True)
        mutate("UPDATE workload_identity SET deleted=false")
    compare('caller',404,email='missing@workload.bytebase.com',authorization='Bearer '+jwt(),audit=True)
    compare('invalid-header',401,authorization='bad')
    mutate("""UPDATE workload_identity SET config='{"issuerUrl":"https://issuer.example.invalid","jwksUrl":"https://localhost/keys"}'""")
    compare('blocked-direct',401,token=compact('ES256'),audit=True)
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
    records=[]
    with tempfile.TemporaryDirectory(prefix='bb-exchange-') as tmp:
        root=Path(tmp)
        go=args.go_binary or root/'go'
        if not args.go_binary:
            subprocess.run([args.go,'build','-p=4','-ldflags=-w -s','-o',go,'./backend/bin/server/main.go'],cwd=source,check=True)
        for saas in [False,True]:
            prefix='exchange-'+('saas' if saas else 'self')
            data=root/prefix
            data.mkdir()
            with servers(data,go,args.binary.resolve(),prefix=prefix,saas=saas) as params:
                records.extend(verify(*params,saas))
    Path('benchmarks/results/exchange-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    summary=json.dumps(dict(source=PIN,cases=len(records),oracle='full Go app --ha',services_cleaned=True,status='passed'),indent=2)
    Path('benchmarks/results/exchange-summary.json').write_text(summary+'\n')
    print(summary)


if __name__=='__main__':
    main()
