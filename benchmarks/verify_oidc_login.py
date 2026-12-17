#!/usr/bin/env python3
"""Run real Login handlers against an ephemeral OIDC issuer on loopback."""
import base64
import json
from pathlib import Path
import subprocess
import tempfile
import time

from verify_login import call, observe, sql
from verify_oauth_login import CLIENT, SECRET, CODE, TOKEN, Provider, run


def b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')


ALGORITHMS=['RS256','RS384','RS512','PS256','PS384','PS512','ES256','ES384','ES512']


class Issuer(Provider):
    def sign(self,header,claims,corrupt=False):
        data='.'.join(b64(json.dumps(obj).encode()) for obj in [header,claims])
        sig=subprocess.check_output(['node','-e',"""
            const fs=require('fs'),crypto=require('crypto'),alg=process.argv[2];
            const opts={key:fs.readFileSync(process.argv[1]),dsaEncoding:'ieee-p1363'};
            if (alg.startsWith('PS')) {
                opts.padding=crypto.constants.RSA_PKCS1_PSS_PADDING;
                opts.saltLength=crypto.constants.RSA_PSS_SALTLEN_DIGEST;
            }
            process.stdout.write(crypto.sign('sha'+alg.slice(2),fs.readFileSync(0),opts));
        """,self.server.key,self.server.algorithm],input=data.encode())
        if corrupt:sig=bytes([sig[0]^1])+sig[1:]
        return data+'.'+b64(sig)

    def token_response(self):
        result=super().token_response()
        mode=self.server.mode
        if mode=='missing-id':
            return result
        header=dict(alg=self.server.algorithm,kid='test')
        claims=dict(iss=self.server.base,aud=CLIENT,sub='fixture',exp=int(time.time())+300,
                    nonce='issuer-supplied',account=dict(email='a@example.com'))
        if mode=='wrong-issuer':claims['iss']='wrong'
        if mode=='wrong-audience':claims['aud']=['wrong']
        if mode=='multi':claims['aud']=['other',CLIENT]
        if mode=='expired':claims['exp']=1
        if mode=='future':claims['nbf']=int(time.time())+600
        if mode=='leeway':claims['nbf']=int(time.time())+30
        if mode=='wrong-key':header['kid']='unknown'
        if mode=='wrong-alg':header['alg']='HS256'
        if mode=='groups':claims['org']={'teams':['Core','["ops@example.com","Owner"]',2]}
        if mode=='empty':claims['org']={'teams':[]}
        if mode=='partial':claims['org']={'teams':['Core','Ops']}
        if mode=='fault':claims['org']={'teams':['Core']}
        result['id_token']=self.sign(header,claims,mode=='invalid-signature')
        return result

    def do_GET(self):
        mode=self.server.mode
        base=self.server.base
        if self.path=='/.well-known/openid-configuration':
            self.server.events.append('discovery')
            config=dict(issuer='invalid' if mode=='discovery-issuer' else base,
                        token_endpoint=base+'/token',jwks_uri=base+'/keys')
            if mode!='no-userinfo':config['userinfo_endpoint']=base+'/me'
            if mode!='default-alg':config['id_token_signing_alg_values_supported']=[self.server.algorithm]
            self.respond(config)
        elif self.path=='/keys':
            self.server.events.append('jwks')
            self.respond({'keys':[self.server.public]})
        elif mode in ['signed','bad-signed']:
            assert self.path=='/me' and self.headers['Authorization']=='Bearer '+TOKEN
            self.server.events.append('userinfo')
            body=self.sign(dict(alg='RS256',kid='test'),self.server.claims,mode=='bad-signed').encode()
            self.send_response(200)
            self.send_header('Content-Type','application/jwt')
            self.send_header('Content-Length',str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            super().do_GET()


def verify(urls,go_port,rust_port,server,saas):
    def mutate(statement):
        for url in urls:sql(url,statement)
    server.base=f'http://127.0.0.1:{server.server_port}'
    server.redirect='https://workspace.example/oidc/callback'
    records=[]
    mutate("""UPDATE setting SET value='{"externalUrl":"https://workspace.example"}' WHERE name='WORKSPACE_PROFILE';
        INSERT INTO user_group(id,email,name,workspace,payload) VALUES
        ('core',NULL,'Core','ws-a','{}'),
        ('ops','ops@example.com','Ops','ws-a','{}'),
        ('owner','owner@example.com','Owner','ws-a','{"members":[{"role":"OWNER","member":"users/a@example.com"}]}'),
        ('scim',NULL,'SCIM','ws-a','{"source":"Entra ID","members":[{"role":"OWNER","member":"users/a@example.com"}]}')""")
    for mode in ALGORITHMS+['signed','bad-signed','discovery-issuer','denied','missing-id','wrong-alg','invalid-signature','wrong-key',
                 'wrong-issuer','wrong-audience','expired','future','default-alg','basic','multi','leeway',
                 'no-userinfo','offline','override','groups','absent','empty','fault','partial']:
        server.algorithm=mode if mode in ALGORITHMS else 'RS256'
        key,public=server.pairs.get(server.algorithm,server.pairs['RSA'])
        server.key=key
        server.public=dict(public,kid='test',alg=server.algorithm,use='sig')
        server.mode=mode
        server.basic=mode=='basic'
        server.claims={'sub':'fixture'}
        if mode in ['override','signed','bad-signed']:server.claims['account']={'email':'b@example.com'}
        config=dict(issuer=server.base,clientId=CLIENT,clientSecret=SECRET,
                    authStyle='IN_HEADER' if server.basic else 'IN_PARAMS',
                    fieldMapping=dict(identifier='account.email',groups='org.teams'))
        mutate(f"""DELETE FROM audit_log; DELETE FROM web_refresh_token; DELETE FROM idp;
          UPDATE principal SET profile='{{}}';
          INSERT INTO idp(resource_id,workspace,name,domain,type,config)
          VALUES ('sample','ws-a','Fixture','login.example.com','OIDC','{json.dumps(config)}')""")
        if mode=='fault':
            mutate("""CREATE FUNCTION reject_group() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic group failure'; END $$;
                      CREATE TRIGGER reject_group BEFORE UPDATE ON user_group FOR EACH ROW WHEN (NEW.id = 'core') EXECUTE FUNCTION reject_group()""")
        request=dict(idpName='idps/sample',idpContext=dict(oidcContext=dict(code=CODE)),web=True)
        values=[]
        record=dict(name=mode)
        for side,port,url in zip(['go','rust'],[go_port,rust_port],urls):
            server.events=[]
            start=time.time()
            response=call(port,request,'https://dashboard.example')
            end=time.time()
            expected=['discovery','token','jwks','userinfo']
            if mode=='discovery-issuer':expected=expected[:1]
            elif mode in ['denied','missing-id','wrong-alg']:expected=expected[:2]
            elif mode in ['invalid-signature','wrong-key','wrong-issuer','wrong-audience','expired','future','no-userinfo']:expected=expected[:3]
            if mode=='bad-signed':expected.append('jwks')
            ok=len(expected)>=4 and mode not in ('fault','partial') or mode=='no-userinfo'
            assert response['status']==(200 if ok else 500),(side,mode,response['body'])
            assert server.events==expected,(side,mode,server.events)
            raw,value=observe(url,response,request,'https://dashboard.example',start,end)
            assert not any(secret in json.dumps(raw['state']['audit']) for secret in (SECRET,CODE,TOKEN))
            if ok:
                assert value['claims']['sub']==('b@example.com' if mode in ['override','signed'] else 'a@example.com')
            else:assert not raw['sessions']
            groups=json.loads(sql(url,"SELECT jsonb_object_agg(id,payload) FROM user_group WHERE workspace='ws-a'"))
            assert groups['scim']['members'][0]['role']=='OWNER'
            if mode in ('groups','absent'):
                assert groups['owner']['members'][0]['role']=='OWNER'
                for group in ['ops','core']:assert groups[group]['members']==[dict(member='users/a@example.com',role='MEMBER')]
            if mode in ('empty','fault'):assert all(not groups[g] for g in ['ops','core','owner'])
            if mode=='partial':
                assert groups['ops']['members']==[dict(member='users/a@example.com',role='MEMBER')]
                assert not groups['core']
            record[side]=dict(events=server.events,observed=raw,groups=groups)
            if mode in ('expired','future'):
                message=value['response']['body']['message']
                assert ('expired' if mode=='expired' else ('before the nbf' if side=='go' else 'not yet valid')) in message
                audit=value['state']['audit'][0]['payload']['status']
                assert audit['message']==message
                audit['message']=mode
                value['response']['body']['message']=mode
            values.append((value,groups))
        assert values[0]==values[1],(mode,{k:[values[0][0][k],values[1][0].get(k)] for k in values[0][0] if values[0][0][k]!=values[1][0].get(k)})
        records.append(record)
    return records


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        pairs={}
        for kind in ['RSA','ES256','ES384','ES512']:
            key=Path(tmp)/(kind+'.pem')
            public=json.loads(subprocess.check_output(['node','-e',"""
                const crypto=require('crypto'),kind=process.argv[2];
                const {privateKey,publicKey}=kind==='RSA'
                    ?crypto.generateKeyPairSync('rsa',{modulusLength:2048})
                    :crypto.generateKeyPairSync('ec',{namedCurve:kind==='ES256'?'P-256':kind==='ES384'?'P-384':'P-521'});
                require('fs').writeFileSync(process.argv[1],privateKey.export({format:'pem',type:'pkcs8'}),{mode:0o600});
                console.log(JSON.stringify(publicKey.export({format:'jwk'})));
            """,key,kind]))
            pairs[kind]=(key,public)
        def cases(urls,go_port,rust_port,server,saas):
            server.pairs=pairs
            return verify(urls,go_port,rust_port,server,saas)
        run(Issuer,cases,'oidc',[False])
