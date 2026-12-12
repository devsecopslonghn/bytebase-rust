#!/usr/bin/env python3
"""Source credential stage, bcrypt interoperability and lockout SQL on isolated metadata."""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import tempfile
from verify_sessions import database_pair,sql,Probe
from verify_http import PIN

MAIN=r'''package main
import("bufio";"context";"database/sql";"encoding/base64";"encoding/json";"fmt";"log/slog";"os";"strings";"sync";"time";"connectrpc.com/connect";"github.com/pkg/errors";"golang.org/x/crypto/bcrypt";"google.golang.org/protobuf/encoding/protojson";"github.com/bytebase/bytebase/backend/common";"github.com/bytebase/bytebase/backend/common/log";"github.com/bytebase/bytebase/backend/store";storepb "github.com/bytebase/bytebase/backend/generated-go/store";v1pb "github.com/bytebase/bytebase/backend/generated-go/v1";_ "github.com/jackc/pgx/v5/stdlib")
type DBTX interface {QueryRowContext(context.Context,string,...any)*sql.Row;ExecContext(context.Context,string,...any)(sql.Result,error)}
type Store struct{db DBTX}
func(s *Store)GetDB()DBTX{return s.db}
type AuthService struct{store *store.Store}
var invalidCredentialsError=connect.NewError(connect.CodeUnauthenticated,errors.New("invalid email or password"))
func fixtures(){out:=[]map[string]any{};passwords:=[][]byte{[]byte("fixture-password"),{},[]byte("abc\x00def"),[]byte("é漢字"),[]byte(strings.Repeat("x",71)),[]byte(strings.Repeat("x",72)),{0xff,0xfe,0,1}}
for i,p:=range passwords {hash,err:=bcrypt.GenerateFromPassword(p,4);if err!=nil{panic(err)};out=append(out,map[string]any{"name":fmt.Sprint(i),"password_b64":base64.StdEncoding.EncodeToString(p),"hash":string(hash)})};b,_:=json.Marshal(out);fmt.Println(string(b))}
func password(v map[string]json.RawMessage)[]byte{var encoded string;if len(v["password_b64"])>0{json.Unmarshal(v["password_b64"],&encoded);b,err:=base64.StdEncoding.DecodeString(encoded);if err!=nil{panic(err)};return b};var p string;json.Unmarshal(v["password"],&p);return []byte(p)}
func resultUser(u *store.UserMessage)any {profile,_:=protojson.Marshal(u.Profile);mfa,_:=protojson.Marshal(u.MFAConfig);return map[string]any{"id":u.ID,"email":u.Email,"name":u.Name,"type":u.Type.String(),"deleted":u.MemberDeleted,"phone":u.Phone,"profile":json.RawMessage(profile),"mfa":json.RawMessage(mfa),"created_us":u.CreatedAt.UnixMicro()}}
func run(v map[string]json.RawMessage,s *store.Store,db *sql.DB)(any,error){var op,email,hash,identity string;var number int32=1;var maximum int=5;var windowNS int64=600000000000;json.Unmarshal(v["op"],&op);json.Unmarshal(v["email"],&email);json.Unmarshal(v["identity"],&identity);json.Unmarshal(v["hash"],&hash);if len(v["kind"])>0{json.Unmarshal(v["kind"],&number)};if len(v["maximum"])>0{json.Unmarshal(v["maximum"],&maximum)};if len(v["window_ns"])>0{json.Unmarshal(v["window_ns"],&windowNS)};kind:=storepb.LoginAttemptKind(number);ctx:=context.Background()
switch op {
case "normalize":return map[string]any{"email":common.NormalizeEmail(email),"valid":common.IsValidEmail(common.NormalizeEmail(email))},nil
case "bcrypt":return map[string]any{"valid":bcrypt.CompareHashAndPassword([]byte(hash),password(v))==nil},nil
case "hash":hash,err:=bcrypt.GenerateFromPassword(password(v),10);if err!=nil{return map[string]any{"hash_error":true},nil};return map[string]any{"hash":string(hash)},nil
case "password":u,err:=(&AuthService{store:s}).getAndVerifyUser(ctx,&v1pb.LoginRequest{Email:email,Password:string(password(v))});if err!=nil{code:=connect.CodeOf(err).String();var ce *connect.Error;message:=err.Error();if errors.As(err,&ce){message=ce.Message()};return map[string]any{"code":code,"error":message},nil};return map[string]any{"user":resultUser(u)},nil
case "claim":granted,err:=s.ClaimAttempt(ctx,identity,kind,maximum,time.Duration(windowNS));return map[string]any{"granted":granted},err
case "clear":return map[string]any{"ok":true},s.ClearLoginAttempt(ctx,identity,kind)
case "purge":var retention int64;json.Unmarshal(v["retention_ns"],&retention);n,err:=s.DeleteStaleLoginAttempts(ctx,time.Duration(retention));return map[string]any{"deleted":n},err
case "race":var locked bool;json.Unmarshal(v["lock"],&locked);var tx *sql.Tx;pid:=0;if locked{var err error;tx,err=db.BeginTx(ctx,nil);if err!=nil{return nil,err};defer tx.Rollback();var key string;if err:=tx.QueryRowContext(ctx,"SELECT identity FROM login_attempt WHERE identity=$1 AND kind=$2 FOR UPDATE",identity,kind.String()).Scan(&key);err!=nil{return nil,err};tx.QueryRowContext(ctx,"SELECT pg_backend_pid()").Scan(&pid)};var n int;json.Unmarshal(v["count"],&n);var wg sync.WaitGroup;var mutex sync.Mutex;granted:=0;var failure error;for i:=0;i<n;i++{wg.Add(1);go func(){defer wg.Done();ok,err:=s.ClaimAttempt(ctx,identity,kind,maximum,time.Duration(windowNS));mutex.Lock();defer mutex.Unlock();if ok{granted++};if err!=nil{failure=err}}()};observed:=false;if tx!=nil{until:=time.Now().Add(5*time.Second);for time.Now().Before(until){tx.ExecContext(ctx,"SELECT pg_stat_clear_snapshot()");var blocked int;tx.QueryRowContext(ctx,"SELECT count(*) FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))",pid).Scan(&blocked);if blocked>0{observed=true;break};time.Sleep(10*time.Millisecond)};if !observed{return nil,fmt.Errorf("no claim reached locked row")};if err:=tx.Commit();err!=nil{return nil,err}};wg.Wait();return map[string]any{"granted":granted,"refused":n-granted,"lock_observed":observed},failure
case "boundary":tx,err:=db.BeginTx(ctx,nil);if err!=nil{return nil,err};defer tx.Rollback();tx.ExecContext(ctx,"DELETE FROM login_attempt WHERE identity='boundary@example.com' AND kind='PASSWORD'");tx.ExecContext(ctx,"INSERT INTO login_attempt(identity,kind,attempts,last_attempt_at) VALUES ('boundary@example.com','PASSWORD',1,now()-interval '600 seconds')");frozen:=&Store{db:tx};exact,err:=frozen.ClaimAttempt(ctx,"boundary@example.com",storepb.LoginAttemptKind_PASSWORD,1,600*time.Second);if err!=nil{return nil,err};tx.ExecContext(ctx,"UPDATE login_attempt SET last_attempt_at=last_attempt_at-interval '1 microsecond' WHERE identity='boundary@example.com' AND kind='PASSWORD'");expired,err:=frozen.ClaimAttempt(ctx,"boundary@example.com",storepb.LoginAttemptKind_PASSWORD,1,600*time.Second);return map[string]any{"exact":exact,"expired":expired},err
};return nil,fmt.Errorf("unknown operation %q",op)}
func main(){if len(os.Args)>1{fixtures();return};scanner:=bufio.NewScanner(os.Stdin);scanner.Buffer(make([]byte,4096),1024*1024);for scanner.Scan(){var v map[string]json.RawMessage;if err:=json.Unmarshal(scanner.Bytes(),&v);err!=nil{panic(err)};s,err:=store.New(context.Background(),os.Getenv("TEST_METADATA_URL"),false);if err!=nil{panic(err)};db,err:=sql.Open("pgx",os.Getenv("TEST_METADATA_URL"));if err!=nil{panic(err)};value,err:=run(v,s,db);s.Close();db.Close();if err!=nil{value=map[string]any{"error":err.Error()}};b,err:=json.Marshal(value);if err!=nil{panic(err)};fmt.Println(string(b))}}
'''

def reference(source,go,root):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/api/v1/auth_service.go','backend/api/v1/auth_service_lockout.go','backend/store','backend/common','go.mod'],cwd=source,check=True)
    store=(source/'backend/store/login_attempt.go').read_text().replace('package store','package main',1);(root/'attempts.go').write_text(store)
    auth=(source/'backend/api/v1/auth_service.go').read_text();password=auth[auth.index('func (s *AuthService) getAndVerifyUser('):auth.index('func challengeMFACode(')]
    lockout=(source/'backend/api/v1/auth_service_lockout.go').read_text();lockout=lockout[lockout.index('const ('):lockout.index('// challengeMFAAndClear')]
    (root/'main.go').write_text(MAIN+'\n'+password+'\n'+lockout)
    (root/'go.mod').write_text(f'module credential-reference\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
    subprocess.run([go,'build','-mod=mod','-p=4','-o',str(root/'reference'),'.'],cwd=root,check=True)
    return root/'reference'

def snapshot(url):
    return json.loads(sql(url,"SELECT coalesce(json_agg(json_build_object('identity',identity,'kind',kind,'attempts',attempts,'last_us',(extract(epoch FROM last_attempt_at)*1000000)::bigint) ORDER BY identity,kind),'[]'::json) FROM login_attempt"))
def normalized(rows):return [{k:v for k,v in r.items() if k!='last_us'} for r in rows]

def main():
    p=argparse.ArgumentParser();p.add_argument('--source',required=True,type=Path);p.add_argument('--go',default='go');p.add_argument('--binary',type=Path,default=Path('target/debug/examples/credential_probe'));a=p.parse_args();records=[]
    with tempfile.TemporaryDirectory(prefix='bytebase-credentials-') as folder:
        oracle=reference(a.source.resolve(),a.go,Path(folder));fixtures=json.loads(subprocess.check_output([str(oracle),'fixtures'],text=True))
        with database_pair(a.source.resolve()) as urls:
            probes=[]
            try:
                probes=[Probe(oracle,urls[0]),Probe(a.binary.resolve(),urls[1])]
                def mutate(statement):
                    for url in urls:sql(url,statement)
                def compare(name,request,expected=None,error=False,unchanged=False):
                    before=[snapshot(u) for u in urls];outputs=[p.call(request) for p in probes];after=[snapshot(u) for u in urls]
                    if error:assert all('error' in v for v in outputs),(name,request,outputs)
                    else:
                        assert outputs[0]==outputs[1],(name,request,outputs)
                        if expected is not None:assert outputs[0]==expected,(name,outputs,expected)
                    assert normalized(after[0])==normalized(after[1]),(name,after)
                    if unchanged:assert before==after,(name,'unexpected counter/timestamp mutation')
                    records.append(dict(name=name,request=request,go=outputs[0],rust=outputs[1],go_state=after[0],rust_state=after[1],comparison='error classification; raw diagnostics retained' if error else 'exact values; DB clock excluded only across DBs'))
                    return outputs
                for i,fixture in enumerate(fixtures):
                    for suffix,pw in [('match',fixture['password_b64']),('wrong',base64.b64encode(b'wrong-value').decode())]:
                        compare('bcrypt-'+fixture['name']+'-'+suffix,dict(op='bcrypt',password_b64=pw,hash=fixture['hash']))
                for index,fixture in enumerate(fixtures):
                    request=dict(op='hash',password_b64=fixture['password_b64']);generated=[pr.call(request) for pr in probes]
                    for issuer,value in zip(['go','rust'],generated):
                        assert value['hash'].startswith('$2a$10$') if issuer=='go' else value['hash'].startswith('$2b$10$'),(issuer,value)
                        results=[pr.call(dict(op='bcrypt',hash=value['hash'],password_b64=fixture['password_b64'])) for pr in probes]
                        assert results==[dict(valid=True),dict(valid=True)],(issuer,results)
                        records.append(dict(name='mint-bidirectional-'+issuer+'-'+str(index),request=request,issued_hash=value['hash'],go=results[0],rust=results[1]))
                for length in [73,100]:
                    compare('oversized-hash-refused-'+str(length),dict(op='hash',password='x'*length),dict(hash_error=True),unchanged=True)
                good=fixtures[0];hash=good['hash']
                for prefix in ['2a','2b','2x','2y','2z','1a','0a','2']:
                    parts=hash.split('$');parts[1]=prefix;compare('hash-prefix-'+prefix,dict(op='bcrypt',password='fixture-password',hash='$'.join(parts)))
                for h in ['',hash[:-1],hash+'trailing',hash[:6]+'!'+hash[7:],'!'+hash[1:],hash[:4]+'03'+hash[6:],hash[:4]+'32'+hash[6:]]:
                    compare('hash-mutation',dict(op='bcrypt',password='fixture-password',hash=h))
                alphabet='./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
                salt_tail=hash[28];different_tail=alphabet[alphabet.index(salt_tail)^1]
                for h in [hash[:28]+different_tail+hash[29:],hash+'é',hash[:4]+'+4'+hash[6:],hash.replace('$04$','$04!',1)]:
                    compare('bcrypt-parser-corner',dict(op='bcrypt',password='fixture-password',hash=h))
                long=next(f for f in fixtures if f['name']=='5')
                compare('long-verification',dict(op='bcrypt',hash=long['hash'],password='x'*100))
                for email in ['A@EXAMPLE.COM','\u00a0a@example.com\u0085','İ@example.com','K@example.com','a@localhost','a@-example.com','a@a..com','a@@example.com','a b@example.com','a@'+'x'*64+'.com','a\x00@example.com','']:
                    compare('normalize-'+email,dict(op='normalize',email=email))
                for kind in [1,2,3,4,99]:
                    key='attempt@example.com';request=dict(op='claim',identity=key,kind=kind,maximum=2)
                    compare('kind-first',request,dict(granted=True));compare('kind-second',request,dict(granted=True));compare('full-kind',request,dict(granted=False),unchanged=True)
                compare('other-identity',dict(op='claim',identity='other@example.com',kind=1,maximum=2),dict(granted=True))
                compare('clear-only-bucket',dict(op='clear',identity='attempt@example.com',kind=2),dict(ok=True));compare('clear-missing',dict(op='clear',identity='missing@example.com',kind=0),dict(ok=True),unchanged=True)
                for identity,kind in [('',1),('x'*2049,1),('é'*1025,1),('unkeyed',0)]:compare('invalid-key',dict(op='claim',identity=identity,kind=kind),error=True,unchanged=True)
                compare('max-identity',dict(op='claim',identity='é'*1024,kind=1),dict(granted=True))
                compare('strict-time-boundary',dict(op='boundary'),dict(exact=False,expired=True),unchanged=True)
                compare('contending-first-row',dict(op='race',identity='race@example.com',kind=1,maximum=5,count=20),dict(granted=5,refused=15,lock_observed=False))
                mutate("INSERT INTO login_attempt(identity,kind,attempts,last_attempt_at) VALUES ('locked-race@example.com','PASSWORD',0,now())")
                compare('contending-locked-row',dict(op='race',identity='locked-race@example.com',kind=1,maximum=5,count=20,lock=True),dict(granted=5,refused=15,lock_observed=True))
                for kind in [1,4]:
                    key='window-'+str(kind);compare('window-start',dict(op='claim',identity=key,kind=kind,maximum=3),dict(granted=True))
                    mutate(f"UPDATE login_attempt SET last_attempt_at=now()-interval '30 seconds' WHERE identity='{key}' AND kind='{['','PASSWORD','','','EMAIL_CODE_SEND'][kind]}'")
                    before=[snapshot(u) for u in urls];compare('window-next',dict(op='claim',identity=key,kind=kind,maximum=3),dict(granted=True));after=[snapshot(u) for u in urls]
                    for old,new in zip(before,after):
                        old=next(r for r in old if r['identity']==key);new=next(r for r in new if r['identity']==key)
                        assert (new['last_us']==old['last_us'])==(kind==4),(kind,old,new)
                    mutate(f"UPDATE login_attempt SET last_attempt_at=now()-interval '601 seconds' WHERE identity='{key}'")
                    compare('expired-window-restarts',dict(op='claim',identity=key,kind=kind,maximum=3),dict(granted=True))
                mutate("TRUNCATE login_attempt;INSERT INTO login_attempt(identity,kind,attempts,last_attempt_at) VALUES ('old','PASSWORD',4,now()-interval '61 seconds'),('new','PASSWORD',1,now())")
                compare('purge-stale-only',dict(op='purge',retention_ns=60_000_000_000),dict(deleted=1))
                mutate("TRUNCATE login_attempt;UPDATE principal SET created_at='2000-01-01Z',profile='{}',mfa_config='{}';INSERT INTO workspace(resource_id) VALUES ('ws-a');INSERT INTO principal(name,email,password_hash,created_at,deleted) VALUES ('Deleted','deleted@example.com','unused','2000-01-01Z',true);INSERT INTO service_account(name,email,workspace,service_key_hash) VALUES ('CI','ci@service.bytebase.com','ws-a','unused');INSERT INTO workload_identity(name,email,workspace) VALUES ('Job','job@workload.bytebase.com','ws-a')")
                mutate(f"UPDATE principal SET password_hash='{hash}' WHERE email IN ('a@example.com','deleted@example.com');UPDATE service_account SET service_key_hash='{hash}' WHERE email='ci@service.bytebase.com'")
                for email in ['a@example.com','absent@example.com']:
                    for i in range(6):compare('password-guess-'+email+str(i),dict(op='password',email=email,password='wrong'),dict(code='unauthenticated',error='invalid email or password') if i<5 else dict(code='resource_exhausted',error='too many failed login attempts, please try again later'))
                    compare('correct-while-locked',dict(op='password',email=email,password='fixture-password'),dict(code='resource_exhausted',error='too many failed login attempts, please try again later'),unchanged=True)
                compare('invalid-email-no-slot',dict(op='password',email='invalid syntax',password='fixture-password'),dict(code='unauthenticated',error='invalid email or password'),unchanged=True)
                mutate("UPDATE login_attempt SET last_attempt_at=now()-interval '601 seconds' WHERE identity='a@example.com'")
                for email in [' A@EXAMPLE.COM ','a@example.com','deleted@example.com','CI@SERVICE.BYTEBASE.COM']:
                    outputs=compare('password-success-'+email,dict(op='password',email=email,password='fixture-password'));assert 'user' in outputs[0],outputs
                assert all(sql(url,"SELECT count(*) FROM login_attempt WHERE identity IN ('a@example.com','deleted@example.com','ci@service.bytebase.com')")=='0' for url in urls)
                compare('workload-has-no-password',dict(op='password',email='job@workload.bytebase.com',password=''),dict(code='unauthenticated',error='invalid email or password'))
                # An independently scoped wrong-password bucket survives another account's successful clear.
                assert all(sql(url,"SELECT count(*) FROM login_attempt WHERE identity='absent@example.com' AND kind='PASSWORD' AND attempts=5")=='1' for url in urls)
                for identity,kind in [('credential-collision',1),('credential-collision',3)]:compare('seed-collision-buckets',dict(op='claim',identity=identity,kind=kind),dict(granted=True))
                assert all(sql(url,"SELECT count(*) FROM login_attempt WHERE identity='credential-collision'")=='2' for url in urls)
                compare('clear-colliding-kind',dict(op='clear',identity='credential-collision',kind=1),dict(ok=True))
                assert all(sql(url,"SELECT count(*) FROM login_attempt WHERE identity='credential-collision' AND kind='MFA' AND attempts=1")=='1' for url in urls)
                mutate("CREATE SEQUENCE attempt_clear_calls;CREATE FUNCTION reject_first_clear() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF nextval('attempt_clear_calls')=1 THEN RAISE EXCEPTION 'synthetic first clear failure';END IF;RETURN OLD;END $$;CREATE TRIGGER reject_first_clear BEFORE DELETE ON login_attempt FOR EACH ROW EXECUTE FUNCTION reject_first_clear()")
                try:
                    outputs=compare('clear-retry-succeeds',dict(op='password',email='a@example.com',password='fixture-password'));assert 'user' in outputs[0]
                    assert all(sql(url,"SELECT last_value FROM attempt_clear_calls")=='2' for url in urls)
                    assert all(sql(url,"SELECT count(*) FROM login_attempt WHERE identity='a@example.com' AND kind='PASSWORD'")=='0' for url in urls)
                finally:mutate('DROP TRIGGER reject_first_clear ON login_attempt;DROP FUNCTION reject_first_clear();DROP SEQUENCE attempt_clear_calls')
                # A real delete trigger prevents both clear attempts; source still returns verified credentials.
                mutate("CREATE FUNCTION reject_attempt_clear() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic clear failure';END $$;CREATE TRIGGER reject_attempt_clear BEFORE DELETE ON login_attempt FOR EACH ROW EXECUTE FUNCTION reject_attempt_clear()")
                try:outputs=compare('clear-retry-failure-best-effort',dict(op='password',email='a@example.com',password='fixture-password'));assert 'user' in outputs[0]
                finally:mutate('DROP TRIGGER reject_attempt_clear ON login_attempt;DROP FUNCTION reject_attempt_clear()')
                mutate('ALTER TABLE login_attempt RENAME TO hidden_login_attempt')
                try:
                    invalid=[p.call(dict(op='claim',identity='',kind=1)) for p in probes];assert invalid==[dict(error='an attempt requires a kind and an identity of at most 2048 bytes')]*2;records.append(dict(name='invalid-key-before-db-read',go=invalid[0],rust=invalid[1]))
                    credential_error=[p.call(dict(op='password',email='a@example.com',password='fixture-password')) for p in probes]
                    assert credential_error[0]==credential_error[1] and credential_error[0]['code']=='internal',credential_error
                    records.append(dict(name='credential-claim-db-error',go=credential_error[0],rust=credential_error[1]))
                    outputs=[p.call(dict(op='claim',identity='a@example.com',kind=1)) for p in probes];assert all('error' in o for o in outputs);records.append(dict(name='real-table-unavailable',go=outputs[0],rust=outputs[1]))
                finally:mutate('ALTER TABLE hidden_login_attempt RENAME TO login_attempt')
            finally:
                codes=[p.close() for p in probes];assert all(c==0 for c in codes),codes
    Path('benchmarks/results/credential-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,cases=len(records),services_cleaned=True,status='passed'),indent=2))
if __name__=='__main__':main()
