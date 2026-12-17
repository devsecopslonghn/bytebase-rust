#!/usr/bin/env python3
"""MFA completion against original helpers/real Go Store and isolated PostgreSQL."""
import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import time
from verify_http import PIN
from verify_sessions import database_pair, sql, Probe
from verify_credentials import snapshot, normalized

MAIN = r'''package main
import("bufio";"context";"crypto/subtle";"database/sql";"encoding/json";"fmt";"log/slog";"os";"slices";"sync";"time";"connectrpc.com/connect";"github.com/pkg/errors";"github.com/pquerna/otp";"github.com/pquerna/otp/totp";"google.golang.org/protobuf/encoding/protojson";"github.com/bytebase/bytebase/backend/api/auth";"github.com/bytebase/bytebase/backend/common/log";"github.com/bytebase/bytebase/backend/store";storepb "github.com/bytebase/bytebase/backend/generated-go/store";v1pb "github.com/bytebase/bytebase/backend/generated-go/v1";_ "github.com/jackc/pgx/v5/stdlib")
type AuthService struct{store *store.Store;secret string}
var invalidCredentialsError=connect.NewError(connect.CodeUnauthenticated,errors.New("invalid email or password"))
const(errMsgInvalidMFACode="invalid MFA code";errMsgInvalidRecoveryCode="invalid recovery code")
type input struct{Op,Token,Email,Secret,Code string;Otp,Recovery *string;UnixSeconds int64 `json:"unix_seconds"`}
func resultUser(u *store.UserMessage)any {profile,_:=protojson.Marshal(u.Profile);mfa,_:=protojson.Marshal(u.MFAConfig);return map[string]any{"id":u.ID,"email":u.Email,"name":u.Name,"type":u.Type.String(),"deleted":u.MemberDeleted,"phone":u.Phone,"profile":json.RawMessage(profile),"mfa":json.RawMessage(mfa),"created_us":u.CreatedAt.UnixMicro()}}
func complete(v input)any{s,err:=store.New(context.Background(),os.Getenv("TEST_METADATA_URL"),false);if err!=nil{panic(err)};defer s.Close();a:=&AuthService{store:s,secret:"synthetic-mfa-secret"};user,method,err:=a.completeMFALogin(context.Background(),&v1pb.LoginRequest{Email:v.Email,MfaTempToken:&v.Token,OtpCode:v.Otp,RecoveryCode:v.Recovery});if err!=nil {var ce *connect.Error;message:=err.Error();if errors.As(err,&ce){message=ce.Message()};return map[string]any{"code":connect.CodeOf(err).String(),"error":message}};return map[string]any{"user":resultUser(user),"method":string(method)}}
func run(v input)any {switch v.Op {
case "otp":valid,_:=totp.ValidateCustom(v.Code,v.Secret,time.Unix(v.UnixSeconds,0),totp.ValidateOpts{Period:30,Skew:1,Digits:otp.DigitsSix,Algorithm:otp.AlgorithmSHA1});return map[string]any{"valid":valid}
case "complete":return complete(v)
case "race":db,err:=sql.Open("pgx",os.Getenv("TEST_METADATA_URL"));if err!=nil{panic(err)};defer db.Close();ctx:=context.Background();tx,err:=db.BeginTx(ctx,nil);if err!=nil{panic(err)};defer tx.Rollback();var id,pid int;if err:=tx.QueryRowContext(ctx,"SELECT id FROM principal WHERE email='a@example.com' FOR UPDATE").Scan(&id);err!=nil{panic(err)};tx.QueryRowContext(ctx,"SELECT pg_backend_pid()").Scan(&pid);results:=make([]any,2);var wg sync.WaitGroup;for i:=0;i<2;i++{wg.Add(1);go func(index int){defer wg.Done();results[index]=complete(v)}(i)};until:=time.Now().Add(5*time.Second);observed:=false;for time.Now().Before(until){tx.ExecContext(ctx,"SELECT pg_stat_clear_snapshot()");var blocked int;tx.QueryRowContext(ctx,"SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>$1 AND wait_event_type='Lock' AND query ~* 'update[[:space:]]+principal'",pid).Scan(&blocked);if blocked==2{observed=true;break};time.Sleep(10*time.Millisecond)};if !observed{panic("two recovery writes did not reach row lock")};if err:=tx.Commit();err!=nil{panic(err)};wg.Wait();return map[string]any{"lock_observed":true,"blocked_recovery_writes":2,"results":results}
};panic("unknown operation")}
func main(){scanner:=bufio.NewScanner(os.Stdin);scanner.Buffer(make([]byte,4096),1024*1024);for scanner.Scan(){var v input;if err:=json.Unmarshal(scanner.Bytes(),&v);err!=nil{panic(err)};value:=run(v);b,err:=json.Marshal(value);if err!=nil{panic(err)};fmt.Println(string(b))}}
'''


def reference(source, go, root):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/api/v1/auth_service.go','backend/api/v1/auth_service_lockout.go','backend/store','backend/api/auth','go.mod'],cwd=source,check=True)
    auth=(source/'backend/api/v1/auth_service.go').read_text()
    lockout=(source/'backend/api/v1/auth_service_lockout.go').read_text()
    parts=[auth[auth.index('type loginAuthMethod string'):auth.index('func loginAuthMethodFromRequest(')],
        auth[auth.index('func loginAuthMethodFromMFATempToken('):auth.index('func (m loginAuthMethod) requiresPasswordReset(')],
        auth[auth.index('func challengeMFACode('):auth.index('// authenticateLogin handles')],
        auth[auth.index('func (s *AuthService) completeMFALogin('):auth.index('// validateLoginPermissions checks')],
        lockout[lockout.index('const ('):lockout.index('// ldapLoginIdentity')]]
    (root/'main.go').write_text(MAIN+'\n'+'\n'.join(parts))
    (root/'go.mod').write_text(f'module mfa-reference\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
    subprocess.run([go,'build','-mod=mod','-p=4','-o',str(root/'reference'),'.'],cwd=root,check=True)
    return root/'reference'


def token(email='a@example.com', method='password', **overrides):
    now=int(time.time())
    claims=dict(sub=email, aud=['bb.user.mfa-temp'], exp=now+300, iat=now, login_method=method)
    claims.update(overrides)
    header=dict(alg='HS256',kid='v1')
    header.update(claims.pop('_header',{}))
    key=claims.pop('_key',b'synthetic-mfa-secret')
    encode=lambda v:base64.urlsafe_b64encode(json.dumps(v,separators=(',',':')).encode()).rstrip(b'=')
    signed=encode(header)+b'.'+encode(claims)
    return (signed+b'.'+base64.urlsafe_b64encode(hmac.digest(key,signed,'sha256')).rstrip(b'=')).decode()


def otp(secret, seconds):
    key=base64.b32decode(secret.upper()+'='*((-len(secret))%8))
    counter=seconds//30
    value=hmac.digest(key,struct.pack('>Q',counter & ((1<<64)-1)),'sha1')
    offset=value[-1]&15
    return f'{(int.from_bytes(value[offset:offset+4],"big") & 0x7fffffff)%1000000:06d}'


def principal_state(url):
    return json.loads(sql(url,"SELECT json_agg(json_build_object('id',id,'email',email,'deleted',deleted,'name',name,'phone',phone,'password_hash',password_hash,'profile',profile,'mfa',mfa_config) ORDER BY id) FROM principal"))


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--source',required=True,type=Path);parser.add_argument('--go',default='go');parser.add_argument('--binary',type=Path,default=Path('target/debug/examples/mfa_probe'));args=parser.parse_args();records=[]
    with tempfile.TemporaryDirectory(prefix='bytebase-mfa-') as folder:
        oracle=reference(args.source.resolve(),args.go,Path(folder))
        with database_pair(args.source.resolve()) as urls:
            probes=[]
            try:
                probes=[Probe(oracle,urls[0]),Probe(args.binary.resolve(),urls[1])]
                def mutate(statement):
                    for url in urls:sql(url,statement)
                def compare(name,request,expected=None,unchanged=False):
                    before=[dict(attempts=snapshot(u),principals=principal_state(u)) for u in urls]
                    values=[p.call(request) for p in probes]
                    after=[dict(attempts=snapshot(u),principals=principal_state(u)) for u in urls]
                    assert values[0]==values[1],(name,request,values)
                    if expected is not None:assert values[0]==expected,(name,values,expected)
                    assert after[0]['principals']==after[1]['principals'],(name,'principal state',after)
                    assert normalized(after[0]['attempts'])==normalized(after[1]['attempts']),(name,'attempts',after)
                    if unchanged:assert before==after,(name,'state changed')
                    records.append(dict(name=name,request=request,go=values[0],rust=values[1],go_state=after[0],rust_state=after[1]))
                    return values[0]
                def config(email='a@example.com', secret='JBSWY3DPEHPK3PXP', codes=None, pending=False):
                    data=dict(otpSecret=secret,recoveryCodes=['recover-a','recover-b'] if codes is None else codes)
                    if pending:data.update(tempOtpSecret='pending-secret',tempRecoveryCodes=['pending-code'],tempOtpSecretCreatedTime='2000-01-01T00:00:00Z')
                    encoded=json.dumps(data).replace("'","''")
                    mutate(f"UPDATE principal SET mfa_config='{encoded}' WHERE email='{email}'")
                def reset():mutate('TRUNCATE login_attempt')
                denied=lambda text:dict(code='unauthenticated',error=text)
                mutate("UPDATE principal SET created_at='2000-01-01Z',profile='{\"lastLoginWorkspace\":\"ws-a\"}',phone='+12025550123';INSERT INTO principal(name,email,password_hash,created_at,deleted) VALUES ('Deleted','deleted@example.com','test-unused','2000-01-01Z',true)")
                fixed=1700000000;secret='JBSWY3DPEHPK3PXP'
                for delta in [-91,-61,-60,-31,-30,-1,0,1,29,30,31,59,60,61,91]:
                    code=otp(secret,fixed+delta)
                    compare('otp-step-'+str(delta),dict(op='otp',secret=secret,code=code,unix_seconds=fixed),dict(valid=abs((fixed+delta)//30-fixed//30)<=1),unchanged=True)
                for seconds in [-1000000000,-31,-30,-1,0,1,29,30,59,4102444800]:
                    compare('otp-unix-boundary-'+str(seconds),dict(op='otp',secret=secret,code=otp(secret,seconds),unix_seconds=seconds),dict(valid=True),unchanged=True)
                for text in ['', 'a', '12345', '1234567','１２３４５６','a12345',otp(secret,fixed)+'x','\u00a0'+otp(secret,fixed)+'\u0085',otp(secret,fixed)+'\r\n']:
                    compare('otp-input',dict(op='otp',secret=secret,code=text,unix_seconds=fixed),unchanged=True)
                for raw in ['', 'MY', 'MZ', 'MZXW6','MZXW6===','MZXW6YQ=','jbswy3dpehpk3pxp','\u00a0'+secret+'\u0085','JBSWY3DP\r\nEHPK3PXP','JBSWY3DP\nEHPK3PXP','A','AAA','M=','MZXW6===MY======','ß','ıA','ſA','A!','MZXW6Y==']:
                    for code in [otp(secret,fixed),'000000']:
                        compare('otp-secret-parser',dict(op='otp',secret=raw,code=code,unix_seconds=fixed),unchanged=True)
                for raw in ['', 'MY','MZ','MZXW6','MZXW6===','MZXW6YQ=','jbswy3dpehpk3pxp']:
                    # Valid alternate secrets use a matching independently generated code, including nonzero tail bits.
                    key=base64.b32decode(raw.upper()+'='*((-len(raw))%8))
                    value=hmac.digest(key,struct.pack('>Q',fixed//30),'sha1');offset=value[-1]&15
                    code=f'{(int.from_bytes(value[offset:offset+4],"big")&0x7fffffff)%1000000:06d}'
                    compare('otp-secret-matching',dict(op='otp',secret=raw,code=code,unix_seconds=fixed),dict(valid=True),unchanged=True)
                for length in range(1,41):
                    key=hashlib.sha512(str(length).encode()).digest()[:length]
                    encoded=base64.b32encode(key).decode()
                    for raw in [encoded,encoded.rstrip('=').lower()]:
                        compare('otp-base32-length-'+str(length),dict(op='otp',secret=raw,code=otp(raw,fixed),unix_seconds=fixed),dict(valid=True),unchanged=True)
                config(pending=True);config('b@example.com');config('deleted@example.com')
                for bad in ['', 'invalid',token(_key=b'wrong'),token(exp=int(time.time())-1),token(nbf=int(time.time())+600),token(_header=dict(kid='other')),token(_header=dict(alg='HS512'))]:
                    compare('token-rejected-before-claim',dict(op='complete',token=bad,recovery='recover-a'),denied('failed to parse claim'),unchanged=True)
                compare('wrong-audience-before-claim',dict(op='complete',token=token(aud=['bb.user.access']),recovery='recover-a'),denied('invalid MFA temp token, audience mismatch'),unchanged=True)
                for fields in [dict(exp=None),dict(aud='bb.user.mfa-temp'),dict(aud=['other','bb.user.mfa-temp']),dict(iss='other'),dict(login_method=None),dict(iat=int(time.time())+600)]:
                    reset();config()
                    result=compare('accepted-source-token-claims',dict(op='complete',token=token(**fields),recovery='recover-a'))
                    assert 'user' in result,result
                reset();config(pending=True)
                for method in ['password','idp','email_code','','future']:
                    result=compare('codeless-before-claim-'+method,dict(op='complete',token=token(method=method)),denied('OTP or recovery code is required for MFA'),unchanged=True)
                for attempt in range(6):
                    compare('mfa-shared-token-lock-'+str(attempt),dict(op='complete',token=token(method='idp' if attempt%2 else 'password',iat=int(time.time())+attempt),otp='wrong'),denied('invalid MFA code') if attempt<5 else dict(code='resource_exhausted',error='too many failed MFA attempts, please try again later'),unchanged=attempt==5)
                compare('recovery-cannot-bypass-lock',dict(op='complete',token=token(),recovery='recover-a'),dict(code='resource_exhausted',error='too many failed MFA attempts, please try again later'),unchanged=True)
                mutate("UPDATE login_attempt SET last_attempt_at=now()-interval '601 seconds' WHERE identity='a@example.com'")
                result=compare('recovery-resets-expired-window',dict(op='complete',token=token(method='idp'),recovery='recover-a',email='b@example.com'))
                assert result['method']=='idp' and result['user']['email']=='a@example.com'
                assert 'tempOtpSecret' in result['user']['mfa']
                assert all(sql(u,"SELECT mfa_config ? 'tempOtpSecret' FROM principal WHERE email='a@example.com'")=='f' for u in urls)
                compare('sequential-recovery-replay',dict(op='complete',token=token(),recovery='recover-a'),denied('invalid recovery code'))
                for method in ['password','idp','email_code','','future']:
                    reset();config();now=int(time.time());code=otp(secret,now)
                    result=compare('otp-login-method-'+method,dict(op='complete',token=token(method=method),otp=code,email='absent@example.com'))
                    assert result['method']==(method if method in ['idp','email_code'] else 'password')
                    assert all(sql(u,"SELECT count(*) FROM login_attempt")=='0' for u in urls)
                reset();config();request=dict(op='complete',token=token(),otp=otp(secret,int(time.time())))
                for repeat in range(2):
                    result=compare('same-token-otp-reuse-'+str(repeat),request)
                    assert 'user' in result,result
                reset();config();compare('present-empty-otp-precedes-recovery',dict(op='complete',token=token(),otp='',recovery='recover-a'),denied('invalid MFA code'))
                compare('wrong-otp-precedes-valid-recovery',dict(op='complete',token=token(),otp='wrong',recovery='recover-a'),denied('invalid MFA code'))
                compare('empty-recovery-is-guess',dict(op='complete',token=token(),recovery=''),denied('invalid recovery code'))
                reset();config(codes=['','duplicate','duplicate']);result=compare('stored-empty-recovery',dict(op='complete',token=token(),recovery=''));assert 'user' in result
                for i in range(2):result=compare('duplicate-recovery-one-entry-'+str(i),dict(op='complete',token=token(),recovery='duplicate'));assert 'user' in result
                compare('duplicate-entries-now-exhausted',dict(op='complete',token=token(),recovery='duplicate'),denied('invalid recovery code'))
                reset();config();config('deleted@example.com')
                compare('token-subject-not-normalized',dict(op='complete',token=token('A@EXAMPLE.COM'),recovery='recover-a'),denied('invalid email or password'))
                compare('unknown-subject',dict(op='complete',token=token('absent@example.com'),recovery='recover-a'),denied('invalid email or password'))
                result=compare('deleted-user-credential-stage',dict(op='complete',token=token('deleted@example.com'),recovery='recover-a'));assert result['user']['deleted']
                reset();config();mutate("INSERT INTO login_attempt(identity,kind,attempts,last_attempt_at) VALUES ('a@example.com','PASSWORD',5,now()),('a@example.com','MFA',1,now()),('b@example.com','MFA',5,now())")
                assert all(sql(u,"SELECT count(*) FROM login_attempt WHERE identity='a@example.com'")=='2' for u in urls)
                result=compare('selective-mfa-clear',dict(op='complete',token=token(),recovery='recover-a'));assert 'user' in result
                assert all(sql(u,"SELECT count(*) FROM login_attempt WHERE (identity='a@example.com' AND kind='PASSWORD') OR (identity='b@example.com' AND kind='MFA')")=='2' for u in urls)
                reset();config(pending=True);result=compare('concurrent-recovery-source-replay',dict(op='race',token=token(),recovery='recover-a'))
                assert result['lock_observed'] and all('user' in r for r in result['results'])
                compare('recovery-absent-after-overlap',dict(op='complete',token=token(),recovery='recover-a'),denied('invalid recovery code'))
                reset();config();mutate("CREATE FUNCTION reject_mfa_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic MFA write failure';END $$;CREATE TRIGGER reject_mfa_write BEFORE UPDATE OF mfa_config ON principal FOR EACH ROW EXECUTE FUNCTION reject_mfa_write()")
                try:
                    result=compare('real-recovery-write-error',dict(op='complete',token=token(),recovery='recover-a'));assert result['code']=='internal'
                    assert all(sql(u,"SELECT mfa_config->'recoveryCodes' @> '\"recover-a\"'::jsonb FROM principal WHERE email='a@example.com'")=='t' for u in urls)
                finally:mutate('DROP TRIGGER reject_mfa_write ON principal;DROP FUNCTION reject_mfa_write()')
                reset();config();mutate("CREATE FUNCTION suppress_mfa_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL;END $$;CREATE TRIGGER suppress_mfa_write BEFORE UPDATE OF mfa_config ON principal FOR EACH ROW EXECUTE FUNCTION suppress_mfa_write()")
                try:
                    result=compare('recovery-write-no-row-rollback',dict(op='complete',token=token(),recovery='recover-a'),dict(code='internal',error='failed to update user: sql: no rows in result set'))
                    assert all(sql(u,"SELECT mfa_config->'recoveryCodes' @> '\"recover-a\"'::jsonb FROM principal WHERE email='a@example.com'")=='t' for u in urls)
                finally:mutate('DROP TRIGGER suppress_mfa_write ON principal;DROP FUNCTION suppress_mfa_write()')
                reset();config();mutate("CREATE SEQUENCE mfa_clear_calls;CREATE FUNCTION reject_first_mfa_clear() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF nextval('mfa_clear_calls')=1 THEN RAISE EXCEPTION 'synthetic first clear failure';END IF;RETURN OLD;END $$;CREATE TRIGGER reject_first_mfa_clear BEFORE DELETE ON login_attempt FOR EACH ROW EXECUTE FUNCTION reject_first_mfa_clear()")
                try:
                    result=compare('clear-retry-after-recovery',dict(op='complete',token=token(),recovery='recover-a'));assert 'user' in result
                    assert all(sql(u,"SELECT last_value FROM mfa_clear_calls")=='2' for u in urls)
                finally:mutate('DROP TRIGGER reject_first_mfa_clear ON login_attempt;DROP FUNCTION reject_first_mfa_clear();DROP SEQUENCE mfa_clear_calls')
                reset();config();mutate("CREATE FUNCTION reject_mfa_clear() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic clear failure';END $$;CREATE TRIGGER reject_mfa_clear BEFORE DELETE ON login_attempt FOR EACH ROW EXECUTE FUNCTION reject_mfa_clear()")
                try:
                    result=compare('clear-persistent-best-effort',dict(op='complete',token=token(),recovery='recover-a'));assert 'user' in result
                    assert all(sql(u,"SELECT attempts FROM login_attempt WHERE identity='a@example.com' AND kind='MFA'")=='1' for u in urls)
                finally:mutate('DROP TRIGGER reject_mfa_clear ON login_attempt;DROP FUNCTION reject_mfa_clear()')
                reset();mutate('ALTER TABLE login_attempt RENAME TO hidden_login_attempt')
                try:
                    # The snapshot needs the real table; invoke directly while it is absent.
                    for request in [dict(op='complete',token='invalid',recovery='recover-a'),dict(op='complete',token=token()),dict(op='complete',token=token(),recovery='recover-a')]:
                        values=[p.call(request) for p in probes];assert values[0]==values[1],values
                        assert values[0]['code']==('internal' if 'recovery' in request and request['token']!='invalid' else 'unauthenticated'),values
                        records.append(dict(name='guard-order-with-missing-table',request=request,go=values[0],rust=values[1]))
                finally:mutate('ALTER TABLE hidden_login_attempt RENAME TO login_attempt')
            finally:
                codes=[p.close() for p in probes];assert all(c==0 for c in codes),codes
    Path('benchmarks/results/mfa-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,cases=len(records),services_cleaned=True,status='passed',source_recovery_overlap='two successful spends under observed lock; sequential replay denied'),indent=2))

if __name__=='__main__':main()
