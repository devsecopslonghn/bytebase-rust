#!/usr/bin/env python3
"""Compare original Go store methods to Rust on separately seeded full metadata schemas."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile
import time
from verify_http import PIN


def pg_tool(name):
    path=shutil.which(name)
    if path: return path
    return str(Path(subprocess.check_output(['pg_config','--bindir'],text=True).strip())/name)


def sql(url,statement):
    return subprocess.check_output([pg_tool('psql'),'-X','-qAt','-v','ON_ERROR_STOP=1',url,'-c',statement],text=True).strip()


@contextmanager
def database_pair(source):
    with tempfile.TemporaryDirectory(prefix='bytebase-sessions-') as folder:
        root=Path(folder); pg=root/'pg'
        subprocess.run([pg_tool('initdb'),'-D',str(pg),'-A','trust','--no-locale','-E','UTF8'],check=True,stdout=subprocess.DEVNULL)
        # Unix socket only; use the private directory so no fixed/shared TCP port is needed.
        subprocess.run([pg_tool('pg_ctl'),'-D',str(pg),'-l',str(root/'postgres.log'),'-o',f"-h '' -k {root}",'-w','start'],check=True,stdout=subprocess.DEVNULL)
        urls=[]
        try:
            for name in ['go_sessions','rust_sessions']:
                url=f'postgresql:///{name}?host={root}&sslmode=disable'
                subprocess.run([pg_tool('createdb'),'-h',str(root),name],check=True)
                subprocess.run([pg_tool('psql'),'-X','-q','-v','ON_ERROR_STOP=1',url,'-f',str(source/'backend/migrator/migration/LATEST.sql')],check=True,stdout=subprocess.DEVNULL)
                sql(url,"INSERT INTO principal (name,email,password_hash) VALUES ('Synthetic A','a@example.com','test-unused'),('Synthetic B','b@example.com','test-unused')")
                urls.append(url)
            yield urls
        finally:
            subprocess.run([pg_tool('pg_ctl'),'-D',str(pg),'-m','immediate','-w','stop'],check=True,stdout=subprocess.DEVNULL)


def go_reference(source,go,temp):
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/store/web_refresh_token.go','backend/migrator/migration/LATEST.sql'],cwd=source,check=True)
    original=(source/'backend/store/web_refresh_token.go').read_text().replace('package store','package main',1)
    (temp/'store.go').write_text(original)
    mod=(source/'go.mod').read_text()
    dependencies=['github.com/pkg/errors','github.com/jackc/pgx/v5']
    versions=[d+' '+re.search(re.escape(d)+r' (\S+)',mod)[1] for d in dependencies]
    (temp/'go.mod').write_text('module session-reference\ngo 1.27.5\nrequire (\ngithub.com/bytebase/bytebase v0.0.0\n'+'\n'.join(versions)+'\n)\nreplace github.com/bytebase/bytebase => '+str(source)+'\n')
    (temp/'main.go').write_text(r'''package main
import ("bufio";"context";"database/sql";"encoding/json";"errors";"fmt";"os";"time";"sync";"github.com/jackc/pgx/v5/pgconn";_ "github.com/jackc/pgx/v5/stdlib")
type DBTX interface { ExecContext(context.Context,string,...any)(sql.Result,error); QueryRowContext(context.Context,string,...any)*sql.Row }
type Store struct { db *sql.DB; tx *sql.Tx }
func (s *Store) GetDB() DBTX { if s.tx!=nil {return s.tx};return s.db }
func record(r *WebRefreshTokenMessage) any {
if r==nil {return nil};return map[string]any{"hash":r.TokenHash,"email":r.UserEmail,"expires_us":r.ExpiresAt.UnixMicro(),"created_us":r.CreatedAt.UnixMicro()}
}
func race(ctx context.Context,s *Store,hash string) any {
tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{panic(err)};defer tx.Rollback()
var locked string;err=tx.QueryRowContext(ctx,"SELECT token_hash FROM web_refresh_token WHERE token_hash=$1 FOR UPDATE",hash).Scan(&locked);if err!=nil{panic(err)}
var pid int;tx.QueryRowContext(ctx,"SELECT pg_backend_pid()").Scan(&pid)
var wg sync.WaitGroup;var mu sync.Mutex; winners:=[]any{};misses:=0
for i:=0;i<16;i++ {wg.Add(1);go func(){defer wg.Done();row,err:=s.GetAndDeleteWebRefreshToken(ctx,hash);if err!=nil{panic(err)};mu.Lock();defer mu.Unlock();if row==nil {misses++} else {winners=append(winners,record(row))}}()}
deadline:=time.Now().Add(5*time.Second)
for {tx.ExecContext(ctx,"SELECT pg_stat_clear_snapshot()");var blocked int;err=tx.QueryRowContext(ctx,"SELECT count(*) FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))",pid).Scan(&blocked);if err!=nil{panic(err)};if blocked>0{break};if time.Now().After(deadline){panic("no consumer reached row lock")};time.Sleep(10*time.Millisecond)}
if err:=tx.Commit();err!=nil{panic(err)};wg.Wait()
return map[string]any{"winners":winners,"misses":misses,"lock_observed":true}
}
func boundary(ctx context.Context,s *Store) any {
tx,err:=s.db.BeginTx(ctx,nil);if err!=nil{panic(err)};defer tx.Rollback()
_,err=tx.ExecContext(ctx,"INSERT INTO web_refresh_token (token_hash,user_email,expires_at) VALUES ('boundary-before','a@example.com',NOW()-INTERVAL '1 microsecond'),('boundary-exact','a@example.com',NOW()),('boundary-after','a@example.com',NOW()+INTERVAL '1 microsecond')");if err!=nil{panic(err)}
scoped:=&Store{db:s.db,tx:tx};count,err:=scoped.DeleteExpiredWebRefreshTokens(ctx);if err!=nil{panic(err)}
rows,err:=tx.QueryContext(ctx,"SELECT token_hash FROM web_refresh_token WHERE token_hash LIKE 'boundary-%' ORDER BY token_hash");if err!=nil{panic(err)}
remaining:=[]string{};for rows.Next(){var hash string;if err:=rows.Scan(&hash);err!=nil{panic(err)};remaining=append(remaining,hash)};rows.Close()
return map[string]any{"count":count,"remaining":remaining}
}
func run(ctx context.Context,s *Store,v map[string]json.RawMessage) any {
str:=func(k string)string{var s string;json.Unmarshal(v[k],&s);return s}
var err error;var result any=map[string]any{"ok":true}
switch str("op") {
case "create": var expires int64;json.Unmarshal(v["expires_us"],&expires);err=s.CreateWebRefreshToken(ctx,&WebRefreshTokenMessage{TokenHash:str("hash"),UserEmail:str("email"),ExpiresAt:time.UnixMicro(expires),CreatedAt:time.Unix(1,0)})
case "get": var row *WebRefreshTokenMessage;row,err=s.GetWebRefreshToken(ctx,str("hash"));result=record(row)
case "consume": var row *WebRefreshTokenMessage;row,err=s.GetAndDeleteWebRefreshToken(ctx,str("hash"));result=record(row)
case "delete":err=s.DeleteWebRefreshToken(ctx,str("hash"))
case "delete_user":err=s.DeleteWebRefreshTokensByUser(ctx,str("email"))
case "cleanup":var count int64;count,err=s.DeleteExpiredWebRefreshTokens(ctx);result=map[string]any{"count":count}
case "race":return race(ctx,s,str("hash"))
case "boundary":return boundary(ctx,s)
}
if err!=nil {var pg *pgconn.PgError;if errors.As(err,&pg){return map[string]any{"error":pg.Code}};return map[string]any{"error":"connection"}}
return result
}
func main(){db,err:=sql.Open("pgx",os.Getenv("TEST_METADATA_URL"));if err!=nil{panic(err)};defer db.Close();db.SetMaxOpenConns(4);s:=&Store{db:db};scanner:=bufio.NewScanner(os.Stdin);for scanner.Scan(){var v map[string]json.RawMessage;if err:=json.Unmarshal(scanner.Bytes(),&v);err!=nil{panic(err)};ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);result:=run(ctx,s,v);cancel();b,err:=json.Marshal(result);if err!=nil{panic(err)};fmt.Println(string(b))}}
''')
    subprocess.run([go,'build','-mod=mod','-o',str(temp/'reference'),'.'],cwd=temp,check=True)
    return temp/'reference'


class Probe:
    def __init__(self,binary,url):
        self.proc=subprocess.Popen([str(binary)],env=dict(os.environ,TEST_METADATA_URL=url),stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
    def call(self,v):
        self.proc.stdin.write(json.dumps(v)+'\n');self.proc.stdin.flush()
        assert select.select([self.proc.stdout],[],[],20)[0], 'session probe timed out'
        line=self.proc.stdout.readline()
        assert line, f'session probe exited: {self.proc.poll()}'
        return json.loads(line)
    def close(self):
        self.proc.stdin.close()
        try: return self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill(); self.proc.wait();raise


def normalized(value):
    if isinstance(value,dict):return {k:normalized(v) for k,v in value.items() if k!='created_us'}
    if isinstance(value,list):return [normalized(v) for v in value]
    return value


def snapshot(url):
    return json.loads(sql(url,"SELECT coalesce(json_agg(t ORDER BY token_hash),'[]'::json) FROM (SELECT token_hash,user_email,(extract(epoch FROM expires_at)*1000000)::bigint AS expires_us,(extract(epoch FROM created_at)*1000000)::bigint AS created_us FROM web_refresh_token) t"))


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--source',required=True,type=Path);parser.add_argument('--go',default='go');parser.add_argument('--binary',type=Path,default=Path('target/debug/examples/session_probe'));args=parser.parse_args()
    source=args.source.resolve();records=[]
    with tempfile.TemporaryDirectory(prefix='bytebase-session-go-') as folder:
        oracle=go_reference(source,args.go,Path(folder))
        with database_pair(source) as urls:
            probes=[]
            try:
                probes=[Probe(oracle,urls[0]),Probe(args.binary.resolve(),urls[1])]
                future=4102444800123456;past=1000000
                def step(request,expected):
                    before=time.time_ns()//1000
                    outputs=[p.call(request) for p in probes]
                    after=time.time_ns()//1000
                    assert normalized(outputs[0])==normalized(outputs[1]),(request,outputs)
                    assert normalized(outputs[0])==expected,(request,outputs,expected)
                    states=[snapshot(url) for url in urls]
                    assert normalized(states[0])==normalized(states[1]),(request,states)
                    for state in states:
                        assert all(row['created_us']>1_000_000 for row in state)
                    if request['op']=='create' and expected=={'ok':True}:
                        for state in states:
                            row=next(r for r in state if r['token_hash']==request['hash'])
                            assert before<=row['created_us']<=after
                    records.append(dict(request=request,go=outputs[0],rust=outputs[1],go_state=states[0],rust_state=states[1]))
                def create(hash,email='a@example.com',expiry=future,expected=None):
                    step(dict(op='create',hash=hash,email=email,expires_us=expiry),expected or dict(ok=True))
                step(dict(op='get',hash='missing'),None)
                step(dict(op='consume',hash='missing'),None)
                step(dict(op='delete',hash='missing'),dict(ok=True))
                create('a1');create('a2');create('b1','b@example.com')
                row=dict(hash='a1',email='a@example.com',expires_us=future)
                step(dict(op='get',hash='a1'),row)
                create('a1',expected=dict(error='23505'))
                create('unknown','missing@example.com',expected=dict(error='23503'))
                step(dict(op='consume',hash='a1'),row)
                step(dict(op='consume',hash='a1'),None)
                step(dict(op='delete_user',email='a@example.com'),dict(ok=True))
                step(dict(op='get',hash='a2'),None)
                step(dict(op='get',hash='b1'),dict(hash='b1',email='b@example.com',expires_us=future))
                create('expired',expiry=past)
                step(dict(op='consume',hash='expired'),dict(hash='expired',email='a@example.com',expires_us=past))
                create('expired-cleanup',expiry=past)
                step(dict(op='cleanup'),dict(count=1))
                step(dict(op='cleanup'),dict(count=0))
                step(dict(op='boundary'),dict(count=1,remaining=['boundary-after','boundary-exact']))
                create('race')
                step(dict(op='race',hash='race'),dict(winners=[dict(hash='race',email='a@example.com',expires_us=future)],misses=15,lock_observed=True))
                step(dict(op='get',hash='race'),None)
                for url in urls: sql(url,"UPDATE principal SET email='renamed@example.com' WHERE email='b@example.com'")
                step(dict(op='get',hash='b1'),dict(hash='b1',email='renamed@example.com',expires_us=future))
                for url in urls:
                    rejected=subprocess.run([pg_tool('psql'),'-X','-q','-v','ON_ERROR_STOP=1',url,'-c',"DELETE FROM principal WHERE email='renamed@example.com'"],capture_output=True,text=True)
                    assert rejected.returncode!=0 and 'foreign key constraint' in rejected.stderr
                before_error_states=[snapshot(url) for url in urls]
                for url in urls: sql(url,"ALTER TABLE web_refresh_token RENAME TO hidden_refresh_token")
                try:
                    failures=[probe.call(dict(op='get',hash='b1')) for probe in probes]
                    assert failures==[dict(error='42P01'),dict(error='42P01')],failures
                finally:
                    for url in urls: sql(url,"ALTER TABLE hidden_refresh_token RENAME TO web_refresh_token")
                assert [snapshot(url) for url in urls]==before_error_states
                records.append(dict(request=dict(op='get',hash='b1',fixture='metadata table unavailable'),go=failures[0],rust=failures[1],go_state=before_error_states[0],rust_state=before_error_states[1]))
                step(dict(op='delete',hash='b1'),dict(ok=True))
                step(dict(op='get',hash='b1'),None)
                step(dict(op='delete_user',email='missing@example.com'),dict(ok=True))
                assert all(snapshot(url)==[] for url in urls)
            finally:
                codes=[probe.close() for probe in probes]
                assert all(code==0 for code in codes),codes
    Path('benchmarks/results/session-cases.json').write_text(json.dumps(records,indent=2)+'\n')
    print(json.dumps(dict(source=PIN,cases=len(records),concurrent_consumers_per_backend=16,winners_per_backend=1,schema='full pinned LATEST.sql',services_cleaned=True,status='passed'),indent=2))

if __name__=='__main__': main()
