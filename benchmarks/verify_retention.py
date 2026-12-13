#!/usr/bin/env python3
"""Compare metadata retention with disposable rows on pinned Go and Rust."""
import argparse
import json
import subprocess
import tempfile
import time
from pathlib import Path
from verify_login import PIN, servers, sql


def seed(urls, fail):
    for url in urls:
        sql(url,"""
        INSERT INTO oauth2_client(client_id,client_secret_hash,config,last_active_at)
            VALUES ('active','fixture','{}',now()-interval '696 hours'),
                   ('idle','fixture','{}',now()-interval '744 hours');
        INSERT INTO oauth2_authorization_code(code,client_id,user_email,config,expires_at)
            SELECT label,client,'a@example.com','{}',expires FROM (VALUES
              ('expired','active',now()-interval '5 minutes'),
              ('keep','active',now()+interval '1 hour'),
              ('cascade','idle',now()+interval '1 hour')) c(label,client,expires);
        INSERT INTO oauth2_refresh_token(token_hash,client_id,user_email,expires_at)
            SELECT code,client_id,user_email,expires_at FROM oauth2_authorization_code;
        INSERT INTO web_refresh_token(token_hash,user_email,expires_at)
            SELECT code,user_email,expires_at FROM oauth2_authorization_code WHERE client_id='active';
        INSERT INTO email_verification_code(email,purpose,code_hash,expires_at,last_sent_at)
            SELECT token_hash||'@example.com','LOGIN','fixture',expires_at,now() FROM web_refresh_token;
        INSERT INTO login_attempt(identity,kind,attempts,last_attempt_at)
            SELECT label,kind,5,now()-age FROM (VALUES ('old',interval '65 minutes'),
                ('recent',interval '55 minutes'),('locked',interval '1 minute')) d(label,age)
                CROSS JOIN unnest(ARRAY['PASSWORD','EMAIL_CODE','MFA']) AS kind;
        INSERT INTO vcs_provider_user(workspace,vcs_type,user_id,last_seen_at)
            VALUES ('ws-a','GITHUB','recent',now()-interval '2136 hours'),
                   ('ws-a','GITHUB','expired',now()-interval '2184 hours')""")
        if fail:
            sql(url,"""CREATE FUNCTION block_expiry() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'synthetic failure'; END $$;
                CREATE TRIGGER reject_web_expiry BEFORE DELETE ON web_refresh_token
                    FOR EACH ROW EXECUTE FUNCTION block_expiry()""")


def check(urls,fail):
    # The VCS cleanup runs last. Wait for it before checking survivors.
    for url in urls:
        deadline=time.monotonic()+10
        while sql(url,"SELECT count(*) FROM vcs_provider_user WHERE user_id='expired'")!='0':
            assert time.monotonic()<deadline,'VCS cleanup did not finish'
            time.sleep(.1)
    queries=[
        ('oauth2_client','client_id',['active']),
        ('oauth2_authorization_code','code',['keep']),
        ('oauth2_refresh_token','token_hash',['keep']),
        ('web_refresh_token','token_hash',['expired','keep'] if fail else ['keep']),
        ('email_verification_code','email',['keep@example.com']),
        ('login_attempt',"identity||'/'||kind||'/'||attempts",
            [f'{name}/{kind}/5' for name in ['locked','recent'] for kind in ['EMAIL_CODE','MFA','PASSWORD']]),
        ('vcs_provider_user','user_id',['recent']),
    ]
    records=[]
    for table,key,expected in queries:
        query=f'SELECT json_agg({key} ORDER BY {key}) FROM {table}'
        answers=[json.loads(sql(url,query)) for url in urls]
        assert answers[0]==answers[1]==expected,(table,answers)
        records.append(dict(table=table,web_delete_failure=fail,survivors=expected))
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',required=True,type=Path)
    parser.add_argument('--go-binary',required=True,type=Path)
    parser.add_argument('--binary',type=Path,default=Path('target/release/bytebase-rust'))
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    records=[]
    for fail in (False,True):
        with tempfile.TemporaryDirectory(prefix='bb-retention-') as tmp:
            with servers(Path(tmp),args.go_binary.resolve(),args.binary.resolve(),prefix='retention',
                         before_start=lambda urls: seed(urls,fail)) as (urls,_,_):
                records.extend(check(urls,fail))
    summary=dict(source=PIN,cases=len(records),web_calls=0,status='passed',services_cleaned=True)
    Path('benchmarks/results/retention-cases.json').write_text(json.dumps(dict(summary=summary,cases=records),indent=2)+'\n')
    print(summary)


if __name__ == '__main__':
    main()
