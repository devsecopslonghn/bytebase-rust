#!/usr/bin/env python3
"""Compare SQL Review V2 failures on targets without schema metadata."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from verify_login import PIN,call,jwt,servers,sql
from verify_org_read import OWNER,seed
from verify_rollout_automatic import SHA,SHEET
from verify_task_pg import wait_for


def verify(urls,ports):
    seed(urls)
    for url in urls:
        sql(url,f"""INSERT INTO instance(workspace,resource_id,metadata) VALUES
            ('ws-a','pg','{{"engine":"POSTGRES"}}'),('ws-a','mysql','{{"engine":"MYSQL"}}'),
            ('ws-a','maria','{{"engine":"MARIADB"}}'),
            ('ws-a','analytics','{{"engine":"CLICKHOUSE"}}');
            INSERT INTO instance(workspace,project,resource_id,metadata) VALUES ('ws-a','alpha','scoped','{{"engine":"POSTGRES"}}');
            INSERT INTO instance(workspace,resource_id,metadata,deleted) VALUES ('ws-a','retired','{{"engine":"POSTGRES"}}',true);
            INSERT INTO db(instance,project,name) VALUES ('pg','alpha','one'),('pg','alpha','two'),
              ('maria','alpha','a'),('mysql','alpha','a'),('mysql','alpha','b'),('analytics','alpha','warehouse'),('scoped','alpha','one');
            INSERT INTO sheet_blob(sha256,content) VALUES(decode('{SHA}','hex'),'{SHEET}');
            INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{SHA}','hex'));
            UPDATE project SET setting='{{"ciSamplingSize":5}}' WHERE resource_id='alpha';""")
    targets=['instances/'+name.replace('/','/databases/') for name in ['pg/one','analytics/warehouse','mysql/b','pg/two','mysql/a','pg/one']]
    records=[]
    missing=['instances/gone/databases/one','instances/retired/databases/one','instances/pg/databases/missing',
             'instances/scoped/databases/one','projects/alpha/instances/pg/databases/one']
    cases=[[targets[0]],[targets[2]],targets[:3],targets]
    cases.extend([[name] for name in missing])
    cases.extend([missing,missing[:3]+[targets[0]],['projects/alpha/instances/scoped/databases/one']])
    maria='instances/maria/databases/a'
    cases.extend([[maria],[targets[0],maria,targets[2]],missing[:4]+[maria],missing+[maria]])
    extra=['mssql','tidb','oceanbase','oracle','snowflake']
    for engine in extra:
        for url in urls:
            sql(url,f"""INSERT INTO instance(workspace,resource_id,metadata)
                VALUES ('ws-a','{engine}',jsonb_build_object('engine',upper('{engine}')));
                INSERT INTO db(instance,project,name) VALUES ('{engine}','alpha','db')""")
        cases.append([f'instances/{engine}/databases/db'])
    cases.append([f'instances/{engine}/databases/db' for engine in extra])
    # A skipped reviewer consumes a sample slot. Target resolution still
    # runs first, and the error total includes every sampled target.
    for url in urls:
        sql(url,"""INSERT INTO instance(workspace,resource_id,metadata)
            VALUES ('ws-a','lake','{"engine":"TRINO"}'),('ws-a','bq','{"engine":"BIGQUERY"}');
            INSERT INTO db(instance,project,name) VALUES ('lake','alpha','db'),('bq','alpha','db')""")
    lake='instances/lake/databases/db'
    bq='instances/bq/databases/db'
    absent='instances/lake/databases/missing'
    missing=missing+[absent]
    cases.extend([[absent],[lake,targets[0],bq],[bq,absent,lake,targets[2]],
                  [lake,bq,targets[0],targets[2],absent,maria]])
    for i,subset in enumerate(cases,1):
        config=dict(approvalInputVersion='9007199254740993',specs=[dict(id='s',changeDatabaseConfig=dict(targets=subset,sheetSha256=SHA))])
        answers=[]
        for url,port in zip(urls,ports):
            sql(url,f"""INSERT INTO plan(project,id,creator,name,description,config)
                VALUES ('alpha',{i},'a@example.com','Plan','',$v${json.dumps(config)}$v$);
                INSERT INTO issue(project,id,plan_id,creator,name,type,status)
                VALUES ('alpha',{i},{i},'a@example.com','Review','DATABASE_CHANGE','OPEN');
                INSERT INTO issue_comment(project,issue_id,resource_id,thread_state,payload)
                VALUES ('alpha',{i},'previous-{i}','OPEN','{{"reviewMetadata":{{"fingerprint":"old"}}}}');
                DELETE FROM audit_log""")
            req=dict(name=f'projects/alpha/issues/{i}/reviewRun')
            headers={'Authorization':'Bearer '+jwt(OWNER)}
            response=call(port,req,'','/bytebase.v1.IssueService/RunReview',headers)
            assert response['status']==200,response
            wait_for(url,f"SELECT status FROM review_run WHERE issue_id={i}",'FAILED')
            result=call(port,req,'','/bytebase.v1.IssueService/GetReviewRun',headers)
            expected=2 if all(name in missing for name in subset[:5]) else 9
            assert result['status']==200 and result['body']['error']['code']==expected,result
            for key in ('createTime','endTime'):
                assert result['body'].pop(key)
            stored=json.loads(sql(url,f"""SELECT json_build_object(
              'payload',payload,'attempt',attempt,'owned',replica_id IS NOT NULL,
              'threads',(SELECT json_agg(json_build_array(thread_state,payload)) FROM issue_comment WHERE issue_id={i}),
              'audit',(SELECT count(*) FROM audit_log),'tasks',(SELECT count(*) FROM task)) FROM review_run WHERE issue_id={i}"""))
            assert stored['payload']['approvalInputVersion']=='9007199254740993'
            assert stored['threads']==[['OPEN',dict(reviewMetadata=dict(fingerprint='old'))]]
            assert stored['audit']==1 and stored['owned'] and stored['tasks']==0
            answers.append(dict(stored=stored,reply=result))
        assert answers[0]==answers[1],answers
        records.append(answers[0])
    # Supersede the slot after claim and before completion. Keep the
    # replacement terminal to distinguish it from a new scheduler claim.
    replacements=[]
    for url,port in zip(urls,ports):
        sql(url,"""CREATE FUNCTION replace_claim() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                UPDATE review_run SET status='DONE',attempt=NEW.attempt+1,replica_id='replacement',
                    payload='{"approvalInputVersion":"9007199254740994"}'
                    WHERE project=NEW.project AND issue_id=NEW.issue_id;
                RETURN NULL;
            END $$;
            CREATE TRIGGER replace_claim AFTER UPDATE ON review_run
            FOR EACH ROW WHEN (NEW.status='RUNNING' AND NEW.issue_id=1) EXECUTE FUNCTION replace_claim();
            DELETE FROM audit_log""")
        response=call(port,dict(name='projects/alpha/issues/1/reviewRun'),'','/bytebase.v1.IssueService/RunReview',
                      {'Authorization':'Bearer '+jwt(OWNER)})
        assert response['status']==200,response
        wait_for(url,"SELECT replica_id FROM review_run WHERE issue_id=1",'replacement')
        # A subsequent real completion provides a worker progress barrier.
        second=call(port,dict(name='projects/alpha/issues/2/reviewRun'),'','/bytebase.v1.IssueService/RunReview',
                    {'Authorization':'Bearer '+jwt(OWNER)})
        assert second['status']==200,second
        wait_for(url,"SELECT status FROM review_run WHERE issue_id=2 AND attempt=1",'FAILED')
        replacements.append(json.loads(sql(url,"""SELECT json_build_array(status,attempt,replica_id,payload,
            (SELECT count(*) FROM issue_comment WHERE issue_id=1 AND thread_state='OPEN'),
            (SELECT count(*) FROM audit_log)) FROM review_run WHERE issue_id=1""")))
    assert replacements[0]==replacements[1]==['DONE',2,'replacement',dict(approvalInputVersion='9007199254740994'),1,2],replacements
    records.append(dict(replacement=replacements[0]))
    return records


def main():
    parser=argparse.ArgumentParser()
    for key in ('source','go-binary','binary'):
        parser.add_argument('--'+key,required=True,type=Path)
    args=parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=args.source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-unsynced-') as tmp:
        with servers(Path(tmp),args.go_binary.resolve(),args.binary.resolve(),prefix='review-unsynced') as (urls,go,rust):
            records=verify(urls,[go,rust])
    summary=dict(source=PIN,cases=len(records),web_calls=0,status='passed',services_cleaned=True)
    Path('benchmarks/results/review-unsynced-cases.json').write_text(json.dumps(dict(summary=summary,cases=records),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
