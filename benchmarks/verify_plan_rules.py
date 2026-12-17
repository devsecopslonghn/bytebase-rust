#!/usr/bin/env python3
"""Compare licensed workspace rule selection using temporary signing keys."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time
from verify_login import PIN, jwt, servers, sql
from verify_logout import auth_descriptor
from verify_org_read import OWNER
from verify_plan_create import change
from verify_plan_read import seed_plans
from verify_workspace_rotate import licensed_pair


def rule(source, condition, title):
    return dict(source=source,condition=dict(expression=condition),
                template=dict(title=title,flow=dict(roles=['roles/projectOwner'])))


def verify(urls,license,number):
    seed_plans(urls)
    rules=[
        rule('SOURCE_UNSPECIFIED','resource.project_id == "alpha"','fallback'),
        rule('CREATE_DATABASE','resource.database_name == "orders" && resource.environment_id == "prod"','orders'),
        rule('CREATE_DATABASE','resource.instance_id == "local"','local'),
        rule('CHANGE_DATABASE','statement.sql_type == "INSERT" && statement.affected_rows == 4 && statement.table_rows == 130 && resource.table_name == "ledger"','ledger'),
        rule('CHANGE_DATABASE','statement.sql_type == "INSERT" && statement.table_rows == 123 && resource.table_name == "accounts"','accounts'),
        rule('CHANGE_DATABASE','statement.affected_rows == 0 && statement.table_rows == 0','constant'),
        rule('CHANGE_DATABASE','statement.affected_rows > 5','unavailable'),
        rule('CHANGE_DATABASE','issue.labels == ["blue", "red"] && risk.level == "LOW"','labels'),
        rule('CHANGE_DATABASE','resource.database_name == "a" && statement.text == ""','first'),
        rule('CHANGE_DATABASE','resource.database_name == "a"','second'),
    ]
    def create(name='orders',environment='prod',target='instances/local',key='create'):
        return dict(id=key,createDatabaseConfig=dict(database=name,environment=environment,target=target))
    def direct(*names):
        return change(targets=['instances/local/databases/'+n for n in names])
    cases=[
        ('create',[create()],[],'orders'),
        ('second rule',[create(environment='dev')],[],'local'),
        ('any spec',[create('other'),create(key='another')],[],'orders'),
        ('ordered rules',[direct('a')],[],'first'),
        ('multiple targets',[direct('b','a')],[],'first'),
        ('normalized labels',[direct('a')],[' red','blue','red',' '],'labels'),
        ('fallback',[direct('b')],[],'fallback'),
        ('no targets',[direct()],['blue','red'],'labels'),
        ('unknown instance',[create(target='instances/gone')],[],None),
        ('missing database',[direct('missing')],[],None),
        ('missing sheet',[change(targets=['instances/local/databases/a'],sheetSha256='a'*64)],[],None),
        ('sentinel',[direct('a')],[],'first'),
    ]
    import hashlib
    from verify_task_pg import admin_metadata
    base='INSERT INTO public.accounts (id, amount) VALUES (1, 1),(2, 2);'
    multi="INSERT INTO public.ledger (id, enabled) VALUES (1, TRUE),(2, FALSE);\n"+base
    def report(text):
        digest=hashlib.sha256(text.encode()).hexdigest()
        return change(targets=['instances/checks/databases/alpha'],sheetSha256=digest)
    cases.extend([
        ('insert total',[report(multi)],[],'ledger'),
        ('insert single table',[report(base)],[],'accounts'),
        ('separate sheets',[report(base),dict(report(multi),id='two')],[],'ledger'),
        ('zero affected',[report('SELECT 1')],[],'constant'),
    ])
    for url in urls:
        metadata=dict(name='alpha',schemas=[dict(name='public',tables=[
            dict(name='accounts',rowCount='123'),dict(name='ledger',rowCount='7')])])
        sql(url,f"""INSERT INTO instance(workspace,resource_id,metadata)
            VALUES ('ws-a','checks','{admin_metadata(number)}');
            INSERT INTO db(instance,project,name) VALUES ('checks','alpha','alpha');
            INSERT INTO db_schema(instance,db_name,metadata) VALUES ('checks','alpha','{json.dumps(metadata)}')""")
        for text in [base,multi,'SELECT 1']:
            digest=hashlib.sha256(text.encode()).hexdigest()
            sql(url,f"""INSERT INTO sheet_blob(sha256,content) VALUES (decode('{digest}','hex'),'{text}') ON CONFLICT DO NOTHING;
                INSERT INTO sheet_blob_ref(project,sha256) VALUES ('alpha',decode('{digest}','hex')) ON CONFLICT DO NOTHING""")
        sql(url,f"""UPDATE setting SET value=jsonb_build_object('license','{license}') WHERE workspace='ws-a' AND name='SYSTEM';
            INSERT INTO setting(workspace,name,value) VALUES ('ws-a','WORKSPACE_APPROVAL','{json.dumps(dict(rules=rules))}');
            INSERT INTO db(instance,project,name) VALUES ('local','alpha','a'),('local','alpha','b')""")
        seed=[]
        for i,(label,specs,labels,_) in enumerate(cases,201):
            config=json.dumps(dict(approvalInputVersion='7',specs=specs))
            payload=json.dumps(dict(labels=labels))
            seed.append(f"""INSERT INTO plan(project,id,name,description,creator,config)
                VALUES ('alpha',{i},'{label}','','a@example.com','{config}');
                INSERT INTO issue(project,id,plan_id,name,status,type,creator,payload)
                VALUES ('alpha',{i},{i},'{label}','OPEN','DATABASE_CHANGE','a@example.com','{payload}');
                INSERT INTO plan_check_run(project,id,plan_id,status,result)
                VALUES ('alpha',{i},{i},'AVAILABLE','{{"approvalInputVersion":"7"}}')""")
        sql(url,';'.join(seed))
    expected=sum(1 for *_,title in cases if title)
    for index,url in enumerate(urls):
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            if int(sql(url,"SELECT count(*) FROM issue WHERE id>=201 AND payload ? 'approval'"))>=expected:
                break
            time.sleep(.2)
        else:
            raise AssertionError((index,sql(url,"SELECT id,payload FROM issue WHERE id>=201 ORDER BY id")))
    records=[]
    for i,(label,_,_,title) in enumerate(cases,201):
        answers=[json.loads(sql(url,f"""SELECT json_build_array(payload,status) FROM issue
            WHERE project='alpha' AND id={i}""")) for url in urls]
        assert answers[0]==answers[1],(label,answers)
        payload=answers[0][0]
        if title:
            assert payload['approval']['approvalTemplate']['title']==title,(label,payload)
            assert payload['approval']['approvalInputVersion']=='7' and payload['riskLevel']=='LOW'
        else:
            assert 'approval' not in payload
        records.append(dict(name=label,state=answers[0]))
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source',type=Path,required=True)
    args=parser.parse_args()
    source=args.source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-plan-rules-') as tmp:
        root=Path(tmp)
        go,rust,key,plans=licensed_pair(source,root,plans=True)
        data=root/'data'
        data.mkdir()
        env={'BB_TEST_PUBLIC_KEY':str(key),'BB_TEST_PLAN_WORKER':'1'}
        with servers(data,go,rust,fixture_env=env,prefix='plan-rules') as (urls,port,rust_port):
            from verify_pg_preview import target
            managed=root/'managed'
            managed.mkdir()
            with target(managed) as number:
                records=verify(urls,plans['ENTERPRISE'],number)
            desc=auth_descriptor(source,'go',root)
            web=json.loads(subprocess.check_output(['node',Path(__file__).parent/'connect-web-client/plan-rules.mjs',
                f'http://127.0.0.1:{port}',f'http://127.0.0.1:{rust_port}',desc],input=jwt(OWNER),text=True))
    summary=dict(web_calls=len(web),source=PIN,cases=len(records),status='passed',services_cleaned=True)
    Path('benchmarks/results/plan-rules-cases.json').write_text(json.dumps(dict(summary=summary,cases=records,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
