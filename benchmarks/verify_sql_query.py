#!/usr/bin/env python3
"""Run the SQL editor against isolated PostgreSQL and metadata stores."""
import argparse
import hashlib
from base64 import b64decode, b64encode
from io import BytesIO
from zipfile import ZipFile
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import re
from pathlib import Path
import subprocess
import tempfile

from verify_database_catalog import seed
from verify_login import PIN, call, jwt, servers, sql
from verify_logout import app, auth_descriptor
from verify_org_read import OWNER, USER
from verify_pg_preview import target
from verify_project_create import snapshot
from verify_roles import rest_call
from verify_task_pg import admin_metadata

METHOD = '/bytebase.v1.SQLService/Query'
NAME = 'instances/shared/databases/alpha'
SCOPED = 'projects/alpha/instances/local/databases/alpha'


def prepare(urls, numbers):
    seed(urls)
    for url, number in zip(urls, numbers):
        metadata = admin_metadata(number)
        source = json.loads(metadata)['dataSources'][0]
        readers = [dict(source,id=f'reader-{index}',type='READ_ONLY') for index in (1,2)]
        multi = json.dumps(dict(engine='POSTGRES',activation=True,dataSources=[source,*readers]))
        reader = json.dumps(dict(engine='POSTGRES',activation=True,dataSources=[source,readers[0]]))
        sql(url, f"""DELETE FROM policy WHERE type IN ('QUERY_DATA','MASKING_EXEMPTION','MASKING_RULE');
            INSERT INTO project(workspace,resource_id,name) VALUES ('ws-a','other','Other');
            INSERT INTO instance(workspace,resource_id,metadata) VALUES
              ('ws-a','unconfigured','{{"engine":"POSTGRES"}}'),
              ('ws-a','multiple',$src${multi}$src$),
              ('ws-a','reader',$src${reader}$src$);
            INSERT INTO db(instance,project,name) VALUES ('unconfigured','alpha','alpha'),
              ('reader','alpha','alpha'),('multiple','alpha','alpha'),('shared','other','zulu');
            UPDATE instance SET metadata=$meta${metadata}$meta$ WHERE resource_id IN ('shared','local');
            INSERT INTO db(instance,project,name) VALUES ('shared','alpha','alpha'),('local','alpha','alpha');
            INSERT INTO db_schema(instance,db_name,metadata)
              SELECT id,'alpha','{{"schemas":[{{"name":"public"}}]}}'
              FROM unnest(ARRAY['shared','local','reader','multiple']) id""")


def explain_cases():
    yield 'explain default',dict(explain=True)
    yield 'explain limit',dict(explain=True,limit=1,statement='SELECT 42 AS result')
    yield 'explain member',dict(explain=True,subject=USER)
    yield 'explain batch',dict(explain=True,statement="SELECT 1; SELECT 'a;b';")
    for fmt in ['TEXT','JSON','XML','YAML',99]:
        yield 'explain '+str(fmt),dict(explain=True,queryOption=dict(explainFormat=fmt))
    yield 'REST explain',dict(explain=True,rest=True,name=SCOPED,queryOption=dict(explainFormat='JSON'))


def cases():
    yield from explain_cases()
    yield 'anonymous', dict(subject=None)
    yield 'invalid', dict(name='bad')
    yield 'missing instance', dict(name='instances/missing/databases/demo')
    yield 'missing database', dict(name='instances/shared/databases/unknown')
    yield 'foreign', dict(name='instances/foreign/databases/other')
    yield 'deleted', dict(name='instances/shared/databases/gone')
    yield 'archived project', dict(name='projects/archived/instances/owned-archive/databases/demo')
    yield 'shared mismatch', dict(name='projects/alpha/'+NAME)
    yield 'scoped mismatch', dict(name='instances/local/databases/alpha')
    yield 'forbidden project', dict(name='instances/shared/databases/zulu',subject=USER)
    yield 'no admin', dict(name='instances/unconfigured/databases/alpha')
    yield 'ambiguous readers', dict(name='instances/multiple/databases/alpha')
    yield 'default reader', dict(name='instances/reader/databases/alpha')
    yield 'explicit reader', dict(name='instances/multiple/databases/alpha',dataSourceId='reader-2')
    yield 'explicit admin with reader', dict(name='instances/reader/databases/alpha',dataSourceId='admin')
    yield 'unknown source', dict(dataSourceId='absent')
    yield 'shared', dict()
    yield 'free policy ignored', dict(limit=60)
    yield 'unlimited sentinel', dict(limit=2147483647)
    yield 'scoped', dict(name=SCOPED, dataSourceId='admin')
    yield 'member', dict(subject=USER)
    yield 'editor', dict(schema='public', limit=100, queryOption={})
    yield 'REST', dict(rest=True)
    yield 'scoped REST', dict(name=SCOPED, rest=True)
    yield 'types', dict(statement="SELECT 12, -3, TRUE, NULL, 'Hà Nội';")
    yield 'batch', dict(statement="SELECT 42; SELECT 'a;b', FALSE;")
    yield 'aliases', dict(statement='SELECT 1 AS id, FALSE AS "Is live", NULL AS "n";')
    yield 'quoted alias', dict(statement='SELECT 42 AS "a;""b";')
    yield 'large integer', dict(statement='SELECT 9007199254740993;')
    yield 'decimal', dict(statement='SELECT -1.25;')
    yield 'limit without terminator', dict(statement='SELECT 9', limit=5)
    yield 'limit batch', dict(statement='SELECT 99; SELECT 10;', limit=2)
    yield 'escaped string', dict(statement="SELECT 'it''s Friday', 'x;y';")


def invoke(url, port, *, name=NAME, subject=OWNER, rest=False, statement='SELECT 42;', export=False, **opts):
    headers = {'Authorization':'Bearer '+jwt(subject)} if subject else {}
    sql(url, 'DELETE FROM audit_log; DELETE FROM query_history')
    request = dict(statement=statement, **opts)
    method = METHOD.replace('/Query','/Export') if export else METHOD
    if rest:
        reply = rest_call(port,'POST','/v1/'+name+(':export' if export else ':query'),request,headers)
    else:
        reply = call(port,dict(name=name, **request),'',method,headers)
    history = json.loads(sql(url, """SELECT coalesce(json_agg(json_build_array(creator,project,database,
        statement,type,payload) ORDER BY created_at),'[]') FROM query_history"""))
    return dict(reply=reply, history=history, audit=snapshot(url)['audit'] or [])


def checked(observation, expected_rows=1):
    reply = observation['reply']
    history = observation['history']
    audit = observation['audit']
    if reply['status'] != 200:
        assert history == [], observation
        return observation
    assert len(audit)==len(history)==1,observation
    logged = audit[0]['response']['results']
    results = reply['body']['results']
    assert len(results)==len(logged)>0
    for entry, result in zip(logged,results):
        assert 'rows' not in entry and len(result.get('rows',[])) == expected_rows
        latency=result.pop('latency')
        assert latency==entry.pop('latency') and re.fullmatch(r'\d+(?:\.\d{1,9})?s',latency)
    assert re.fullmatch(r'\d+(?:\.\d{1,9})?s',history[0][-1].pop('duration'))
    return observation


def seed_policy(url, plan):
    # GetPolicy includes disabled rows. Project flags cannot grant admin access.
    workspace = dict(maximumResultRows=9,allowAdminDataSource=plan=='ENTERPRISE',disableCopyData=True)
    project = dict(maximum_result_rows='13' if plan=='ENTERPRISE' else '4',allowAdminDataSource=True)
    sql(url, f"""INSERT INTO policy(workspace,resource_type,resource,type,enforce,payload) VALUES
        ('ws-a','WORKSPACE','workspaces/ws-a','QUERY_DATA',true,$p${json.dumps(workspace)}$p$),
        ('ws-a','PROJECT','projects/alpha','QUERY_DATA',false,$p${json.dumps(project)}$p$)""")


def policy_cases(plan, urls, ports):
    cap = 9 if plan=='ENTERPRISE' else 4
    reader = 'instances/reader/databases/alpha'
    query = ' UNION ALL '.join(f'SELECT {i}' for i in range(12))
    for label,stmt,count in [('many',query,cap),('existing',query+' LIMIT 2',2),
                             ('clamped',query+' LIMIT 11;',cap),
                             ('ordered page',query+' ORDER BY 1 DESC LIMIT 11 OFFSET 2;',cap)]:
        pair = [checked(invoke(url,port,statement=stmt),count) for url,port in zip(urls,ports)]
        assert pair[0]==pair[1] and pair[0]['reply']['status']==200,(plan,label,pair)
        assert pair[0]['history'][0][3]==stmt
        rows = pair[0]['reply']['body']['results'][0]['rows']
        assert [int(row['values'][0]['int64Value']) for row in rows]==(list(range(9,9-count,-1)) if label=='ordered page' else list(range(count)))
        yield dict(label=plan+' policy '+label,**pair[0])
    for label,opts,status,limit in [
        ('default',{},200,cap),
        ('requested smaller',dict(limit=2,rest=True,name=SCOPED),200,2),
        ('requested larger',dict(limit=50),200,cap),
        ('batch',dict(statement='SELECT 12; SELECT 13;',limit=-1),200,cap),
        ('plan',dict(explain=True),200,None),
        ('reader',dict(name=reader),200,cap),
        ('admin',dict(name='instances/multiple/databases/alpha',dataSourceId='admin'),200 if plan=='ENTERPRISE' else 403,cap),
    ]:
        pair = [checked(invoke(url,port,**opts)) for url,port in zip(urls,ports)]
        assert pair[0]==pair[1] and pair[0]['reply']['status']==status,(plan,label,pair)
        if status==200:
            assert pair[0]['history'][0][3]==opts.get('statement','SELECT 42;')
            for result in pair[0]['reply']['body']['results']:
                if limit is None:
                    assert ' LIMIT ' not in result['statement']
                else:
                    assert result['statement'].rstrip(';').endswith(f' LIMIT {limit}'), result
        yield dict(label=plan+' policy '+label,**pair[0])


TYPED = ("SELECT -32767::smallint AS n, 9007199254740993::bigint AS id, "
         "'2024-02-29'::date AS born, 'AABBCCDD-0000-1111-2222-333344445555'::uuid AS ref, "
         "'Hà Nội'::varchar AS city, TRUE::boolean AS enabled, -3.50::decimal AS amount, "
         "'long'::varchar(3) AS short_code, 17.5::numeric(12, 2) AS price, "
         "0.1::real AS ratio, -0.0000001::float8 AS tiny, "
         "'1969-12-31 23:59:59.0123'::timestamp AS moment, '01:02:03.4'::time AS clock")
TYPED_SET = (TYPED+" UNION ALL SELECT NULL::int2, 4::integer, NULL::date, NULL::uuid, "
             "'x'::text, FALSE::bool, 1::numeric, NULL::varchar(3), 12::decimal(12,2), 2::float4, 0.000001::float, NULL::timestamp, '00:00:00'::time ORDER BY 1 NULLS LAST;")
MIXED = ("SELECT 1 AS id, 'one,; UNION ALL SELECT' AS label, TRUE AS enabled, 0.25 AS amount"
         " UNION ALL SELECT 9007199254740993, 'O''Reilly', FALSE, 1.50"
         " UNION ALL SELECT 3, NULL, NULL, NULL;")


def export_cases():
    yield 'csv', dict()
    yield 'json', dict(format='JSON',destination='DOWNLOAD')
    yield 'scoped REST', dict(name=SCOPED,rest=True)
    yield 'invalid', dict(name='bad')
    yield 'missing', dict(name='instances/shared/databases/absent')
    yield 'foreign', dict(name='instances/foreign/databases/other')
    yield 'forbidden', dict(name='instances/shared/databases/zulu',subject=USER)
    yield 'anonymous', dict(subject=None)
    yield 'member', dict(subject=USER)
    yield 'unknown source', dict(dataSourceId='unknown')
    yield 'multiple readers', dict(name='instances/multiple/databases/alpha')
    yield 'unlicensed reader', dict(name='instances/reader/databases/alpha')
    for fmt in ('SQL','XLSX'):
        yield fmt+' scalar',dict(format=fmt)
        yield fmt+' quoted',dict(format=fmt,rest=True,name=SCOPED,
            statement="""SELECT 'O''Reilly' AS "my""name", '=1+1' AS formula, ' a&<b> ' AS t;""")
        yield fmt+' multirow',dict(format=fmt,statement='SELECT 8 UNION ALL SELECT 9;')
        yield fmt+' wide',dict(format=fmt,statement='SELECT '+','.join(f'{i} AS a{i}' for i in range(30)))
        yield fmt+' denied',dict(format=fmt,name='instances/shared/databases/zulu',subject=USER)
    for fmt in ('CSV','JSON','SQL','XLSX'):
        yield fmt+' typed',dict(format=fmt,statement=TYPED_SET)
        yield fmt+' typed REST',dict(format=fmt,statement=TYPED_SET,limit=1,rest=True,name=SCOPED)
        yield fmt+' mixed',dict(format=fmt,statement=MIXED)
        yield fmt+' ordered page',dict(format=fmt,statement=MIXED[:-1]+' ORDER BY 1 DESC LIMIT 8 OFFSET 1;',limit=1)
        yield fmt+' mixed capped',dict(format=fmt,statement=MIXED,limit=2,rest=True,name=SCOPED)
        yield fmt+' empty',dict(format=fmt,statement='SELECT 1 AS id LIMIT 0;')
        yield fmt+' batch',dict(format=fmt,statement="SELECT 42; SELECT 'x;y' AS txt;")
        yield fmt+' capped',dict(format=fmt,statement='SELECT 8 UNION ALL SELECT 9;',limit=1)
        yield fmt+' duplicate',dict(format=fmt,statement='SELECT 1 AS x, 2 AS x;')


def read_workbook(data):
    import xml.etree.ElementTree as xml
    ns='{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
    with ZipFile(BytesIO(data)) as book:
        assert not book.testzip()
        for part in ['[Content_Types].xml','_rels/.rels','xl/_rels/workbook.xml.rels']:
            xml.fromstring(book.read(part))
        workbook=xml.fromstring(book.read('xl/workbook.xml'))
        assert [sheet.attrib['name'] for sheet in workbook.iter(ns+'sheet')]==['Sheet1']
        strings=[]
        if 'xl/sharedStrings.xml' in book.namelist():
            table=xml.fromstring(book.read('xl/sharedStrings.xml'))
            strings=[''.join(t.text or '' for t in e.iter(ns+'t')) for e in table.iter(ns+'si')]
        sheet=xml.fromstring(book.read('xl/worksheets/sheet1.xml'))
        assert sheet.find('.//'+ns+'f') is None
        cells=[]
        for cell in sheet.iter(ns+'c'):
            kind=cell.get('t')
            assert kind in ('s','inlineStr'),kind
            if kind=='s':
                text=strings[int(cell.findtext(ns+'v'))]
            else:
                text=''.join(t.text or '' for t in cell.iter(ns+'t'))
            cells.append([cell.get('r'),text])
        return cells


def encrypted_files(reader,raw,password,archive):
    def unpack(data,secret,expected):
        request=json.dumps(dict(Content=b64encode(data).decode(),Password=secret))
        result=subprocess.run([reader],input=request,capture_output=True,text=True)
        assert result.returncode==expected, result.returncode
        return result.stdout

    salts=set()
    corrupted=bytearray(raw)
    for info in archive.infolist():
        assert info.flag_bits & 1 and info.compress_type==99 and info.CRC==0
        # WinZip AE-2, 256-bit key, Deflate. Check both headers.
        marker=bytes.fromhex('0199070002004145030800')
        assert marker in info.extra
        offset=info.header_offset
        assert raw[offset:offset+4]==b'PK\x03\x04' and raw[offset+6]&1
        lengths=raw[offset+26:offset+30]
        start=offset+30+int.from_bytes(lengths[:2],'little')+int.from_bytes(lengths[2:],'little')
        assert marker in raw[offset+30:start]
        salt=raw[start:start+16]
        assert len(salt)==16 and salt not in salts
        salts.add(salt)
        corrupted[start+info.compress_size-1]^=1
    unpack(raw,password+'-invalid',2)
    unpack(corrupted,password,2)
    files=json.loads(unpack(raw,password,0))
    assert len(files)==len(archive.infolist())
    return [b64decode(data,validate=True) for data in files]


def exported(url,port,*,reader=None,**opts):
    value=invoke(url,port,export=True,**opts)
    reply=value['reply']
    password=opts.get('password','')
    if password:
        assert password not in json.dumps(value,ensure_ascii=False)
        assert all('password' not in a.get('request',{}) for a in value['audit'])
    if reply['status']==200:
        encoded=reply['body'].pop('content')
        raw=b64decode(encoded,validate=True)
        with ZipFile(BytesIO(raw)) as archive:
            assert len(archive.namelist())==len(set(archive.namelist()))>=2
            if password:
                contents=encrypted_files(reader,raw,password,archive)
                reply['body']['encryption']='AE-2 AES-256'
            else:
                assert not archive.testzip()
                contents=[archive.read(path) for path in archive.namelist()]
            reply['body']['files']=[
                [path,read_workbook(data) if path.endswith('.xlsx') else data.decode()]
                for path,data in zip(archive.namelist(),contents)]
        assert len(value['audit'])==len(value['history'])==1
        assert 'content' not in value['audit'][0].get('response',{})
    for row in value['history']:
        assert row[4]=='EXPORT' and re.fullmatch(r'\d+(?:\.\d{1,9})?s',row[-1].pop('duration'))
    return value


def compare_export(label,urls,ports,**opts):
    opts.setdefault('format','CSV')
    opts.setdefault('statement',"""SELECT 9007199254740993 AS id, -2.50 AS d, TRUE AS b, NULL AS n, 'Hà Nội,"&<>' AS s;""")
    answers=[exported(url,port,**opts) for url,port in zip(urls,ports)]
    assert answers[0]==answers[1],(label,answers)
    return dict(label='export '+label,**answers[0])



def check_downloads(records,managed):
    results={row['label']:row['reply'] for row in records}
    for kind in ('SQL','XLSX'):
        assert results['export '+kind+' denied']['status']==403
        for label in ('scalar','quoted','multirow','wide','batch','capped','empty','duplicate'):
            assert results['export '+kind+' '+label]['status']==200
    def file(label):
        return results['export '+label]['body']['files'][1][1]
    first,second=json.loads(file('JSON typed'))
    assert first['price']=='17.50' and first['short_code']=='lon' and second['price']=='12.00'
    assert first['moment']=='1969-12-31 23:59:59.012300' and first['clock']=='01:02:03.400000'
    assert second['moment'] is None and second['clock']=='00:00:00'
    assert first['ratio']==0.1 and first['tiny']==-1e-7 and first['amount']=='-3.50'
    assert first['ref']=='aabbccdd-0000-1111-2222-333344445555' and first['born']=='2024-02-29'
    assert second['n'] is None and second['ref'] is None and second['tiny']==1e-6
    inserts=file('SQL scalar')
    output=sql(managed,f"""BEGIN;
        CREATE TEMP TABLE "<table_name>"(id bigint,d text,b boolean,n text,s text);
        {inserts}
        SELECT json_build_array(id,d,b,n,s) FROM "<table_name>";
        ROLLBACK;""")
    assert json.loads(output)==[9007199254740993,'-2.50',True,None,'Hà Nội,"&<>']
    quoted=file('SQL quoted')
    output=sql(managed,f"""BEGIN;
        CREATE TEMP TABLE "<table_name>"("my""name" text,formula text,t text);
        {quoted}
        SELECT json_build_array("my""name",formula,t) FROM "<table_name>";
        ROLLBACK;""")
    assert json.loads(output)==["O'Reilly",'=1+1',' a&<b> ']
    cells=dict(file('XLSX scalar'))
    assert cells['A2']=='9007199254740993' and cells['D2']==''
    assert dict(file('XLSX wide'))['AD2']=='29'
    assert dict(file('XLSX quoted'))['B2']=='=1+1'


def grant_cases(urls,ports,reader):
    records=[]
    stmt="SELECT 17 AS granted;"
    def mutate(statement):
        for url in urls:
            sql(url,statement)

    def grant(key,*,statement=stmt,creator=OWNER,target=NAME,project='alpha',status='ACTIVE',
              expiry="'2099-01-01'::timestamptz",**options):
        digest=hashlib.sha256(statement.strip(' \t\n\r\v\f').encode()).hexdigest()
        payload=dict(query=statement,queryHash=digest,targets=[target],**options)
        mutate(f"""INSERT INTO access_grant(id,project,creator,status,expire_time,created_at,payload)
            VALUES ('{key}','{project}','{creator}','{status}',{expiry},'2025-01-01',$g${json.dumps(payload)}$g$)""")

    def check(label,expected=None,*,export=False,statement=stmt,**opts):
        if export:
            value=compare_export(label,urls,ports,statement=statement,reader=reader,**opts)
        else:
            answers=[checked(invoke(url,port,statement=statement,**opts)) for url,port in zip(urls,ports)]
            assert answers[0]==answers[1],(label,answers)
            value=dict(label=label,**answers[0])
        grant_name=f'projects/alpha/accessGrants/{expected}' if expected else None
        assert value['reply']['status']==200,(label,value)
        assert value['reply']['body'].get('appliedAccessGrant')==grant_name,(label,value)
        assert value['audit'][0]['response'].get('appliedAccessGrant')==grant_name,(label,value)
        records.append(value)

    grant('jit-read')
    check('jit disabled')
    mutate("""UPDATE project SET setting=jsonb_set(setting,'{allowJustInTimeAccess}','true')
              WHERE resource_id='alpha' AND workspace='ws-a'""")
    check('jit matching read','jit-read')
    check('jit boundary whitespace','jit-read',statement=' \t'+stmt+'\n',rest=True)
    check('jit distinct text',statement=stmt.replace('17','18'))
    check('jit other caller',subject=USER)
    check('jit other target',name=SCOPED)
    check('jit different schema',schema='public')
    check('jit read cannot grant export',export=True)
    grant('jit-b',export=True)
    grant('jit-c',export=True)
    grant('jit-a',unmask=True)
    check('jit unmask first','jit-a')
    check('jit export tie','jit-c',export=True,format='XLSX',password='fixture-jit')
    check('jit explain with IAM','jit-a',explain=True)
    grant('jit-both',unmask=True,export=True)
    check('jit unmask export','jit-both',export=True,rest=True,format='SQL')
    grant('jit-schema',unmask=True,schema='public')
    grant('jit-scoped',target=SCOPED,unmask=True)
    check('jit scoped','jit-scoped',name=SCOPED,rest=True)
    check('jit scoped export',name=SCOPED,export=True)
    check('jit schema','jit-schema',schema='public')
    for key,options in [('z-expired',dict(expiry="'2020-01-01'::timestamptz")),
                        ('z-no-expiry',dict(expiry='NULL')),('z-container',dict(container='other')),
                        ('z-revoked',dict(status='REVOKED')),('z-pending',dict(status='PENDING')),
                        ('z-project',dict(project='other'))]:
        grant(key,unmask=True,export=True,**options)
    check('jit ignore ineligible','jit-both')
    mutate("UPDATE access_grant SET status='REVOKED' WHERE id IN ('jit-both','jit-a')")
    check('jit immediate revocation','jit-read')
    mutate("UPDATE access_grant SET status='REVOKED' WHERE id LIKE 'jit-%'")
    check('jit no active match')
    check('jit no export match',export=True)
    # A viewer can resolve the database, but has no SQL privileges.
    mutate("""UPDATE policy SET payload='{"bindings":[{"role":"roles/projectViewer","members":["users/b@example.com"]}]}'
              WHERE resource='projects/alpha' AND type='IAM'""")
    def denied(label,*,export=False,explain=False,statement=stmt,applied=None):
        opts=dict(export=True,format='CSV') if export else dict(explain=explain)
        answers=[invoke(url,port,statement=statement,subject=USER,**opts) for url,port in zip(urls,ports)]
        assert answers[0]==answers[1],(label,answers)
        value=answers[0]
        assert len(value['history'])==len(value['audit'])==1
        assert value['audit'][0]['severity']=='WARNING'
        assert value['history'][0][-1]['duration']=='0s'
        reply=value['reply']
        if export:
            assert reply['status']==403 and reply['body']['code']=='permission_denied'
        else:
            assert reply['status']==200
            row,=reply['body']['results']
            assert 'rows' not in row and row['error']==value['history'][0][-1]['error']
            assert row['permissionDenied']['requiredPermissions']==['bb.sql.explain' if explain else 'bb.sql.select']
            assert reply['body'].get('appliedAccessGrant')==applied
        records.append(dict(label=label,**value))

    structured="""SELECT '{"key":1}'::jsonb AS doc, '192.0.2.5'::inet AS addr;"""
    octets=r"SELECT '\x00ff'::bytea AS payload;"
    grant('viewer-octets',creator=USER,statement=octets,export=True)
    check('bytes read','viewer-octets',subject=USER,statement=octets)
    check('bytes export','viewer-octets',subject=USER,statement=octets,export=True)
    denied('changed bytes',statement=octets.replace('00ff','00fe'))
    denied('changed bytes export',statement=octets.replace('00ff','01ff'),export=True)
    temporal="SELECT '2025-11-02T05:59:59.999999Z'::timestamp(3) with time zone AS stamp;"
    grant('viewer-precision',creator=USER,statement=temporal,export=True)
    check('precision read','viewer-precision',subject=USER,statement=temporal)
    check('precision export','viewer-precision',subject=USER,statement=temporal,export=True)
    denied('changed scale',statement=temporal.replace('(3)','(6)'))
    denied('changed instant',statement=temporal.replace('05:59','06:59'),export=True)
    grant('viewer-structured',creator=USER,statement=structured,export=True)
    check('structured read','viewer-structured',subject=USER,statement=structured)
    check('structured export','viewer-structured',subject=USER,statement=structured,export=True)
    denied('changed document',statement=structured.replace(':1',':2'))
    denied('changed address',statement=structured.replace('192.0.2.5','192.0.2.6'),export=True)
    typed='SELECT 7::smallint AS n;'
    grant('viewer-type',creator=USER,statement=typed,export=True)
    check('typed read','viewer-type',subject=USER,statement=typed)
    check('typed export','viewer-type',subject=USER,statement=typed,export=True)
    denied('changed cast',statement=typed.replace('smallint','bigint'))
    denied('changed cast export',statement=typed.replace('smallint','integer'),export=True)
    page='SELECT 3 AS n UNION ALL SELECT 4 ORDER BY 1 DESC LIMIT 1 OFFSET 0;'
    grant('viewer-page',creator=USER,statement=page,export=True)
    check('page read','viewer-page',subject=USER,statement=page)
    check('page export','viewer-page',subject=USER,statement=page,export=True)
    denied('changed offset',statement=page.replace('OFFSET 0','OFFSET 1'))
    denied('changed sort',statement=page.replace('DESC','ASC'),export=True)
    denied('viewer without grant')
    denied('viewer export without grant',export=True)
    grant('viewer-read',creator=USER)
    check('viewer granted read','viewer-read',subject=USER)
    denied('viewer wrong statement',statement='SELECT 18 AS granted;')
    denied('viewer explain denied',explain=True,applied='projects/alpha/accessGrants/viewer-read')
    denied('viewer read grant only',export=True)
    grant('viewer-writeout',creator=USER,export=True)
    check('viewer granted export','viewer-writeout',subject=USER,export=True)
    mutate("UPDATE access_grant SET status='REVOKED' WHERE id LIKE 'viewer-%'")
    denied('viewer revoked')
    denied('viewer revoked export',export=True)
    grant('jit-web',statement='SELECT 81 AS web_grant;',export=True)
    return records


DOCUMENTS = ("""SELECT '{"z":2, "a":"O''Brien; Hà Nội"}'::json AS original, """
             """'{"z":2, "a":[true,null]}'::jsonb AS normalized, 'null'::jsonb AS scalar """
             """UNION ALL SELECT NULL::json, NULL::jsonb, 'false'::jsonb;""")
ADDRESSES = ("SELECT '192.0.2.18/24'::inet AS host_ip, '2001:db8::/32'::cidr AS subnet, "
             "'02:AA:bb:00:11:FF'::macaddr AS mac UNION ALL SELECT '2001:db8::1'::inet, "
             "'192.0.2.0/24'::cidr, NULL::macaddr ORDER BY 1;")


OCTETS = (r"SELECT '\x00ff4127'::bytea AS payload, ''::bytea AS empty_bytes, 'O''Brien'::bytea AS txt "
          "UNION ALL SELECT NULL::bytea, '雪'::bytea, NULL::bytea;")
BITS = ("SELECT '10110'::varbit AS flags, '1'::bit AS active, NULL::varbit AS missing "
        "UNION ALL SELECT '01'::varbit, '0'::bit, '111'::varbit;")


ZONED = ("SELECT '2025-11-02T05:30:00.012300Z'::timestamptz AS local_time, NULL::timestamptz AS optional_time "
         "UNION ALL SELECT '2025-11-02 01:30:00-05:00'::timestamptz, '2025-02-28T00:00:00+05:45'::timestamptz;")


SCALED = ("SELECT '1969-12-31 23:59:59'::timestamp(0) without time zone AS whole, '2024-02-29 12:34:56.12'::timestamp(3) AS millis, "
          "'2025-11-02T05:59:59.999999Z'::timestamp(2) WITH TIME ZONE AS transition, '01:02:03.789'::time(1) without time zone AS clock_value "
          "UNION ALL SELECT NULL::timestamp(0), '2024-12-31 23:59:59.999999'::timestamp(3), "
          "'2025-11-02T05:30:00Z'::timestamp(2) WITH TIME ZONE, NULL::time(1);")
MIXED_SCALES = ("SELECT '2000-01-01 01:23:45.6'::timestamp(1) AS ts "
                "UNION ALL SELECT '2000-01-01 01:23:45.6789'::timestamp(4);")


def structured_cases(urls,ports):
    records=[]
    for label,statement in [('documents',DOCUMENTS),('addresses',ADDRESSES),('octets',OCTETS),('bit strings',BITS),('zoned',ZONED),
                            ('scaled',SCALED),('mixed precision',MIXED_SCALES)]:
        for rest in (False,True):
            opts=dict(statement=statement,name=SCOPED if rest else NAME,rest=rest,limit=int(rest))
            answers=[checked(invoke(url,port,**opts),1 if rest else 2) for url,port in zip(urls,ports)]
            assert answers[0]==answers[1] and answers[0]['reply']['status']==200,(label,answers)
            records.append(dict(label=label+(' REST' if rest else ''),**answers[0]))
        for fmt in ('CSV','JSON','SQL','XLSX'):
            record=compare_export(fmt+' '+label,urls,ports,format=fmt,statement=statement)
            assert record['reply']['status']==200,record
            records.append(record)
    return records


def exercise(root, go, rust, source,structured_only=False):
    with ExitStack() as stack:
        numbers = []
        for side in ('reference', 'candidate'):
            path = root / side
            path.mkdir()
            numbers.append(stack.enter_context(target(path)))
            sql(f'postgresql://preview@/alpha?host={path}&port={numbers[-1]}',
                "ALTER DATABASE alpha SET timezone='America/New_York'")
        urls, g, r = stack.enter_context(servers(root, go, rust, prefix='sql-query'))
        prepare(urls,numbers)
        for url in urls:
            seed_policy(url,'FREE')
        records = structured_cases(urls,[g,r])
        files={row['label']:row['reply']['body']['files'][1][1] for row in records if row['label'].startswith('export ')}
        times=json.loads(files['export JSON zoned'])
        assert [v['local_time'] for v in times]==['2025-11-02T01:30:00.0123-04:00','2025-11-02T01:30:00-05:00'],times
        output=sql(f'postgresql://preview@/alpha?host={root}/candidate&port={numbers[1]}',f"""BEGIN;
            CREATE TEMP TABLE "<table_name>" (payload bytea,empty_bytes bytea,txt bytea);
            {files['export SQL octets']}
            SELECT json_agg(json_build_array(encode(payload,'hex'),encode(empty_bytes,'hex'),convert_from(txt,'UTF8'))
                ORDER BY payload NULLS LAST) FROM "<table_name>";
            ROLLBACK;""")
        assert json.loads(output)==[['00ff4127','',"O'Brien"],[None,'雪'.encode().hex(),None]],output
        if structured_only:
            return records,[]
        records.extend(compare_export(label,urls,[g,r],**opts) for label,opts in export_cases())
        check_downloads(records,f'postgresql://preview@/alpha?host={root}/candidate&port={numbers[1]}')
        reader=root/'zip-read'
        subprocess.run(['go','build','-mod=readonly','-o',reader,
                        Path(__file__).resolve().parent/'fixtures/zip-read/main.go'],cwd=source,check=True)
        for fmt in ('CSV','JSON','SQL','XLSX'):
            for kind,stmt in [('short','SELECT 7;'),('batch',MIXED+' SELECT 8 AS id;')]:
                opts=dict(reader=reader,format=fmt,password='synthetic-mật-khẩu',statement=stmt,
                          rest=kind=='batch',destination='DOWNLOAD',limit=2)
                record=compare_export(fmt+' encrypted '+kind,urls,[g,r],**opts)
                assert record['reply']['status']==200
                assert len(record['reply']['body']['files'])==(2 if kind=='short' else 4)
                records.append(record)
        for label,opts,status in [('forbidden',dict(name='instances/shared/databases/zulu',subject=USER),403),
                                  ('missing',dict(name='instances/shared/databases/absent'),404)]:
            record=compare_export('encrypted '+label,urls,[g,r],reader=reader,password='synthetic-secret',**opts)
            assert record['reply']['status']==status and not record['history']
            records.append(record)
        for opts in [dict(password='synthetic-secret',destination='SHAREPOINT'),dict(admin=True),dict(destination='SHAREPOINT'),
                     dict(statement='SELECT 1; DELETE FROM demo;')]:
            blocked=invoke(urls[1],r,export=True,format='CSV',**opts)
            assert blocked['reply']['body'].get('code')=='unimplemented',blocked
            assert not blocked['history'] and len(blocked['audit'])==1
            assert 'synthetic-secret' not in json.dumps(blocked)
        for label,statement,limit,count in [
                ('ordered',MIXED[:-1]+' ORDER BY 3 ASC NULLS FIRST, 1 DESC;',0,3),
                ('ordered cap',MIXED[:-1]+' ORDER BY 1 DESC LIMIT 50 OFFSET 1;',1,1),
                ('offset only',MIXED[:-1]+' OFFSET 1;',1,1),
                ('past page',MIXED[:-1]+' LIMIT 8 OFFSET 3;',1,0),
                ('quoted page',"SELECT ' LIMIT 9 OFFSET 2' AS n ORDER BY 1;",1,1),
                ('typed',TYPED_SET,0,2),
                ('typed page',TYPED_SET,1,1),
                ('typed batch',TYPED+"; SELECT '::uuid'::text, NULL::int4;",0,1),
                ('typed aliases','SELECT 0::int2, 12::int4, -29::int8, NULL::varchar;',0,1),
                ('mixed',MIXED,0,3),
                ('mixed cap',MIXED,2,2),
                ('mixed SQL cap',MIXED[:-1]+' LIMIT 1;',2,1),
                ('nullable',"SELECT NULL AS a, NULL AS b UNION ALL SELECT 8, 'Hà Nội';",0,2),
                ('numeric','SELECT 1 AS n UNION ALL SELECT -3.50;',0,2),
                ('two sets',"SELECT 1, TRUE UNION ALL SELECT 2, NULL; SELECT 'a' UNION ALL SELECT 'b';",0,2),
                ('no cap','SELECT 3 UNION ALL SELECT 5',0,2),
                ('request cap','SELECT 3 UNION ALL SELECT 5;',1,1),
                ('SQL smaller','SELECT 3 UNION ALL SELECT 5 LIMIT 1;',3,1),
                ('SQL larger','SELECT 3 UNION ALL SELECT 5 limit 20;',1,1),
                ('empty','SELECT 3 LIMIT 0;',2,0),
                ('quoted limit',"SELECT ' LIMIT 1';",2,1),
                ('spacing','SELECT 3  ;',2,1)]:
            answers = [checked(invoke(url,port,statement=statement,limit=limit),count)
                       for url,port in zip(urls,[g,r])]
            assert answers[0]==answers[1] and answers[0]['reply']['status']==200,(label,answers)
            records.append(dict(label=label, **answers[0]))
        for label, options in cases():
            answers = [checked(invoke(url, port, **options)) for url, port in zip(urls, [g,r])]
            assert answers[0] == answers[1], (label, answers)
            if options.get('explain') and answers[0]['reply']['status']==200:
                for result in answers[0]['reply']['body']['results']:
                    assert result['queryPlan']['format'] in ('TEXT','JSON','XML','YAML')
                    assert not result['queryPlan'].get('executed') and 'masked' not in result
            records.append(dict(label=label, **answers[0]))
        for label, statement in [('unknown cast','SELECT NULL::custom;'),
                                 ('cast batch',"SELECT 1; SELECT 't'::regclass;"),
                                 ('cast expression','SELECT 1::integer + 1;'),
                                 ('invalid document batch',"SELECT 1; SELECT '{oops}'::jsonb;"),
                                 ('odd hex',r"SELECT 1; SELECT '\x1'::bytea;"),
                                 ('binary escape in text',r"SELECT '\x11'::text;"),
                                 ('ambiguous timestamp',"SELECT '2025-11-02 01:30:00'::timestamptz;"),
                                 ('invalid bits',"SELECT '2011'::varbit;"),
                                 ('invalid network',"SELECT '192.0.2.1/24'::cidr;"),
                                 ('invalid hardware address',"SELECT 'bad'::macaddr;"),
                                 ('invalid plain JSON sort',"SELECT '{}'::json ORDER BY 1;"),
                                 ('invalid date',"SELECT '2023-02-29'::date;"),
                                 ('cast table','SELECT 1::int FROM accounts;'),
                                 ('invalid key','SELECT 1 ORDER BY 2;'),
                                 ('unsafe order','SELECT 1 ORDER BY random();'),
                                 ('offset write','SELECT 1 OFFSET 1; DELETE FROM accounts;'),
                                 ('relation', 'SELECT * FROM accounts;'),
                                 ('union table','SELECT 1 UNION ALL SELECT id FROM accounts;'),
                                 ('inconsistent width','SELECT 1 UNION ALL SELECT 1, 2;'),
                                 ('union write','SELECT 1 UNION ALL SELECT 2; DELETE FROM accounts;'),
                                 ('partial batch', 'SELECT 42; UPDATE accounts SET x=2;'),
                                 ('oversized batch', 'SELECT 1;'*33)]:
            blocked = invoke(urls[1],r,statement=statement)
            assert blocked['reply']['body'].get('code')=='unimplemented', (label,blocked)
            assert not blocked['history'] and len(blocked['audit'])==1
        for statement in ['SELECT -32768::smallint;', 'SELECT 1; SELECT -2147483648::integer; SELECT 2;']:
            # The cast binds before unary minus. Compare diagnostics with
            # the same PostgreSQL build, including routine and source line.
            answers=[]
            for url,port in zip(urls,[g,r]):
                answer=invoke(url,port,statement=statement)
                results=answer['reply']['body']['results']
                assert len(results)==(1 if 'smallint' in statement else 2)
                assert results[-1]['postgresError']['code']=='22003'
                assert 'rows' not in results[-1]
                logged=answer['audit'][0]['response']['results']
                for entry,result in zip(logged,results,strict=True):
                    latency=result.pop('latency')
                    assert latency==entry.pop('latency') and re.fullmatch(r'\d+(?:\.\d{1,9})?s',latency)
                assert re.fullmatch(r'\d+(?:\.\d{1,9})?s',answer['history'][0][-1].pop('duration'))
                answers.append(answer)
            assert answers[0]==answers[1],answers
            records.append(dict(label='range '+statement,**answers[0]))
            failure=compare_export('range '+statement,urls,[g,r],statement=statement)
            assert failure['reply']['status']==500 and '22003' in failure['reply']['body']['message']
            records.append(failure)
        records.extend(grant_cases(urls,[g,r],reader))
        web = json.loads(subprocess.check_output(['node', Path(__file__).parent/'connect-web-client/sql-query.mjs',
            f'http://127.0.0.1:{g}', f'http://127.0.0.1:{r}', auth_descriptor(source,'go',root)],
            input=jwt(OWNER), text=True))
        assert len(web)==60
        return records,web


def concurrent_limits(url, port, cap):
    statements = [' UNION ALL '.join(f'SELECT {i+offset}' for i in range(12)) for offset in (1,21)]
    sql(url,'DELETE FROM audit_log; DELETE FROM query_history')
    headers = {'Authorization':'Bearer '+jwt(OWNER)}
    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [pool.submit(call,port,dict(name=NAME,statement=stmt,limit=n),'',METHOD,headers)
                    for stmt,n in zip(statements,[1,50])]
        replies = [request.result() for request in requests]
    history = json.loads(sql(url,"""SELECT json_agg(json_build_array(creator,project,database,
        statement,type,payload)) FROM query_history"""))
    audit = snapshot(url)['audit']
    assert len(history)==len(audit)==2
    observations = []
    for stmt,reply,count in zip(statements,replies,[1,cap]):
        assert reply['status']==200,reply
        observations.append(checked(dict(reply=reply,
            history=[row for row in history if row[3]==stmt],
            audit=[row for row in audit if row['request']['statement']==stmt]),count))
    return observations


JIT_RESTART=' UNION ALL '.join(f'SELECT {i+20}' for i in range(12))
JIT_READER='instances/reader/databases/alpha'


def seed_restart_grant(url):
    payload=dict(targets=[JIT_READER],query=JIT_RESTART,queryHash=hashlib.sha256(JIT_RESTART.encode()).hexdigest(),
                 unmask=True,export=True)
    sql(url,f"""UPDATE project SET setting=jsonb_set(setting,'{{allowJustInTimeAccess}}','true')
                  WHERE workspace='ws-a' AND resource_id='alpha';
                INSERT INTO access_grant(id,project,creator,status,expire_time,payload)
                VALUES ('after-restart','alpha','{OWNER}','ACTIVE','2099-01-01',$g${json.dumps(payload)}$g$)""")


def restart_with_policy(plan, path, go, rust, key, urls, records):
    # Reopen the same stores with policy rows installed while both processes are down.
    for url in urls:
        seed_policy(url,plan)
        sql(url,"""UPDATE instance SET metadata=jsonb_set(
            jsonb_set(metadata,'{dataSources,0,username}','"preview"'),
            '{dataSources,2,username}','"unused_reader"') WHERE resource_id='multiple'""")
    opts = dict(prefix='sql-policy-'+plan,extra_env={'BB_TEST_PUBLIC_KEY':str(key)})
    with app(go,urls[0],path,go=True,go_args=['--ha'],**opts) as g, app(rust,urls[1],path,**opts) as r:
        records.extend(policy_cases(plan,urls,[g,r]))
        for active in (True,False):
            if not active:
                for url in urls:
                    sql(url,"UPDATE access_grant SET status='REVOKED' WHERE id='after-restart'")
            count=9 if plan=='ENTERPRISE' else 4
            pair=[checked(invoke(url,port,name=JIT_READER,statement=JIT_RESTART),count)
                  for url,port in zip(urls,[g,r])]
            assert pair[0]==pair[1],(plan,active,pair)
            expected='projects/alpha/accessGrants/after-restart' if active else None
            assert pair[0]['reply']['body'].get('appliedAccessGrant')==expected
            records.append(dict(label=f'{plan} restart grant active {active}',**pair[0]))
            archive=compare_export(f'{plan} restart grant active {active}',urls,[g,r],
                                   name=JIT_READER,statement=JIT_RESTART,format='JSON')
            assert archive['reply']['body'].get('appliedAccessGrant')==expected
            records.append(archive)
        query=' UNION ALL '.join(f'SELECT {i}' for i in range(12))
        for fmt in ('SQL','XLSX'):
            record=compare_export(plan+' limited '+fmt,urls,[g,r],name='instances/reader/databases/alpha',
                                  statement=query,format=fmt)
            assert record['reply']['status']==200
            records.append(record)
        for label,opts in [('reader',dict(name='instances/reader/databases/alpha',statement=query,format='JSON')),
                           ('admin',dict(name='instances/multiple/databases/alpha',dataSourceId='admin'))]:
            record=compare_export(plan+' '+label,urls,[g,r],**opts)
            assert record['reply']['status']==(403 if plan=='TEAM' and label=='admin' else 200)
            records.append(record)
        pairs = [concurrent_limits(url,port,9 if plan=='ENTERPRISE' else 4)
                 for url,port in zip(urls,[g,r])]
        assert pairs[0]==pairs[1],pairs
        for idx,record in enumerate(pairs[0]):
            records.append(dict(label=f'{plan} concurrent {idx}',**record))


def licensed_routes(root, source):
    from verify_workspace_rotate import licensed_pair
    go,rust,key,plans=licensed_pair(source,root,plans=True)
    records=[]
    with ExitStack() as stack:
        numbers=[]
        for side in ('reference','candidate'):
            path=root/side
            path.mkdir()
            numbers.append(stack.enter_context(target(path)))
            sql(f'postgresql://preview@/alpha?host={path}&port={numbers[-1]}',
                "ALTER DATABASE alpha SET timezone='America/New_York'")
        for plan in ('TEAM','ENTERPRISE'):
            path=root/plan
            path.mkdir()
            def restart(urls):
                restart_with_policy(plan,path,go,rust,key,urls,records)

            with servers(path,go,rust,after_stop=restart,fixture_env={'BB_TEST_PUBLIC_KEY':str(key)},
                         prefix='sql-reader-'+plan) as (urls,g,r):
                prepare(urls,numbers)
                for url in urls:
                    seed_restart_grant(url)
                    # Break the admin credentials. A successful read must use the chosen reader.
                    sql(url,"""UPDATE setting SET value=jsonb_build_object('license','"""+plans[plan]+"""')
                        WHERE workspace='ws-a' AND name='SYSTEM';
                        UPDATE instance SET metadata=jsonb_set(metadata,'{dataSources,0,username}','"unused_admin"')
                        WHERE resource_id IN ('reader','multiple');
                        UPDATE instance SET metadata=jsonb_set(metadata,'{dataSources,1,username}','"unused_reader"')
                        WHERE resource_id='multiple'""")
                for label,instance,opts,status in [
                    ('automatic','reader',{},200),
                    ('explain','reader',dict(explain=True,queryOption=dict(explainFormat='JSON')),200),
                    ('columns','reader',dict(statement='SELECT 1 AS id, TRUE, NULL;'),200),
                    ('explicit','reader',dict(dataSourceId='reader-1',rest=True),200),
                    ('multiple','multiple',dict(dataSourceId='reader-2'),200),
                    ('ambiguous','multiple',{},400),
                    ('admin','reader',dict(dataSourceId='admin'),403),
                    ('unknown','multiple',dict(dataSourceId='unknown'),404)]:
                    name=f'instances/{instance}/databases/alpha'
                    answers=[checked(invoke(url,port,name=name,**opts)) for url,port in zip(urls,[g,r])]
                    assert answers[0]==answers[1] and answers[0]['reply']['status']==status,(label,plan,answers)
                    records.append(dict(label=plan+' '+label,**answers[0]))
    return records


def main():
    parser = argparse.ArgumentParser()
    for key in ('source','binary','go-binary'):
        parser.add_argument('--'+key, type=Path, required=True)
    parser.add_argument('--structured-only',action='store_true')
    args = parser.parse_args()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN],cwd=args.source,check=True)
    with tempfile.TemporaryDirectory(prefix='bb-query-') as tmp:
        cases_run,web = exercise(Path(tmp), args.go_binary.resolve(), args.binary.resolve(),args.source.resolve(),args.structured_only)
        if args.structured_only:
            print(dict(source=PIN,cases=len(cases_run),web_calls=0,scope='structured-only',status='passed'))
            return
        licensed = Path(tmp)/'licensed'
        licensed.mkdir()
        cases_run.extend(licensed_routes(licensed,args.source.resolve()))
    summary = dict(source=PIN,cases=len(cases_run),web_calls=len(web),rust_guards=26,status='passed',services_cleaned=True)
    Path('benchmarks/results/sql-query-cases.json').write_text(
        json.dumps(dict(summary=summary,cases=cases_run,web=web),indent=2)+'\n')
    print(summary)


if __name__=='__main__':
    main()
