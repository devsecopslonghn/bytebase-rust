import { createClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { createFileRegistry, fromBinary } from "@bufbuild/protobuf";
import { FileDescriptorSetSchema } from "@bufbuild/protobuf/wkt";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
const token=readFileSync(0,"utf8");
const [goUrl,rustUrl,descriptor,engine]=process.argv.slice(2);
const descriptors=fromBinary(FileDescriptorSetSchema,readFileSync(descriptor));
const files=new Map(descriptors.file.map(f=>[f.name,f]));
// FileDescriptorSet registry construction requires dependencies before importing files.
const seen=new Set(), ordered=[];
function visit(name) {
  if(seen.has(name))return;
  const file=files.get(name);assert.ok(file,name);seen.add(name);
  for(const dependency of file.dependency)visit(dependency);
  ordered.push(file);
}
for(const file of descriptors.file)visit(file.name);
descriptors.file=ordered;
const registry=createFileRegistry(descriptors);
const service=registry.getService("bytebase.v1.SQLService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    if(engine==="REDIS"){
      const name="projects/alpha/instances/local/databases/1";
      const [result]=(await client.query({name,statement:"GET fixture"},opts)).results;
      assert.equal(result.rowsCount,1n);
      const row=result.rows[0].values.map(v=>[v.kind.case,String(v.kind.value)]);
      assert.deepEqual(row,[["int32Value","1"],["stringValue","synthetic"]]);
      records.push({backend,binary,name,columns:result.columnNames,types:result.columnTypeNames,row});
      const [fields]=(await client.query({name,statement:"HMGET hash city absent empty city"},opts)).results;
      assert.equal(fields.rowsCount,4n);
      assert.deepEqual(fields.rows.map(r=>r.values[1].kind.case),["stringValue","nullValue","stringValue","stringValue"]);
      assert.deepEqual(fields.rows.map(r=>r.values[1].kind.value),["Đà Nẵng",0,"","Đà Nẵng"]);
      records.push({backend,binary,name,columns:fields.columnNames,types:fields.columnTypeNames,fields:4});
      const [quoted]=(await client.query({name,statement:"HMGET hash 'họ tên' 'two words' ''"},opts)).results;
      assert.deepEqual(quoted.rows.map(r=>r.values[1].kind.value),["Nguyễn An","space","blank"]);
      records.push({backend,binary,name,quoted:true});
      const [window,rank,expiry]=(await client.query({name,statement:"ZREVRANGE scores 0 3\nZRANK scores absent\nTTL fixture"},opts)).results;
      const ordered=window.rows.map(row=>row.values.map(v=>v.kind.value));
      assert.deepEqual(ordered,[[1,"two"],[2,"one"]]);
      assert.equal(rank.rows[0].values[1].kind.case,"nullValue");
      assert.equal(expiry.rows[0].values[1].kind.value,"-1");
      records.push({backend,binary,name,ordered});
      const download=await client.export({name,statement:"HMGET hash city absent empty",format:2},opts);
      assert.ok(Buffer.from(download.content).includes("local/1/statement-1.result.json"));
      records.push({backend,binary,name,json:true});
      continue;
    }
    if(engine==="MYSQL" || engine==="MARIADB"){
      const name="projects/alpha/instances/local/databases/alpha";
      const statement="SELECT 9007199254740993 AS id, 2.50 AS amount, 'Hà Nội' AS city;";
      const reply=await client.query({name,statement},opts);
      const [result]=reply.results;
      assert.equal(result.rowsCount,1n);
      const row=result.rows[0].values.map(v=>[v.kind.case,String(v.kind.value)]);
      assert.deepEqual(row,[["int64Value","9007199254740993"],["stringValue","2.50"],["stringValue","Hà Nội"]]);
      records.push({backend,binary,name,columns:result.columnNames,types:result.columnTypeNames,row});
      const file=await client.export({name,statement,format:1},opts);
      assert.ok(Buffer.from(file.content).includes("local/alpha/statement-1.result.csv"));
      records.push({backend,binary,csv:true});
      for(const explainFormat of [1,2]){
        const [plan]=(await client.query({name,statement:"SELECT 42;",explain:true,queryOption:{explainFormat}},opts)).results;
        assert.equal(plan.queryPlan.format,explainFormat===2?2:(engine==="MARIADB"?1:0));
        assert.equal(plan.queryPlan.executed,false);
        assert.equal(plan.rowsCount,1n);
        assert.equal(plan.statement,explainFormat===2?"EXPLAIN FORMAT=JSON SELECT 42;":"EXPLAIN SELECT 42;");
        records.push({backend,binary,plan:plan.statement,types:plan.columnTypeNames});
      }
      const [bytes]=(await client.query({name,statement:"SELECT X'00ff' AS raw_data, CAST('A' AS BINARY(3)) AS padded;"},opts)).results;
      const raw=bytes.rows[0].values.map(({kind})=>[kind.case,Array.from(kind.value)]);
      assert.deepEqual(raw,[["bytesValue",[0,255]],["bytesValue",[65,0,0]]]);
      records.push({backend,binary,raw,types:bytes.columnTypeNames});
      const castSQL="SELECT CAST(9007199254740993 AS UNSIGNED), CAST('1969-12-31 23:59:59.0123' AS DATETIME(6)), CAST(-4.20 AS DECIMAL(12,4)), CAST('2000-02-29 01:02:03.120' AS DATETIME(3)), CAST('1970-01-01 00:00:00' AS DATETIME);";
      const [cast]=(await client.query({name,statement:castSQL},opts)).results;
      const [id,stamp,amount,millis,whole]=cast.rows[0].values;
      assert.deepEqual([millis.kind.value.accuracy,millis.kind.value.googleTimestamp.nanos,whole.kind.value.accuracy],[3,120000000,0]);
      assert.equal(id.kind.case,"uint64Value");
      assert.equal(id.kind.value,9007199254740993n);
      assert.equal(stamp.kind.value.accuracy,6);
      assert.equal(stamp.kind.value.googleTimestamp.seconds,-1n);
      assert.equal(stamp.kind.value.googleTimestamp.nanos,12300000);
      assert.equal(amount.kind.value,"-4.2000");
      records.push({backend,binary,types:cast.columnTypeNames,amount:amount.kind.value});
      const pageSQL="SELECT 9007199254740993 AS id, 'Hà Nội' AS city UNION ALL SELECT 7, NULL UNION ALL SELECT 2, 'last' ORDER BY 1 DESC LIMIT 8 OFFSET 1;";
      const [page]=(await client.query({name,statement:pageSQL,limit:2},opts)).results;
      assert.equal(page.rowsCount,2n);
      assert.deepEqual(page.rows.map(r=>r.values[0].kind.value),[7n,2n]);
      assert.equal(page.rows[0].values[1].kind.case,"nullValue");
      assert.equal(page.rows[1].values[1].kind.value,"last");
      records.push({backend,binary,statement:page.statement,types:page.columnTypeNames});
      continue;
    }
    const archive=await client.export({name:"instances/shared/databases/alpha",statement:"SELECT 7 AS id;",format:1},opts);
    assert.equal(archive.uri,"");
    assert.deepEqual(Array.from(archive.content.slice(0,4)),[80,75,3,4]);
    assert.ok(Buffer.from(archive.content).includes("shared/alpha/statement-1.result.csv"));
    records.push({backend,binary,csv:true});
    const encrypted=await client.export({name:"instances/shared/databases/alpha",statement:"SELECT 7 AS id;",format:1,password:"fixture-web"},opts);
    const bytes=Buffer.from(encrypted.content);
    assert.equal(encrypted.uri,"");
    assert.equal(bytes.readUInt16LE(6)&1,1);
    assert.equal(bytes.readUInt16LE(8),99);
    assert.ok(bytes.includes(Buffer.from("0199070002004145030800","hex")));
    assert.ok(bytes.includes("shared/alpha/statement-1.result.csv"));
    records.push({backend,binary,encrypted:true});
    const grantInput={name:"instances/shared/databases/alpha",statement:"SELECT 81 AS web_grant;"};
    const applied="projects/alpha/accessGrants/jit-web";
    const readGrant=await client.query(grantInput,opts);
    assert.equal(readGrant.appliedAccessGrant,applied);
    records.push({backend,binary,queryGrant:readGrant.appliedAccessGrant});
    const exportGrant=await client.export({...grantInput,format:1},opts);
    assert.equal(exportGrant.appliedAccessGrant,applied);
    records.push({backend,binary,exportGrant:exportGrant.appliedAccessGrant});
    for(const [format,ext] of [[3,"sql"],[4,"xlsx"]]){
      const result=await client.export({name:"instances/shared/databases/alpha",statement:"SELECT 7 AS id;",format},opts);
      assert.equal(result.uri,"");
      assert.ok(Buffer.from(result.content).includes("shared/alpha/statement-1.result."+ext));
      records.push({backend,binary,ext});
    }
    const capped=await client.query({name:"instances/shared/databases/alpha",statement:"SELECT 7 UNION ALL SELECT 8 LIMIT 9;",limit:1},opts);
    const [page]=capped.results;
    assert.equal(page.rows.length,1);
    assert.equal(page.rowsCount,1n);
    assert.equal(page.rows[0].values[0].kind.value,7n);
    records.push({backend,binary,limited:page.statement});
    const typed=await client.query({name:"instances/shared/databases/alpha",statement:"SELECT -32767::smallint, 9007199254740993::bigint, '2024-02-29'::date, 'Hà Nội'::varchar, -3.50::numeric, 0.1::real, '1969-12-31 23:59:59.0123'::timestamp;"},opts);
    const [scalar]=typed.results;
    assert.deepEqual(scalar.columnTypeNames,["INT2","INT8","DATE","VARCHAR","NUMERIC","FLOAT4","TIMESTAMP"]);
    assert.deepEqual(scalar.rows[0].values.slice(0,6).map(v=>v.kind.value),[-32767n,9007199254740993n,"2024-02-29","Hà Nội","-3.50",0.1]);
    const moment=scalar.rows[0].values[6].kind.value;
    assert.equal(moment.accuracy,6);
    assert.equal(moment.googleTimestamp.seconds,-1n);
    assert.equal(moment.googleTimestamp.nanos,12300000);
    records.push({backend,binary,typed:scalar.columnTypeNames});
    const sorted=await client.query({name:"instances/shared/databases/alpha",statement:"SELECT 2 AS n UNION ALL SELECT 3 UNION ALL SELECT 1 ORDER BY 1 DESC LIMIT 8 OFFSET 1;",limit:1},opts);
    const [window]=sorted.results;
    assert.equal(window.rowsCount,1n);
    assert.equal(window.rows[0].values[0].kind.value,2n);
    assert.match(window.statement,/LIMIT 1 OFFSET 1/);
    records.push({backend,binary,ordered:window.statement});
    const union=await client.query({name:"instances/shared/databases/alpha",statement:"SELECT 1 AS id, 'one' AS label UNION ALL SELECT 9007199254740993, 'two' UNION ALL SELECT 3, NULL;",limit:2},opts);
    const [set]=union.results;
    assert.equal(set.rowsCount,2n);
    assert.deepEqual(set.columnNames,["id","label"]);
    assert.equal(set.rows[1].values[0].kind.value,9007199254740993n);
    assert.equal(set.rows[1].values[1].kind.value,"two");
    records.push({backend,binary,columns:set.columnNames,types:set.columnTypeNames,sql:set.statement});
    const [octets]=(await client.query({name:"instances/shared/databases/alpha",
      statement:"SELECT '\\x00ff'::bytea AS payload, '101'::varbit AS flags, NULL::bytea AS missing, '2025-11-02T05:30:00Z'::timestamptz AS stamp, '2025-11-02T05:59:59.999999Z'::timestamptz(3) AS rounded, '1970-01-01 00:00:00'::timestamp(0) AS whole;"},opts)).results;
    const rounded=octets.rows[0].values[4].kind.value;
    assert.deepEqual([rounded.accuracy,rounded.zone,rounded.googleTimestamp.nanos],[3,"EST",0]);
    assert.equal(octets.rows[0].values[5].kind.value.accuracy,0);
    const stamp=octets.rows[0].values[3].kind;
    assert.deepEqual([stamp.case,stamp.value.offset,stamp.value.zone,stamp.value.accuracy],["timestampTzValue",-14400,"EDT",6]);
    const data=octets.rows[0].values.slice(0,3).map(({kind})=>[kind.case,kind.case==="bytesValue"?Array.from(kind.value):kind.value]);
    assert.deepEqual(data,[["bytesValue",[0,255]],["bytesValue",[49,48,49]],["nullValue",0]]);
    records.push({backend,binary,data,zone:stamp.value.zone,types:octets.columnTypeNames});
    const [structured]=(await client.query({name:"instances/shared/databases/alpha",
      statement:`SELECT '{"k":true}'::jsonb AS doc, '192.0.2.5'::inet AS addr, NULL::jsonb AS missing;`},opts)).results;
    const cells=structured.rows[0].values.map(v=>[v.kind.case,v.kind.value]);
    assert.deepEqual(cells,[["stringValue",'{"k": true}'],["stringValue","192.0.2.5"],["nullValue",0]]);
    records.push({backend,binary,cells,types:structured.columnTypeNames});
    const plan=await client.query({name:"instances/shared/databases/alpha",statement:"SELECT 42;",explain:true,queryOption:{explainFormat:2}},opts);
    const resultPlan=plan.results[0];
    assert.equal(resultPlan.queryPlan.format,2);
    assert.equal(resultPlan.queryPlan.executed,false);
    records.push({backend,binary,plan:resultPlan.rows[0].values[0].kind.value});
    for(const name of ["instances/shared/databases/alpha","projects/alpha/instances/local/databases/alpha"]){
      const res=await client.query({name,statement:"SELECT 42;",limit:100,schema:"public",queryOption:{}},opts);
      assert.equal(res.results.length,1);
      const [result]=res.results;
      assert.equal(result.error,"");
      assert.equal(result.rows.length,1);
      assert.equal(result.rowsCount,1n);
      assert.ok(result.latency);
      const row=result.rows[0].values.map(v=>[v.kind.case,String(v.kind.value)]);
      assert.equal(row[0][1],"42");
      records.push({backend,binary,name,columns:result.columnNames,types:result.columnTypeNames,row});
    }
  }
}
const replies=backend=>records.filter(r=>r.backend===backend).map(({backend,...data})=>data);
assert.deepEqual(replies("go"),replies("rust"));
console.log(JSON.stringify(records));
