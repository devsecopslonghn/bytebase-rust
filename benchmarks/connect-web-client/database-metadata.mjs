import { createClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { createFileRegistry, fromBinary } from "@bufbuild/protobuf";
import { FileDescriptorSetSchema } from "@bufbuild/protobuf/wkt";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
const token=readFileSync(0,"utf8");
const [goUrl,rustUrl,descriptor]=process.argv.slice(2);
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
const service=registry.getService("bytebase.v1.DatabaseService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const name="instances/shared/databases/demo/metadata";
    const result=await client.getDatabaseMetadata({name,filter:'schema == "public"',limit:1},opts);
    assert.equal(result.name,name);
    assert.equal(result.schemas.length,1);
    assert.equal(result.schemas[0].tables.length,1);
    assert.equal(result.schemas[0].tables[0].rowCount,42n);
    assert.equal(result.schemas[0].tables[0].columns[0].hasDefault,true);
    records.push({backend,binary,method:"GetDatabaseMetadata"});
    const source="instances/shared/databases/current";
    const targetMetadata={schemas:[{name:"public",tables:[{name:"reports",columns:[
      {name:"id",position:1,type:"integer"},{name:"note",position:2,type:"text",nullable:true}
    ]}]}]};
    const meta=await client.diffMetadata({name:source,targetMetadata},opts);
    assert.match(meta.diff,/ADD COLUMN/);
    const draft=structuredClone(targetMetadata);
    draft.schemas[0].tables[0].columns[0].default="3";
    const changed=await client.diffMetadata({name:source,targetMetadata:draft},opts);
    assert.equal(changed.diff,"ALTER TABLE public.reports ALTER COLUMN id SET DEFAULT 3;\n"+meta.diff);
    records.push({backend,binary,method:"DiffMetadata",diff:changed.diff});
    const typed=structuredClone(targetMetadata);
    typed.schemas[0].tables[0].columns[1]={name:"price",position:2,type:"numeric(12,2)",nullable:true};
    const typedMeta=await client.diffMetadata({name:source,targetMetadata:typed},opts);
    const typedSql=await client.diffSchema({name:source,target:{case:"schema",
      value:"CREATE TABLE public.reports (id integer NOT NULL, price decimal(12, 2));"}},opts);
    assert.equal(typedMeta.diff,"ALTER TABLE public.reports ADD COLUMN price numeric(12,2)");
    assert.equal(typedSql.diff,typedMeta.diff);
    for(const method of ["DiffMetadata","DiffSchema"])records.push({backend,binary,method,diff:typedMeta.diff});
    const synced=await client.diffSchema({name:"instances/shared/databases/synced",target:{case:"schema",
      value:"CREATE TABLE public.reports (id integer NOT NULL, price decimal(12, 2));"}},opts);
    assert.equal(synced.diff,typedSql.diff+';\nCOMMENT ON SCHEMA "public" IS NULL');
    records.push({backend,binary,method:"DiffSchema",diff:synced.diff});
    const history=await client.diffSchema({name:source,target:{case:"changelog",value:source+"/changelogs/after"}},opts);
    assert.equal(history.diff,meta.diff);
    for(const method of ["DiffMetadata","DiffSchema"])records.push({backend,binary,method,diff:meta.diff});
  }
}
console.log(JSON.stringify(records));
