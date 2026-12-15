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
    const mysql="instances/inno/databases/demo";
    const table=await client.getSchemaString({name:mysql+"/schemaString",type:3,object:"ledger"},opts);
    assert.match(table.schemaString,/GENERATED ALWAYS AS/);
    assert.match(table.schemaString,/AUTO_INCREMENT/);
    records.push({backend,binary,table:table.schemaString});
    for (const format of [1,2]) {
      const download=await client.getDatabaseSDLSchema({name:mysql+"/sdlSchema",format},opts);
      if (format===1) {
        assert.match(new TextDecoder().decode(download.schema),/CREATE TABLE `ledger`/);
      } else {
        assert.ok(Buffer.from(download.schema).includes("tables/ledger.sql"));
      }
      records.push({backend,binary,format,contentType:download.contentType});
    }
    const db="projects/alpha/instances/local/databases/demo";
    const ddl=await client.getSchemaString({name:db+"/schemaString",type:3,schema:"public",object:"item"},opts);
    assert.match(ddl.schemaString,/PRIMARY KEY/);
    assert.match(ddl.schemaString,/DEFERRABLE INITIALLY DEFERRED/);
    assert.match(ddl.schemaString,/label DESC NULLS LAST, tenant NULLS FIRST/);
    records.push({backend,binary,ddl:ddl.schemaString});
    const preview=await client.getSchemaString({name:db+"/schemaString",metadata:{
      name:db,schemas:[{name:"public",tables:[{name:"proposal",columns:[
        {name:"id",position:1,type:"integer",default:"5"},
        {name:"label",position:2,type:"text",nullable:true}
      ]}]}]}},opts);
    assert.match(preview.schemaString,/"proposal"/);
    assert.doesNotMatch(preview.schemaString,/item_pk/);
    records.push({backend,binary,preview:preview.schemaString});
    const result=await client.getDatabaseSDLSchema({name:db+"/sdlSchema",format:1},opts);
    const text=new TextDecoder().decode(result.schema);
    assert.match(text,/CREATE TABLE/);
    records.push({backend,binary,text,type:result.contentType});
  }
}
const replies=backend=>records.filter(r=>r.backend===backend).map(({backend,...data})=>data);
assert.deepEqual(replies("go"),replies("rust"));
console.log(JSON.stringify(records));
