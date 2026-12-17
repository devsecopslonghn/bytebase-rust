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
const service=registry.getService("bytebase.v1.DatabaseCatalogService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const name="instances/shared/databases/demo/catalog";
    const catalog={name,schemas:[{name:"public",tables:[{name:"contacts",kind:{case:"columns",value:{columns:[{name:"value",semanticType:binary?"bb.phone":"bb.email"}]}}}]}]};
    const written=await client.updateDatabaseCatalog({catalog},opts);
    const read=await client.getDatabaseCatalog({name},opts);
    assert.deepEqual(read,written);
    assert.equal(read.schemas[0].tables[0].kind.value.columns[0].semanticType,binary?"bb.phone":"bb.email");
    records.push({backend,binary,method:"UpdateDatabaseCatalog",name});
    records.push({backend,binary,method:"GetDatabaseCatalog",name});
  }
}
console.log(JSON.stringify(records));
