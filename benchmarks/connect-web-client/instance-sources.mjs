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
const service=registry.getService("bytebase.v1.InstanceService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const name="instances/shared";
    const username=binary?"binary":"json";
    const result=await client.updateDataSource({name,dataSource:{id:"main",username},updateMask:{paths:["username"]}},opts);
    assert.equal(result.dataSources[0].username,username);
    assert.equal(result.dataSources[0].password,"");
    await assert.rejects(client.addDataSource({name,dataSource:{id:"reader",type:2}},opts),e=>e.code===7);
    await assert.rejects(client.removeDataSource({name,dataSource:{id:"main"}},opts),e=>e.code===3);
    for(const method of ["UpdateDataSource","AddDataSource","RemoveDataSource"])records.push({backend,binary,method});
  }
}
console.log(JSON.stringify(records));
