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
const service=registry.getService("bytebase.v1.SavedQueryService");
const records=[];
const resource="projects/alpha/savedQueries/own";
for(const binary of [false,true]){
  let expected;
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const current=await client.getSavedQueryPolicy({resource},opts);
    const bindings=binary?[]:[{level:1,members:["user:a@example.com"]}];
    const policy=await client.setSavedQueryPolicy({resource,policy:{etag:current.etag,bindings}},opts);
    const updated=await client.getSavedQueryPolicy({resource},opts);
    assert.deepEqual(updated,policy);
    assert.notEqual(updated.etag,current.etag);
    if(expected)assert.deepEqual(expected,updated);
    expected=updated;
    records.push({backend,binary});
  }
}
console.log(JSON.stringify(records));
