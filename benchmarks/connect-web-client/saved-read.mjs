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
const name="projects/alpha/savedQueries/direct";
for(const binary of [false,true]){
  let expected;
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const starred=await client.updateSavedQueryStar({name,starred:!binary},opts);
    const read=await client.getSavedQuery({name},opts);
    const policy=await client.getSavedQueryPolicy({resource:name},opts);
    assert.deepEqual(starred,read);
    assert.equal(read.starred,!binary);
    assert.equal(policy.etag.length,64);
    if(expected)assert.deepEqual(expected,[read,policy]);
    expected=[read,policy];
    records.push({backend,binary});
  }
}
console.log(JSON.stringify(records));
