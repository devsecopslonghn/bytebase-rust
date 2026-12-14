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
const records=[];
const parent="projects/alpha";
for(const binary of [false,true]){
  let expected;
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    for(const name of ["QueryHistoryService","SQLService"]){
      const service=registry.getService("bytebase.v1."+name);
      const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
      const opts={headers:{Authorization:"Bearer "+token}};
      const own=await client.searchQueryHistories({parent},opts);
      const all=await client.listQueryHistories({parent},opts);
      const read=await client.getQueryHistory({name:own.queryHistories[0].name},opts);
      assert.equal(own.queryHistories.length,3);
      assert.equal(all.queryHistories.length,5);
      assert.deepEqual(read,own.queryHistories[0]);
      if(expected)assert.deepEqual(expected,[own,all,read]);
      expected=[own,all,read];
      records.push({backend,binary,service:name});
    }
  }
}
console.log(JSON.stringify(records));
