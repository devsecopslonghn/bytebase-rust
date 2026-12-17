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
const service=registry.getService("bytebase.v1.RolloutService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const name="projects/alpha/plans/5/rollout";
    const result=await client.getRollout({name},opts);
    assert.equal(result.name,name);
    assert.equal(result.stages[0].tasks[1].skipper,"users/b@example.com");
    assert.equal(result.stages[1].tasks[1].payload.value.releaseState.pendingCount,5);
    records.push({backend,binary,method:"GetRollout"});
    const list=await client.listRollouts({parent:"projects/alpha",pageSize:1},opts);
    assert.ok(list.nextPageToken);
    assert.equal(list.rollouts[0].name,"projects/alpha/plans/6/rollout");
    records.push({backend,binary,method:"ListRollouts"});
  }
}
console.log(JSON.stringify(records));
