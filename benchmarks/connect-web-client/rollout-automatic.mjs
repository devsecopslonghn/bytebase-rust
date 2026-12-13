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
const issues=registry.getService("bytebase.v1.IssueService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const name="projects/alpha/plans/201/rollout";
    const result=await client.getRollout({name},opts);
    assert.equal(result.name,name);
    assert.equal(result.stages[0].tasks.length,1);
    records.push({backend,binary,method:"GetRollout"});
    const issueClient=createClient(issues,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const review=await issueClient.getReviewRun({name:"projects/alpha/issues/201/reviewRun"},opts);
    assert.equal(review.name,"projects/alpha/issues/201/reviewRun");
    assert.equal(review.outdated,false);
    assert.equal(review.state,2);
    assert.ok(review.endTime);
    records.push({backend,binary,method:"GetReviewRun"});
  }
}
console.log(JSON.stringify(records));
