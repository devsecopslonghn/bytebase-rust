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
const service=registry.getService("bytebase.v1.IssueService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const name="projects/alpha/issues/1";
    const result=await client.updateIssue({issue:{name,title:"  web title  "},updateMask:{paths:["title"]}},opts);
    assert.equal(result.title,"web title");
    assert.equal(result.description,"before");
    records.push({backend,binary,method:"UpdateIssue"});
    const retryName="projects/alpha/issues/"+(binary?414:413);
    const retried=await client.retryIssueApproval({name:retryName},opts);
    assert.equal(retried.name,retryName);
    assert.equal(retried.draft,false);
    assert.deepEqual(retried.labels,["old"]);
    records.push({backend,binary,method:"RetryIssueApproval"});
    const grantName="projects/alpha/issues/"+(binary?510:509);
    const grant=await client.retryIssueApproval({name:grantName},opts);
    assert.equal(grant.name,grantName);
    assert.equal(grant.accessGrant,"projects/alpha/accessGrants/retry-"+(binary?510:509));
    records.push({backend,binary,method:"RetryIssueApproval",type:"ACCESS_GRANT"});
    const draft="projects/alpha/issues/"+(binary?302:301);
    const submitted=await client.updateIssue({issue:{name:draft,draft:false,labels:["stale"]},updateMask:{paths:["draft"]}},opts);
    assert.equal(submitted.draft,false);
    assert.deepEqual(submitted.labels,["current"]);
    records.push({backend,binary,method:"UpdateIssue",mask:"draft"});
  }
}
console.log(JSON.stringify(records));
