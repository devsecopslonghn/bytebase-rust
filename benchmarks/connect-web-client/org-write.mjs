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
const service=registry.getService("bytebase.v1.OrgPolicyService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const parent="projects/alpha";
    const type=registry.getEnum("bytebase.v1.PolicyType").values.find(v=>v.name==="TAG").number;
    const policy={type,policy:{case:"tagPolicy",value:{tags:{web:binary?"binary":"json"}}}};
    const created=await client.createPolicy({parent,policy},opts);
    assert.equal(created.enforce,true);
    assert.deepEqual(created.policy.value.tags,policy.policy.value.tags);
    records.push({backend,binary,method:"CreatePolicy"});
    const updated=await client.updatePolicy({policy:{name:created.name,enforce:false},updateMask:{paths:["enforce"]}},opts);
    assert.equal(updated.enforce,false);
    assert.deepEqual(updated.policy.value.tags,policy.policy.value.tags);
    records.push({backend,binary,method:"UpdatePolicy"});
  }
}
console.log(JSON.stringify(records));
