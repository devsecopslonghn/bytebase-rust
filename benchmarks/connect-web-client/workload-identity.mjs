import { createClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { createFileRegistry, fromBinary, toJson } from "@bufbuild/protobuf";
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
const service=registry.getService("bytebase.v1.WorkloadIdentityService");
const schema=registry.getMessage("bytebase.v1.WorkloadIdentity");
const records=[];
for(const binary of [false,true]){
  let expected;
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const options={headers:{Authorization:"Bearer "+token}};
    const id=binary?"binary":"json";
    const parent="projects/test";
    const created=await client.createWorkloadIdentity({parent,workloadIdentityId:id,workloadIdentity:{title:"Client",workloadIdentityConfig:{providerType:1,issuerUrl:"https://issuer.example.invalid",allowedAudiences:["build"],subjectPattern:"repo:team/*"}}},options);
    const name="workloadIdentities/"+id+"@test.workload.bytebase.com";
    assert.equal(created.name,name);
    const fetched=await client.getWorkloadIdentity({name},options);
    assert.equal(fetched.workloadIdentityConfig.subjectPattern,"repo:team/*");
    const renamed=await client.updateWorkloadIdentity({workloadIdentity:{name,title:"Updated"},updateMask:{paths:["title"]}},options);
    assert.equal(renamed.title,"Updated");
    await client.deleteWorkloadIdentity({name},options);
    const listed=await client.listWorkloadIdentities({parent,showDeleted:true},options);
    assert.ok(listed.workloadIdentities.some(sa=>sa.name===name && toJson(schema,sa).state==="DELETED"));
    const restored=toJson(schema,await client.undeleteWorkloadIdentity({name},options));
    assert.equal(restored.state,"ACTIVE");
    delete restored.createTime;
    if(expected)assert.deepEqual(expected,restored);
    expected=restored;
    for(const method of ["create","get","update","delete","list","undelete"])records.push({backend,binary,method});
  }
}
console.log(JSON.stringify(records));
