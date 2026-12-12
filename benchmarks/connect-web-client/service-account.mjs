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
const service=registry.getService("bytebase.v1.ServiceAccountService");
const schema=registry.getMessage("bytebase.v1.ServiceAccount");
const records=[];
for(const binary of [false,true]){
  let expected;
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const options={headers:{Authorization:"Bearer "+token}};
    const id=binary?"binary":"json";
    const parent="projects/test";
    const created=await client.createServiceAccount({parent,serviceAccountId:id,serviceAccount:{title:"Client"}},options);
    const name="serviceAccounts/"+id+"@test.service.bytebase.com";
    assert.equal(created.name,name);
    assert.ok(created.serviceKey.startsWith("bbs_"));
    const fetched=await client.getServiceAccount({name},options);
    assert.equal(fetched.serviceKey,"");
    const rotated=await client.updateServiceAccount({serviceAccount:{name},updateMask:{paths:["service_key"]}},options);
    assert.ok(rotated.serviceKey && rotated.serviceKey!==created.serviceKey);
    await client.deleteServiceAccount({name},options);
    const listed=await client.listServiceAccounts({parent,showDeleted:true},options);
    assert.ok(listed.serviceAccounts.every(sa=>!sa.serviceKey));
    assert.ok(listed.serviceAccounts.some(sa=>sa.name===name && toJson(schema,sa).state==="DELETED"));
    const restored=toJson(schema,await client.undeleteServiceAccount({name},options));
    assert.equal(restored.state,"ACTIVE");
    delete restored.createTime;
    if(expected)assert.deepEqual(expected,restored);
    expected=restored;
    for(const method of ["create","get","update","delete","list","undelete"])records.push({backend,binary,method});
  }
}
console.log(JSON.stringify(records));
