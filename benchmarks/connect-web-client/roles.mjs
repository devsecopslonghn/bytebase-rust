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
const service=registry.getService("bytebase.v1.RoleService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const options={headers:{Authorization:"Bearer "+token}};
    const role={name:"roles/team-role",title:"Team",description:"Support",permissions:["bb.projects.get"]};
    const updateMask={paths:["title","description","permissions"]};
    const saved=await client.updateRole({role,updateMask,allowMissing:true},options);
    const result=await client.getRole({name:role.name},options);
    assert.deepEqual(result,saved);
    assert.deepEqual(toJson(registry.getMessage("bytebase.v1.Role"),result),{...role,type:"CUSTOM"});
    assert((await client.listRoles({},options)).roles.some(r=>r.name===role.name));
    await client.deleteRole({name:role.name},options);
    records.push({backend,binary});
  }
}
console.log(JSON.stringify(records));
