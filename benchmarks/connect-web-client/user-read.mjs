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
const service=registry.getService("bytebase.v1.UserService");
const schema=registry.getMessage("bytebase.v1.User");
const records=[];
for(const binary of [false,true]){
  let expected;
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const options={headers:{Authorization:"Bearer "+token}};
    const current=toJson(schema,await client.getCurrentUser({},options));
    const user=toJson(schema,await client.getUser({name:current.name},options));
    assert.deepEqual(user,current);
    assert.equal(user.mfaEnabled,true);
    assert(!user.password);
    const names=["users/deleted@example.com",user.name,user.name];
    const batch=await client.batchGetUsers({names},options);
    assert.deepEqual(batch.users.map(u=>u.name),names);
    const users=batch.users.map(u=>toJson(schema,u));
    if(expected)assert.deepEqual(expected,users);
    expected=users;
    records.push({backend,binary});
  }
}
console.log(JSON.stringify(records));
