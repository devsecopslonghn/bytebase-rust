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
    const email=binary?"binary@example.com":"json@example.com";
    const user=toJson(schema,await client.updateEmail({name:"users/b@example.com",email},options));
    assert.equal(user.name,"users/"+email);
    const restored=await client.updateEmail({name:user.name,email:"b@example.com"},options);
    assert.equal(restored.name,"users/b@example.com");
    assert.equal(user.state,"ACTIVE");
    if(expected)assert.deepEqual(expected,user);
    expected=user;
    records.push({backend,binary});
  }
}
console.log(JSON.stringify(records));
