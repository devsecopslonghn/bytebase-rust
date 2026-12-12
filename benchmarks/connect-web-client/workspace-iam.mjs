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
const service=registry.getService("bytebase.v1.WorkspaceService");
const schema=registry.getMessage("bytebase.v1.IamPolicy");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const options={headers:{Authorization:"Bearer "+token}};
    const resource="workspaces/ws-a";
    const binding={role:"roles/workspaceAdmin",members:["user:a@example.com"]};
    const result=await client.setIamPolicy({resource,policy:{bindings:[binding]}},options);
    assert.match(result.etag,/^[0-9]+$/);
    const read=await client.getIamPolicy({resource},options);
    assert.deepEqual(toJson(schema,read),{bindings:[{...binding,condition:{}}],etag:result.etag});
    records.push({backend,binary,methods:["setIamPolicy","getIamPolicy"]});
  }
}
console.log(JSON.stringify(records));
