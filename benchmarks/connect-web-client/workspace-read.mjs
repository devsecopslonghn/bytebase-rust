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
const records=[];
for(const binary of [false,true]){
  let expected;
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const options={headers:{Authorization:"Bearer "+token}};
    const current=toJson(registry.getMessage("bytebase.v1.Workspace"),await client.getWorkspace({name:"workspaces/-"},options));
    const list=toJson(registry.getMessage("bytebase.v1.ListWorkspacesResponse"),await client.listWorkspaces({},options));
    assert.deepEqual(current,{name:"workspaces/ws-a",title:"First",logo:"synthetic-logo"});
    assert.deepEqual(list.workspaces[0],current);
    const iam=toJson(registry.getMessage("bytebase.v1.IamPolicy"),await client.getIamPolicy({resource:current.name},options));
    assert.equal(iam.etag,"1700000000123");
    const updated=toJson(registry.getMessage("bytebase.v1.Workspace"),await client.updateWorkspace({
      workspace:{name:current.name,title:current.title},updateMask:{paths:["title"]},
    },options));
    assert.deepEqual(updated,current);
    if(expected)assert.deepEqual({list,iam,updated},expected);
    expected={list,iam,updated};
    records.push({backend,binary,current,list,iam,updated});
  }
}
console.log(JSON.stringify(records));
