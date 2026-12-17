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
const service=registry.getService("bytebase.v1.WorkspaceService");
const records=[];
const binary=process.argv[5]==="binary";
for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
  const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
  const options={headers:{Authorization:"Bearer "+token}};
  const result=await client.deleteWorkspace({name:"workspaces/ws-a"},options);
  assert.equal(result.user?.workspace,"workspaces/ws-b");
  assert.equal(result.user?.email,"a@example.com");
  const claims=JSON.parse(Buffer.from(result.token.split(".")[1],"base64url"));
  assert.equal(claims.workspace_id,"ws-b");
  records.push({backend,binary,workspace:result.user.workspace});
}
console.log(JSON.stringify(records));
