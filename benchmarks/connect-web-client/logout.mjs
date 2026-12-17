import { createClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { createFileRegistry, fromBinary } from "@bufbuild/protobuf";
import { FileDescriptorSetSchema } from "@bufbuild/protobuf/wkt";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
const [goUrl,rustUrl,descriptor,token]=process.argv.slice(2);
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
const auth=registry.getService("bytebase.v1.AuthService");
assert.ok(auth);
const records=[];
for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]) {
  for(const binary of [false,true]) {
    const client=createClient(auth,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    for(const authenticated of [false,true]) {
      await client.logout({}, {headers: {"user-agent":"migration-web-fixture",...(authenticated?{authorization:"Bearer "+token}:{})}});
      records.push({backend,binary,authenticated,status:"passed"});
    }
  }
}
console.log(JSON.stringify(records));
