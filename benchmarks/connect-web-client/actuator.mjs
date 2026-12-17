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
const service=registry.getService("bytebase.v1.ActuatorService");
const schema=registry.getMessage("bytebase.v1.ActuatorInfo");
const records=[];
for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
  for(const binary of [false,true]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const info=toJson(schema,await client.getActuatorInfo({}, {headers:{Authorization:"Bearer "+token}}));
    assert.ok(info.lastActiveTime);
    delete info.lastActiveTime;
    assert.equal(info.workspace,"workspaces/ws-a");
    if(records.length)assert.deepEqual(info,records[0].info);
    records.push({backend,binary,info});
  }
}
console.log(JSON.stringify(records));
