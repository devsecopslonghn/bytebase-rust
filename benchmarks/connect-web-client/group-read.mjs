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
const service=registry.getService("bytebase.v1.GroupService");
const schema=registry.getMessage("bytebase.v1.Group");
const records=[];
for(const binary of [false,true]){
  let expected;
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const options={headers:{Authorization:"Bearer "+token}};
    const group=toJson(schema,await client.getGroup({name:"groups/named"},options));
    assert.equal(group.name,"groups/group@example.com");
    const names=["groups/team",group.name,group.name];
    const batch=await client.batchGetGroups({names},options);
    assert.deepEqual(batch.groups.map(g=>g.name),names);
    const listed=await client.listGroups({filter:'title.contains("Team")'},options);
    assert.deepEqual(listed.groups.map(g=>g.name),["groups/team"]);
    const groups=batch.groups.map(g=>toJson(schema,g));
    if(expected)assert.deepEqual(expected,groups);
    expected=groups;
    records.push({backend,binary});
  }
}
console.log(JSON.stringify(records));
