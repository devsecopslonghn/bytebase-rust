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
const service=registry.getService("bytebase.v1.ProjectService");
const schema=registry.getMessage("bytebase.v1.Project");
const records=[];
for (const binary of [false,true]) {
  const projectId=binary?"binary-project":"json-project";
  const project={title:"Web fixture",labels:{env:"test"},allowRequestRole:true};
  const expected={name:"projects/"+projectId,state:"ACTIVE",dataClassificationConfigId:"first",executionRetryPolicy:{},...project};
  for (const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]) {
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const response=await client.createProject({projectId,project},{headers:{Authorization:"Bearer "+token}});
    assert.deepEqual(toJson(schema,response),expected);
    const name=binary?"projects/restore-binary":"projects/restore-json";
    const restored=await client.undeleteProject({name},{headers:{Authorization:"Bearer "+token}});
    assert.deepEqual(toJson(schema,restored),{name,title:"Archived",state:"ACTIVE",executionRetryPolicy:{}});
    records.push({backend,binary,name:response.name,restored:restored.name});
  }
}
console.log(JSON.stringify(records));
