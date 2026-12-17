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
const schema=registry.getMessage("bytebase.v1.ListProjectsResponse");
const records=[];
for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
  for(const binary of [false,true]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const first=toJson(schema,await client.listProjects({pageSize:2},{headers:{Authorization:"Bearer "+token}}));
    assert.equal(first.projects[0].name,"projects/alpha");
    assert.equal(first.projects[0].webhooks[0].url,undefined);
    assert.ok(first.nextPageToken);
    if(records.length)assert.deepEqual(first,records[0].first);
    const search=toJson(registry.getMessage("bytebase.v1.SearchProjectsResponse"),
      await client.searchProjects({pageSize:2},{headers:{Authorization:"Bearer "+token}}));
    assert.deepEqual(search,first);
    const options={headers:{Authorization:"Bearer "+token}};
    const single=toJson(registry.getMessage("bytebase.v1.Project"),
      await client.getProject({name:"projects/alpha"},options));
    assert.deepEqual(single,first.projects[0]);
    const batch=toJson(registry.getMessage("bytebase.v1.BatchGetProjectsResponse"),
      await client.batchGetProjects({names:["projects/beta","projects/alpha","projects/beta"]},options));
    assert.deepEqual(batch.projects,[first.projects[1],single,first.projects[1]]);
    records.push({backend,binary,first,search,single:single.name,batch:batch.projects.map(p=>p.name)});
  }
}
console.log(JSON.stringify(records));
