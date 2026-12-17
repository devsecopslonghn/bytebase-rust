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
const service=registry.getService("bytebase.v1.ReleaseService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const parent="projects/alpha";
    const page=await client.listReleases({parent,pageSize:1},opts);
    assert.ok(page.nextPageToken);
    const name=page.releases[0].name;
    const item=await client.getRelease({name},opts);
    assert.equal(item.category,"patch");
    const {categories}=await client.listReleaseCategories({parent},opts);
    assert.deepEqual(categories,["base","patch"]);
    await assert.rejects(client.updateRelease({release:{name}},opts),e=>e.code===12);
    await client.deleteRelease({name},opts);
    const restored=await client.undeleteRelease({name},opts);
    assert.equal(restored.name,name);
    const created=await client.createRelease({parent,releaseIdTemplate:"client_{date}_{iteration}",release:{category:"patch",type:1,files:[{version:"1",sheet:"projects/alpha/sheets/"+"ab".repeat(32)}]}},opts);
    assert.equal(created.files[0].version,"1");
    const checked=await client.checkRelease({parent,targets:["instances/shared/databases/demo"],release:{type:1,files:[{path:"v.sql",version:"1",statement:new TextEncoder().encode("SELECT 1")}] }},opts);
    assert.equal(checked.results[0].advices[0].title,"Applied file has been modified");
    for(const method of ["CheckRelease","CreateRelease","ListReleases","GetRelease","ListReleaseCategories","UpdateRelease","DeleteRelease","UndeleteRelease"]){
      records.push({backend,binary,method,name});
    }
  }
}
console.log(JSON.stringify(records));
