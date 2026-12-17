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
const service=registry.getService("bytebase.v1.IssueService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const parent="projects/alpha";
    for(const [id,title] of [[14,"Plan 14"],[17,"Review"],binary?[23,"Plan 23"]:[22,"Plan 22"]]){
      const issue={plan:parent+"/plans/"+id,draft:id<22};
      issue.type=service.methods.find(m=>m.name==="CreateIssue").input.fields.find(f=>f.name==="issue").message.fields.find(f=>f.name==="type").enum.values.find(v=>v.name==="DATABASE_CHANGE").number;
      const result=await client.createIssue({parent,issue},opts);
      assert.equal(result.title,title);
      assert.equal(result.draft,id<22);
      records.push({backend,binary,id,method:"CreateIssue"});
    }
  }
}
console.log(JSON.stringify(records));
