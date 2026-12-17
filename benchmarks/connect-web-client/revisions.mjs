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
const service=registry.getService("bytebase.v1.RevisionService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const parent="instances/shared/databases/demo";
    const page=await client.listRevisions({parent,pageSize:1},opts);
    assert.equal(page.revisions.length,1);
    assert.ok(page.nextPageToken);
    const revision={version:binary?"42":"41",sheet:"projects/alpha/sheets/"+"ab".repeat(32),type:1};
    const created=await client.batchCreateRevisions({parent,requests:[{parent,revision}]},opts);
    const name=created.revisions[0].name;
    const item=await client.getRevision({name},opts);
    assert.equal(item.version,revision.version);
    assert.equal(item.sheet,revision.sheet);
    await client.deleteRevision({name},opts);
    for(const method of ["ListRevisions","BatchCreateRevisions","GetRevision","DeleteRevision"]){
      records.push({backend,binary,method,name});
    }
  }
}
console.log(JSON.stringify(records));
