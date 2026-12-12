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
const service=registry.getService("bytebase.v1.ChangelogService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const parent="instances/shared/databases/demo";
    const page=await client.listChangelogs({parent,pageSize:2},opts);
    assert.equal(page.changelogs.length,2);
    assert.ok(page.nextPageToken);
    const item=await client.getChangelog({name:parent+"/changelogs/a",view:2},opts);
    assert.equal(item.schemaSize,BigInt(Buffer.byteLength(item.schema)));
    assert.equal(item.planTitle,"Demo plan");
    records.push({backend,binary,method:"ListChangelogs",count:page.changelogs.length});
    records.push({backend,binary,method:"GetChangelog",name:item.name});
  }
}
console.log(JSON.stringify(records));
