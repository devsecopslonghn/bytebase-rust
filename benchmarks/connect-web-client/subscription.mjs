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
const service=registry.getService("bytebase.v1.SubscriptionService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const subscription=await client.getSubscription({},opts);
    assert.equal(subscription.plan,1);
    const report=await client.exportVCSProviderUsers({},opts);
    const csv=new TextDecoder().decode(report.content);
    assert.match(csv,/^vcs_type,user_id,user_name,display_name,last_seen_at/);
    assert.ok(csv.includes("GITHUB,'=fixture,'+test,"));
    assert.ok(!csv.includes("outside")&&!csv.includes("expired"));
    await assert.rejects(client.uploadLicense({license:"invalid"},opts),e=>e.code===3);
    for(const method of ["UploadLicense","GetSubscription","ExportVCSProviderUsers"]){
      records.push({backend,binary,method});
    }
  }
}
console.log(JSON.stringify(records));
