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
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const options={headers:{Authorization:"Bearer "+token}};
    const type=registry.getEnum("bytebase.v1.WebhookType").values.find(v=>v.name==="SLACK").number;
    const created=await client.addWebhook({project:"projects/alpha",webhook:{type,title:"Web",url:"https://hooks.slack.com/hidden-fixture"}},options);
    assert.equal(created.webhooks[0].url,"");
    const name=created.webhooks[0].name;
    const updated=await client.updateWebhook({webhook:{name,title:"Updated"},updateMask:{paths:["title"]}},options);
    assert.equal(updated.webhooks[0].title,"Updated");
    assert.equal(updated.webhooks[0].url,"");
    const project=toJson(schema,await client.removeWebhook({webhook:{name}},options));
    assert.equal(project.webhooks,undefined);
    records.push({backend,binary,project});
  }
}
console.log(JSON.stringify(records));
