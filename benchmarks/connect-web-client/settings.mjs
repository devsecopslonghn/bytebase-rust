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
const service=registry.getService("bytebase.v1.SettingService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const list=await client.listSettings({},opts);
    assert.equal(list.settings.length,10);
    assert.ok(list.settings.every(s=>s.name!=="settings/SYSTEM"));
    assert.ok(!JSON.stringify(list,(_,v)=>typeof v==="bigint"?String(v):v).includes("fixture-hidden"));
    const profile=await client.getSetting({name:"settings/WORKSPACE_PROFILE"},opts);
    assert.ok(profile.value.value.value.directorySyncTokenConfigured);
    const test=await client.testEmailSetting({parent:"workspaces/ws-a",emailSetting:{}},opts);
    assert.equal(test.success,false);
    assert.match(test.error,/unsupported email type/);
    for(const method of ["TestEmailSetting","GetSetting","ListSettings"]){
      records.push({backend,binary,method});
    }
  }
}
console.log(JSON.stringify(records));
